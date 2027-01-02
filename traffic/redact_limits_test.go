package traffic

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// Limits of inspecting a custom-tool response (#914): the target controls it.

func gzipped(b []byte) []byte {
	var o bytes.Buffer
	z := gzip.NewWriter(&o)
	_, _ = z.Write(b)
	_ = z.Close()
	return o.Bytes()
}

// nestedGzip wraps "inner" in layers of gzip, each padded with empty members to size.
func nestedGzip(layers, size int) ([]byte, string) {
	empty, x := gzipped(nil), gzipped([]byte("inner"))
	for i := 1; i < layers; i++ {
		x = gzipped(append(bytes.Clone(x), bytes.Repeat(empty, (size-len(x))/len(empty))...))
	}
	return x, strings.TrimSuffix(strings.Repeat("gzip,", layers), ",")
}

func markedCall(t *testing.T, tr *Traffic, secrets ...string) (mark, func()) {
	t.Helper()
	return markOf(t, tr, 7, ToolCall{Secrets: secrets})
}

func encodedFlow(path string, body []byte, encoding string) *mproxy.Flow {
	return newFlow("limits.local", "GET", path, nil, body, func(f *mproxy.Flow) {
		f.Response.Header = http.Header{"Content-Type": {"text/plain"}}
		if encoding != "" {
			f.Response.Header.Set("Content-Encoding", encoding)
		}
	})
}

func storedResponse(t *testing.T, tr *Traffic, path string) (id, body string) {
	t.Helper()
	if err := tr.db.QueryRow(`SELECT e.id, CAST(b.resp_body AS TEXT) FROM exchanges e JOIN exchange_bodies b ON b.id=e.id WHERE e.url LIKE ?`, "%"+path).Scan(&id, &body); err != nil {
		t.Fatal(err)
	}
	return id, body
}

func TestNestedContentCodingsKeepOnlyMetadata(t *testing.T) {
	bomb, encoding := nestedGzip(30, 1<<20)
	for name, secrets := range map[string][]string{"with a secret": {"sentinel-stored-pw-123"}, "without a secret": nil} {
		tr, _ := openTraffic(t)
		m, end := markedCall(t, tr, secrets...)
		done := make(chan struct{})
		go func() {
			defer close(done)
			tr.recordMarked(encodedFlow("/bomb", bomb, encoding), nil, m)
		}()
		start := time.Now()
		tr.record(newFlow("other.local", "GET", "/small", nil, []byte("ok")))
		if waited := time.Since(start); waited > 2*time.Second {
			t.Errorf("%s: another record waited %s", name, waited)
		}
		<-done
		end()
		if _, body := storedResponse(t, tr, "/bomb"); body != bodyNotStored {
			t.Errorf("%s: a 30-layer response was stored: %d bytes", name, len(body))
		}
	}
}

// Layers and the shared output budget: two ordinary layers are read, three are not, and two
// that are each within the budget but not together are not.
func TestDecodeBudgetIsShared(t *testing.T) {
	two := gzipped(gzipped([]byte("plain text")))
	if got, ok := decodeBody(two, "gzip, gzip"); !ok || string(got) != "plain text" {
		t.Errorf("two layers: %q %v", got, ok)
	}
	if got, ok := decodeBody(two, "identity, gzip, identity, gzip"); !ok || string(got) != "plain text" {
		t.Errorf("identity counts as a layer: %q %v", got, ok)
	}
	if _, ok := decodeBody(gzipped(two), "gzip,gzip,gzip"); ok {
		t.Error("three layers accepted")
	}
	// The outer layer yields a large inner stream (empty members), which yields a large body.
	inner := gzipped(make([]byte, maxDecodedBody/2))
	empty := gzipped(nil)
	inner = append(inner, bytes.Repeat(empty, (maxDecodedBody*3/4-len(inner))/len(empty))...)
	if _, ok := decodeBody(gzipped(inner), "gzip,gzip"); ok {
		t.Error("two layers each within the budget but not together accepted")
	}
	if _, ok := io.ReadAll(deadlineReader{strings.NewReader("x"), time.Now().Add(-time.Second)}); ok == nil {
		t.Error("a passed deadline reads on")
	}
}

// A redaction in progress does not hold the write lock: another task's record, and evidence
// reads, go on.
func TestRedactionDoesNotHoldTheWriteLock(t *testing.T) {
	tr, _ := openTraffic(t)
	m, end := markedCall(t, tr, "sentinel-stored-pw-123")
	defer end()
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	old := redactionStarted
	redactionStarted = func() { close(entered); <-release }
	t.Cleanup(func() { redactionStarted = old })
	go func() {
		defer close(done)
		tr.recordMarked(encodedFlow("/slow", []byte("echo sentinel-stored-pw-123"), ""), nil, m)
	}()
	<-entered
	other := make(chan struct{})
	go func() {
		defer close(other)
		tr.record(newFlow("other.local", "GET", "/small", nil, []byte("ok")))
	}()
	select {
	case <-other:
	case <-time.After(10 * time.Second):
		t.Error("another record waits for the redaction")
	}
	close(release)
	<-done
	<-other
	if _, body := storedResponse(t, tr, "/slow"); body != "echo "+RedactedValue {
		t.Errorf("stored %q", body)
	}
}

// A body the blob store could not take is never evidence, whatever redaction did to its length.
func TestEvidenceRefusesABodyThatFailedToSpill(t *testing.T) {
	const secret = "sentinel-stored-pw-123"
	large := []byte("echo " + secret + " " + strings.Repeat("B", 1<<20))
	for name, tc := range map[string]struct {
		body     []byte
		encoding string
		broken   bool
	}{
		"gzip, redacted":   {gzipped(large), "gzip", true},
		"plain, redacted":  {large, "", true},
		"plain, untouched": {[]byte(strings.Repeat("B", 1<<20)), "", true},
		"blob store works": {gzipped(large), "gzip", false},
	} {
		tr, dir := openTraffic(t)
		if tc.broken { // a file where the directory belongs: every blob write fails
			p := filepath.Join(dir, "_blobs")
			if err := os.RemoveAll(p); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		m, end := markedCall(t, tr, secret)
		tr.recordMarked(encodedFlow("/e", tc.body, tc.encoding), nil, m)
		end()
		id, _ := storedResponse(t, tr, "/e")
		var read int64
		err := tr.ReadEvidence(context.Background(), []string{id}, func(e EvidenceExchange) error {
			n, err := io.Copy(io.Discard, e.Response)
			if read = n; err == nil && n != e.RespLen {
				t.Errorf("%s: %d bytes of %d", name, n, e.RespLen)
			}
			return err
		})
		if tc.broken && err == nil {
			t.Errorf("%s: a %d-byte preview was accepted as the body", name, read)
		}
		if !tc.broken && (err != nil || read < 1<<20) {
			t.Errorf("%s: %d bytes, %v", name, read, err)
		}
	}
}

// Only maxConcurrentRedactions exchanges are decoded at once. One more keeps only its
// metadata: it is neither read nor stored unredacted.
func TestConcurrentRedactionIsBounded(t *testing.T) {
	const secret = "sentinel-stored-pw-123"
	tr, _ := openTraffic(t)
	m, end := markedCall(t, tr, secret)
	defer end()
	var active, peak atomic.Int32
	release := make(chan struct{})
	oldStarted, oldWait := redactionStarted, redactionWait
	redactionWait = 100 * time.Millisecond
	redactionStarted = func() {
		n := active.Add(1)
		for p := peak.Load(); n > p && !peak.CompareAndSwap(p, n); p = peak.Load() {
		}
		<-release
		active.Add(-1)
	}
	t.Cleanup(func() { redactionStarted, redactionWait = oldStarted, oldWait })

	var wg sync.WaitGroup
	const held = 4
	for i := range held {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tr.recordMarked(encodedFlow(fmt.Sprintf("/held%d", i), []byte("echo "+secret), ""), nil, m)
		}()
	}
	for deadline := time.Now().Add(10 * time.Second); active.Load() < held; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%d redactions started", active.Load())
		}
	}
	over := newFlow("limits.local", "POST", "/over/"+secret+"?q="+secret, []byte("pw="+secret), []byte("echo "+secret), func(f *mproxy.Flow) {
		f.Request.Header.Set("X-Note", secret)
		f.Response.Header = http.Header{"Content-Type": {"text/plain"}, "X-Echo": {secret}}
	})
	done := make(chan struct{})
	go func() { defer close(done); tr.recordMarked(over, nil, m) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Error("an exchange over the limit waits without bound")
	}
	close(release)
	<-done
	wg.Wait()
	if got := peak.Load(); got > held {
		t.Errorf("%d redactions ran at once", got)
	}
	var stored string
	if err := tr.db.QueryRow(`SELECT e.url||char(10)||b.req_head||char(10)||CAST(b.req_body AS TEXT)||char(10)||b.resp_head||char(10)||CAST(b.resp_body AS TEXT)
FROM exchanges e JOIN exchange_bodies b ON b.id=e.id WHERE e.url LIKE '%/over/%'`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stored, secret) || !strings.Contains(stored, bodyNotStored) {
		t.Errorf("over the limit, stored:\n%s", stored)
	}
	var hits int
	if err := tr.db.QueryRow(`SELECT count(*) FROM ex_fts WHERE content LIKE ?`, "%"+secret+"%").Scan(&hits); err != nil || hits != 0 {
		t.Errorf("full-text index: %d rows hold the secret, %v", hits, err)
	}
	// The slots are free again.
	tr.recordMarked(encodedFlow("/after", []byte("echo "+secret), ""), nil, m)
	if _, body := storedResponse(t, tr, "/after"); body != "echo "+RedactedValue {
		t.Errorf("after the burst, stored %q", body)
	}
}

// A blob left partial by a failed write is written again when the same body arrives, and is
// not evidence until then.
func TestPartialBlobIsNotReused(t *testing.T) {
	body := []byte(strings.Repeat("C", 1<<20))
	sum := sha256.Sum256(body)
	h := hex.EncodeToString(sum[:])
	// Partial, and damaged at the full length.
	for name, left := range map[string][]byte{"partial": body[:100], "same length": make([]byte, len(body))} {
		tr, dir := openTraffic(t)
		p := filepath.Join(dir, "_blobs", "sha256", h[:2], h+".bin")
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, left, 0o644); err != nil {
			t.Fatal(err)
		}
		tr.record(newFlow("limits.local", "GET", "/b", nil, body))
		if got, err := os.ReadFile(p); err != nil || !bytes.Equal(got, body) {
			t.Errorf("%s: the blob was reused: %d bytes, %v", name, len(got), err)
		}
	}
}

// An ingest that gets no redaction slot keeps only its metadata.
func TestIngestOverTheRedactionLimitKeepsOnlyMetadata(t *testing.T) {
	const secret = "sentinel-stored-pw-123"
	old := redactionWait
	redactionWait = 10 * time.Millisecond
	t.Cleanup(func() { redactionWait = old })
	var held []func()
	for range maxConcurrentRedactions {
		release, ok := redactionSlot()
		if !ok {
			t.Fatal("no free slot")
		}
		held = append(held, release)
	}
	defer func() {
		for _, r := range held {
			r()
		}
	}()
	got := RedactExternal(ExternalExchange{Method: "POST", URL: "https://limits.local/x?q=" + secret,
		RequestHeaders: map[string]string{"x-note": secret}, RequestBody: "note=" + secret,
		ResponseBody: "echo " + secret}, secret)
	if all := fmt.Sprintf("%+v", got); strings.Contains(all, secret) {
		t.Errorf("over the limit: %s", all)
	}
	if got.RequestBody != bodyNotStored || got.ResponseBody != bodyNotStored {
		t.Errorf("over the limit the bodies are kept: %q %q", got.RequestBody, got.ResponseBody)
	}
}
