package telemetry

import (
	"bytes"
	"context"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	colpb "go.opentelemetry.io/proto/slim/otlp/collector/metrics/v1"
	"google.golang.org/protobuf/proto"

	"github.com/mkilijanek/artex/db"
)

// sentinel stands for anything that must not leave: it is put in every free-text place.
const sentinel = "SENTINEL-target.example.com"

// collector is a local OTLP/HTTP receiver that keeps what it was sent.
type collector struct {
	*httptest.Server
	mu      sync.Mutex
	bodies  [][]byte
	headers []http.Header
	paths   []string
}

func newCollector(t *testing.T) *collector {
	t.Helper()
	c := &collector{}
	c.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		c.mu.Lock()
		defer c.mu.Unlock()
		c.bodies, c.headers, c.paths = append(c.bodies, b), append(c.headers, r.Header.Clone()), append(c.paths, r.URL.Path)
	}))
	t.Cleanup(c.Close)
	return c
}

// last decodes the last export into "metric{k=v,...}" -> value, plus the resource attributes.
func (c *collector) last(t *testing.T) (series map[string]int64, resource []string) {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.bodies) == 0 {
		t.Fatal("the collector received nothing")
	}
	var req colpb.ExportMetricsServiceRequest
	if err := proto.Unmarshal(c.bodies[len(c.bodies)-1], &req); err != nil {
		t.Fatal(err)
	}
	series = map[string]int64{}
	for _, rm := range req.ResourceMetrics {
		for _, a := range rm.Resource.GetAttributes() {
			resource = append(resource, a.Key+"="+a.Value.GetStringValue())
		}
		for _, sm := range rm.ScopeMetrics {
			for _, m := range sm.Metrics {
				for _, p := range m.GetSum().GetDataPoints() {
					var kv []string
					for _, a := range p.Attributes {
						kv = append(kv, a.Key+"="+a.Value.GetStringValue())
					}
					slices.Sort(kv)
					series[m.Name+"{"+strings.Join(kv, ",")+"}"] = p.GetAsInt()
				}
			}
		}
	}
	return series, resource
}

func env(endpoint string) func(string) string {
	return func(k string) string {
		if k == EnvEndpoint {
			return endpoint
		}
		return ""
	}
}

func startFor(t *testing.T, endpoint string) *Exporter {
	t.Helper()
	cfg, err := ConfigFromEnv(env(endpoint))
	if err != nil {
		t.Fatal(err)
	}
	e, err := start(cfg, time.Hour) // only an explicit flush or shutdown exports
	if err != nil || e == nil {
		t.Fatalf("start = %v, %v", e, err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = e.Shutdown(ctx)
	})
	return e
}

// fill puts the sentinel in every string of a usage row, so a field added to the row later is
// covered without a change here.
func fill(t *testing.T) db.LLMUsage {
	t.Helper()
	u := db.LLMUsage{ToolBytes: map[string]db.ToolBytes{sentinel: {Schema: 1, Result: 1}}, InputTokens: 5}
	v := reflect.ValueOf(&u).Elem()
	n := 0
	for i := 0; i < v.NumField(); i++ {
		if v.Field(i).Kind() == reflect.String {
			v.Field(i).SetString(sentinel)
			n++
		}
	}
	if n < 5 {
		t.Fatalf("only %d string fields filled", n)
	}
	return u
}

func TestSentinelNeverLeaves(t *testing.T) {
	c := newCollector(t)
	// The environment the SDK reads by default must neither add content nor move the export.
	decoy := newCollector(t)
	t.Setenv("OTEL_RESOURCE_ATTRIBUTES", "host.name="+sentinel)
	t.Setenv("OTEL_SERVICE_NAME", sentinel)
	t.Setenv("OTEL_EXPORTER_OTLP_HEADERS", "x-key="+sentinel)
	t.Setenv("OTEL_EXPORTER_OTLP_METRICS_HEADERS", "x-key2="+sentinel)
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", decoy.URL)
	t.Setenv("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT", decoy.URL)
	t.Setenv("OTEL_EXPORTER_OTLP_COMPRESSION", "gzip")

	e := startFor(t, c.URL)
	e.RecordLLM(fill(t))
	if err := e.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}

	series, resource := c.last(t)
	want := map[string]int64{
		"artex.llm.calls{provider=other,purpose=other,reason=other,status=other,usage=reported}": 1,
		"artex.llm.tokens{provider=other,purpose=other,type=input}":                              5,
		"artex.telemetry.export_failures{}":                                                      0,
	}
	if !reflect.DeepEqual(series, want) {
		t.Errorf("series = %v\nwant %v", series, want)
	}
	if !reflect.DeepEqual(resource, []string{"service.name=artex"}) {
		t.Errorf("resource = %v", resource)
	}
	for i := range c.bodies {
		if bytes.Contains(c.bodies[i], []byte("SENTINEL")) {
			t.Errorf("the sentinel is in the request body")
		}
		for k, v := range c.headers[i] {
			if strings.Contains(k+strings.Join(v, ""), "SENTINEL") {
				t.Errorf("the sentinel is in header %s", k)
			}
		}
		if c.paths[i] != "/v1/metrics" {
			t.Errorf("path = %s", c.paths[i])
		}
	}
	if len(decoy.bodies) != 0 {
		t.Error("an OTEL_* variable redirected the export")
	}
}

func TestCountsMatchTheRows(t *testing.T) {
	c := newCollector(t)
	e := startFor(t, c.URL)
	for range 3 {
		e.RecordLLM(db.LLMUsage{Provider: "anthropic", Purpose: "agent", Status: "ok", Reason: "completed", InputTokens: 10, OutputTokens: 2, CacheRead: 7})
	}
	// No usage reported: the call counts, and no token series claims zero tokens.
	e.RecordLLM(db.LLMUsage{Provider: "ollama", Purpose: "judge", Status: "error", Reason: "cancelled"})
	if err := e.provider.ForceFlush(context.Background()); err != nil {
		t.Fatal(err)
	}
	series, _ := c.last(t)
	want := map[string]int64{
		"artex.llm.calls{provider=anthropic,purpose=agent,reason=completed,status=ok,usage=reported}": 3,
		"artex.llm.calls{provider=ollama,purpose=judge,reason=cancelled,status=error,usage=unknown}":  1,
		"artex.llm.tokens{provider=anthropic,purpose=agent,type=input}":                               30,
		"artex.llm.tokens{provider=anthropic,purpose=agent,type=output}":                              6,
		"artex.llm.tokens{provider=anthropic,purpose=agent,type=cache_read}":                          21,
		"artex.telemetry.export_failures{}":                                                           0,
	}
	if !reflect.DeepEqual(series, want) {
		t.Fatalf("series = %v\nwant %v", series, want)
	}
}

func TestOffByDefault(t *testing.T) {
	decoy := newCollector(t)
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", decoy.URL)
	cfg, err := ConfigFromEnv(env(""))
	if err != nil || cfg.Enabled() {
		t.Fatalf("cfg = %+v, %v", cfg, err)
	}
	e, err := Start(cfg)
	if e != nil || err != nil {
		t.Fatalf("Start(off) = %v, %v", e, err)
	}
	if len(decoy.bodies) != 0 {
		t.Fatal("something was exported")
	}
}

func TestConfig(t *testing.T) {
	for in, want := range map[string]string{
		"http://127.0.0.1:4318":             "http://127.0.0.1:4318/v1/metrics",
		" https://[fd00::1]:4318/ ":         "https://[fd00::1]:4318/v1/metrics",
		"http://collector:4318/otlp":        "http://collector:4318/otlp/v1/metrics",
		"http://10.0.0.5:4318/v1/metrics":   "http://10.0.0.5:4318/v1/metrics",
		"ftp://10.0.0.5":                    "",
		"10.0.0.5:4318":                     "",
		"http://":                           "",
		"http://user:SENTINEL@10.0.0.5":     "",
		"http://10.0.0.5/?api_key=SENTINEL": "",
		"http://10.0.0.5/#SENTINEL":         "",
		"http://10.0.0.5:SENTINEL/":         "",
		"https://203.0.113.9:4318":          "",
		"http://169.254.169.254/":           "",
		"http://[::ffff:203.0.113.9]:4318":  "",
		"http://0.0.0.0:4318":               "",
	} {
		cfg, err := ConfigFromEnv(env(in))
		if cfg.metricsURL != want || (err == nil) != (want != "") {
			t.Errorf("%q = %q, %v; want %q", in, cfg.metricsURL, err, want)
		}
		if err != nil && strings.Contains(err.Error(), "SENTINEL") {
			t.Errorf("%q: the error repeats the value: %v", in, err)
		}
	}
}

func TestOnlySelfHostedAddressesAreDialled(t *testing.T) {
	for addr, want := range map[string]bool{
		"127.0.0.1": true, "::1": true, "10.1.2.3": true, "172.16.0.1": true, "192.168.1.1": true, "fd00::1": true,
		"::ffff:10.0.0.1": true, "8.8.8.8": false, "2001:4860:4860::8888": false, "169.254.169.254": false, "fe80::1": false, "0.0.0.0": false,
	} {
		if got := selfHosted(netip.MustParseAddr(addr)); got != want {
			t.Errorf("selfHosted(%s) = %v", addr, got)
		}
	}
	// The client applies it to the resolved address; nothing is sent to 203.0.113.0/24 (TEST-NET-3).
	_, err := httpClient().Get("http://203.0.113.9:4318/")
	if err == nil || !strings.Contains(err.Error(), errNotSelfHosted.Error()) {
		t.Fatalf("err = %v, want the address refused before connecting", err)
	}
	if tr := httpClient().Transport.(*http.Transport); tr.Proxy != nil {
		t.Fatal("the environment proxy must not see the export")
	}
}

func TestRedirectIsNotFollowed(t *testing.T) {
	decoy := newCollector(t)
	src := httptest.NewServer(http.RedirectHandler(decoy.URL, http.StatusTemporaryRedirect))
	defer src.Close()
	e := startFor(t, src.URL)
	e.RecordLLM(db.LLMUsage{})
	_ = e.provider.ForceFlush(context.Background())
	if len(decoy.bodies) != 0 || e.Failures() != 1 {
		t.Fatalf("redirected exports = %d, failures = %d", len(decoy.bodies), e.Failures())
	}
}

func TestOutageDoesNotBlockAndIsCounted(t *testing.T) {
	var buf bytes.Buffer
	orig := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(orig)

	var down, hang atomic.Bool
	down.Store(true)
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hang.Load() {
			<-release
		}
		if down.Load() {
			http.Error(w, "SENTINEL response text", http.StatusServiceUnavailable)
		}
	}))
	defer srv.Close()
	defer close(release)

	e := startFor(t, srv.URL)
	for range 3 {
		e.RecordLLM(db.LLMUsage{})
		_ = e.provider.ForceFlush(context.Background())
	}
	if e.Failures() != 3 {
		t.Fatalf("failures = %d, want 3", e.Failures())
	}
	down.Store(false)
	_ = e.provider.ForceFlush(context.Background())
	if out := buf.String(); strings.Count(out, "did not accept") != 1 || strings.Count(out, "accepted again") != 1 || strings.Contains(out, "SENTINEL") {
		t.Fatalf("log = %s", out)
	}

	// While an export hangs, recording goes on, and shutdown ends at its deadline.
	hang.Store(true)
	go func() { _ = e.provider.ForceFlush(context.Background()) }()
	time.Sleep(50 * time.Millisecond)
	begin := time.Now()
	for range 10000 {
		e.RecordLLM(db.LLMUsage{InputTokens: 1})
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	_ = e.Shutdown(ctx)
	if d := time.Since(begin); d > 3*time.Second {
		t.Fatalf("recording and shutdown took %s with a hanging collector", d)
	}
}
