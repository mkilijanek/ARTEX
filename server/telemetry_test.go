package server

import (
	"bytes"
	"context"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/mkilijanek/Norma/llm"
	"github.com/mkilijanek/artex/llmrec"
	"github.com/mkilijanek/artex/telemetry"
)

type telemetryProvider struct{ llm.Provider }

func (telemetryProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("SENTINEL answer")}}, "end_turn", llm.Usage{InputTokens: 3}, nil
}

// One recorded call reaches the collector when the server stops, without its content; after the
// stop, and without the setting, nothing is sent.
func TestTelemetryWiring(t *testing.T) {
	var exports atomic.Int32
	var body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		body = b
		exports.Add(1)
	}))
	defer srv.Close()
	call := func() {
		rec := llmrec.Wrap(telemetryProvider{}, nil, "SENTINEL-model", "SENTINEL-profile", "", "", func() bool { return false }).ForProvider("anthropic")
		if _, _, _, err := rec.Complete(context.Background(), llm.CompletionRequest{System: []string{"SENTINEL prompt"}}); err != nil {
			t.Fatal(err)
		}
	}
	env := func(v string) func(string) string {
		return func(k string) string {
			if k == telemetry.EnvEndpoint {
				return v
			}
			return ""
		}
	}

	stop := startTelemetry(env(""))
	call()
	stop()
	if exports.Load() != 0 {
		t.Fatal("exported while off")
	}

	stop = startTelemetry(env(srv.URL))
	call()
	stop()
	if exports.Load() != 1 || !bytes.Contains(body, []byte("artex.llm.calls")) {
		t.Fatalf("exports = %d, body = %q", exports.Load(), body)
	}
	if bytes.Contains(body, []byte("SENTINEL")) {
		t.Fatalf("content left the process: %q", body)
	}
	call()
	if exports.Load() != 1 {
		t.Fatal("exported after the stop")
	}
}

func TestTelemetryBadSettingLeavesItOff(t *testing.T) {
	var buf bytes.Buffer
	orig := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(orig)
	startTelemetry(func(string) string { return "https://key:SENTINEL@203.0.113.9" })()
	if out := buf.String(); !strings.Contains(out, "export is off") || strings.Contains(out, "SENTINEL") {
		t.Fatalf("log = %s", out)
	}
}
