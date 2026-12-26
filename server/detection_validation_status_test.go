package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/mkilijanek/artex/detectvalidate"
)

type statusQuery struct{}

func (statusQuery) Query(context.Context, string, detectvalidate.Window) (detectvalidate.QueryResult, error) {
	return detectvalidate.QueryResult{}, nil
}

func statusValidation(t *testing.T, h *detHarness) map[string]any {
	t.Helper()
	w := h.a.get("/api/detection/status")
	if w.Code != 200 {
		t.Fatalf("status: %d %s", w.Code, w.Body)
	}
	var out struct {
		Validation map[string]any `json:"validation"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || out.Validation == nil {
		t.Fatalf("no validation block: %s", w.Body)
	}
	return out.Validation
}

func TestDetectionStatusReportsTheValidationBackendWithoutSecrets(t *testing.T) {
	h := newDetHarness(t, goodAnswers)
	if v := statusValidation(t, h); v["configured"] != false || len(v) != 1 {
		t.Fatalf("no validator: %v", v)
	}
	h.a.s.detectValidator = detectvalidate.NewStandard(nil, statusQuery{}, detectvalidate.Options{})
	v := statusValidation(t, h)
	if v["configured"] != true || v["sigma_compiler"] != false || v["samples"] != false || v["ingest_delay_seconds"] != float64(600) {
		t.Fatalf("configured validator without a compiler: %v", v)
	}
	// A configured compiler that the server refuses (here the zero CompilerTrust: no isolation status, and tool uid 0
	// owns /bin/true, so the file system check refuses it first) is reported as such, with a reason that names no path.
	dv, err := detectvalidate.Config{Enabled: true, SigmaCompiler: "/bin/true", Creds: detectvalidate.Credentials{
		TenantID: "11111111-1111-1111-1111-111111111111", ClientID: "22222222-2222-2222-2222-222222222222",
		ClientSecret: "s3cr3t-value", WorkspaceID: "33333333-3333-3333-3333-333333333333"}}.Build("")
	if err != nil {
		t.Fatal(err)
	}
	h.a.s.detectValidator = dv
	v = statusValidation(t, h)
	if why, _ := v["sigma_compiler_refused"].(string); v["sigma_compiler"] != false || why == "" || strings.Contains(why, "/") {
		t.Fatalf("refused compiler: %v", v)
	}
	// An unconfigured validator (no client) is reported as not configured, and nothing in the body names a path or id.
	h.a.s.detectValidator = detectvalidate.NewStandard(nil, nil, detectvalidate.Options{})
	if v := statusValidation(t, h); v["configured"] != false {
		t.Fatalf("validator without a client: %v", v)
	}
	if body := strings.ToLower(h.a.get("/api/detection/status").Body.String()); strings.Contains(body, "workspace") || strings.Contains(body, "secret") {
		t.Errorf("status names a workspace or secret: %s", body)
	}
}
