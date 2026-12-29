package server

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mkilijanek/Norma/llm"
	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/detectvalidate"
)

// noWorkspace is the test's QueryClient: no network, every query fails. Only the enforced positive control can reach
// it, after the compiler ran; a refused compile never gets that far.
type noWorkspace struct{ calls *int }

func (n noWorkspace) Query(context.Context, string, detectvalidate.Window) (detectvalidate.QueryResult, error) {
	*n.calls++
	return detectvalidate.QueryResult{}, fmt.Errorf("no workspace in this test")
}

// Regression test 4 of #674 (needs #677): with a real gated Sigma compiler configured, run_detection_query and
// record_detection_rule never start the compiler while tool isolation is not enforced. Both return unvalidated with
// the refusal reason, and the compiler's marker file is never created. With enforced isolation the same compiler
// runs (positive control), so the refusals are the gate's and not a broken compiler path.
func TestDetectorToolsNeverRunTheSigmaCompilerUnlessIsolationIsEnforced(t *testing.T) {
	// The compiler, its directory and every directory above it must pass the gate's file system check: no group or
	// other write bit, so not under the sticky /tmp. The package directory of the test run is used.
	dir, err := os.MkdirTemp(".", "sigmac-gate-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	dir, _ = filepath.Abs(dir)
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(dir, "ran")
	exe := filepath.Join(dir, "sigmac.sh")
	if err := os.WriteFile(exe, []byte("#!/bin/sh\ntouch "+marker+"\necho 'CommonSecurityLog | take 1'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(exe, 0o755); err != nil {
		t.Fatal(err)
	}
	ran := func() bool { _, err := os.Stat(marker); return err == nil }
	// field reads one field of a tool's JSON answer (callTool returns the marshalled result).
	field := func(out, key string) string {
		var res struct{ Content []struct{ Text string } }
		var body map[string]any
		if json.Unmarshal([]byte(out), &res) != nil || len(res.Content) != 1 || json.Unmarshal([]byte(res.Content[0].Text), &body) != nil {
			t.Fatalf("tool answer: %s", out)
		}
		v, _ := body[key].(string)
		return v
	}

	status := "degraded"
	dv, err := detectvalidate.Config{Enabled: true, SigmaCompiler: exe, Creds: detectvalidate.Credentials{
		TenantID: "11111111-1111-1111-1111-111111111111", ClientID: "22222222-2222-2222-2222-222222222222",
		ClientSecret: "s3cr3t-value", WorkspaceID: "33333333-3333-3333-3333-333333333333"},
		SigmaTrust: detectvalidate.CompilerTrust{IsolationStatus: func() string { return status }, ToolUID: os.Getuid() + 1}}.Build("")
	if err != nil || dv == nil {
		t.Fatalf("build: %v %v", dv, err)
	}
	std := dv.(*detectvalidate.Standard)
	queries := 0
	std.Client = noWorkspace{&queries} // no network: the synthetic credentials are never used

	script := &agentScript{steps: func(int) []llm.ContentBlock { return nil }}
	h := agentHarness(t, script)
	s := h.a.s
	s.detectValidator = std
	pg := s.m.pg
	// The finding needs bound traffic, or Validate stops before the compiler (no attack window).
	seedServerEvidenceFlow(t, s, "gate-proof", []byte("synthetic proof"))
	if w := h.a.post(fmt.Sprintf("/api/exploration/findings/%d/traffic", h.a.finding), `{"traffic_refs":[{"traffic_id":"gate-proof","role":"proof"}]}`); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	run, c, _, err := pg.CreateFindingDetection(context.Background(), db.CreateDetectionInput{FindingID: h.a.finding, Path: "agent"})
	if err != nil || c == nil {
		t.Fatal(err)
	}
	if ok, err := pg.StartAgentDetection(context.Background(), run.ID); err != nil || !ok {
		t.Fatal(ok, err)
	}
	sigma := func(port int) string {
		return strings.ReplaceAll(strings.ReplaceAll(agentSigma, "4444", fmt.Sprint(port)), `\n`, "\n")
	}
	q := func(body string) string {
		raw, _ := json.Marshal(map[string]string{"rule_body": body, "data_source": "network", "technology": ""})
		return string(raw)
	}
	rec := func(body string) string {
		raw, _ := json.Marshal(map[string]any{"stage": "attempt", "data_source": "network", "technology": "", "title": "t", "rule_body": body,
			"covers": "c", "does_not_cover": "d", "validation": "validated", "positive_hits": 99})
		return string(raw)
	}

	// Every status but enforced: refused, unvalidated with the reason, the compiler never started.
	for i, st := range []string{"degraded", "unavailable", "disabled", "inactive", ""} {
		status = st
		body := sigma(5000 + i)
		out, isErr := callTool(t, s, "run_detection_query", c.ID, q(body))
		if isErr || field(out, "verdict") != "unvalidated" || !strings.Contains(field(out, "reason"), "not enforced") || ran() {
			t.Fatalf("status %q: run_detection_query %v %s ran=%v", st, isErr, out, ran())
		}
		if out, isErr = callTool(t, s, "record_detection_rule", c.ID, rec(body)); isErr || field(out, "validation") != "unvalidated" || ran() {
			t.Fatalf("status %q: record_detection_rule %v %s ran=%v", st, isErr, out, ran())
		}
	}
	for _, r := range h.rules(run.ID) {
		if r.Validation != "unvalidated" || r.PositiveHits != nil || !strings.Contains(string(r.ValidationDetail), "not enforced") {
			t.Errorf("rule %d: %s hits=%v detail=%s", r.ID, r.Validation, r.PositiveHits, r.ValidationDetail)
		}
	}
	if ran() || queries != 0 {
		t.Fatalf("not enforced: compiler ran=%v, workspace queries=%d", ran(), queries)
	}

	// Positive control: enforced, the same compiler runs.
	status = detectvalidate.IsolationEnforced
	out, isErr := callTool(t, s, "run_detection_query", c.ID, q(sigma(6000)))
	if isErr || strings.Contains(out, "not enforced") || !ran() {
		t.Fatalf("enforced: %v %s ran=%v", isErr, out, ran())
	}
}
