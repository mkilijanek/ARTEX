package traffic

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	actool "github.com/mkilijanek/Norma/tool"
)

// GHSA-g4mw-cg56-22h8 (#842): the agent traffic tools read the whole store.
// An exchange no task can be shown to own (recorded without attribution, as
// every exchange was before task attribution) must not be listed, read or
// have its blob read by an agent tool call. This file uses only APIs that
// predate the fix, so it is the pre-fix regression.

// callTrafficTool runs one of tr's agent tools and returns its text and
// whether it reported an error.
func callTrafficTool(t *testing.T, tr *Traffic, ctx context.Context, name string, in any) (string, bool) {
	t.Helper()
	raw, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range tr.Tools() {
		if tool.Name() != name {
			continue
		}
		res, err := tool.Call(ctx, raw, &actool.ToolContext{})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var b strings.Builder
		for _, c := range res.Content {
			b.WriteString(c.Text)
		}
		return b.String(), res.IsError
	}
	t.Fatalf("no tool %s", name)
	return "", false
}

func TestAgentTrafficToolsHideUnattributedExchanges(t *testing.T) {
	tr, _ := openTraffic(t)
	const host = "unattributed.example"
	big := strings.Repeat("placeholder-blob-content ", (maxInlineBody/25)+10)
	tr.record(newFlow(host, "GET", "/a", nil, []byte(big), withRespType("text/plain")))
	id := onlyExchangeID(t, tr)
	var hash string
	if err := tr.db.QueryRow(`SELECT resp_blob FROM exchange_bodies WHERE id=?`, id).Scan(&hash); err != nil || hash == "" {
		t.Fatalf("fixture did not spill to a blob: %q %v", hash, err)
	}

	ctx := context.Background()
	if out, isErr := callTrafficTool(t, tr, ctx, "traffic_search", map[string]any{"host": host}); !isErr && strings.Contains(out, id) {
		t.Errorf("traffic_search listed an exchange no task owns: %s", out)
	}
	if out, isErr := callTrafficTool(t, tr, ctx, "traffic_get", map[string]any{"id": id}); !isErr || strings.Contains(out, "placeholder-blob-content") {
		t.Errorf("traffic_get returned an exchange no task owns (error=%v): %.120s", isErr, out)
	}
	if out, isErr := callTrafficTool(t, tr, ctx, "traffic_blob", map[string]any{"hash": hash}); !isErr || strings.Contains(out, "placeholder-blob-content") {
		t.Errorf("traffic_blob returned a body no task owns (error=%v): %.120s", isErr, out)
	}
}
