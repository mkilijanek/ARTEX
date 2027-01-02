package server

import (
	"context"
	"strings"
	"testing"

	"github.com/mkilijanek/artex/traffic"
)

// GHSA-g4mw-cg56-22h8 with GHSA-g669: traffic reads take the caller task scope recorded for a
// trigger-created conversation, so every turn of it (follow-ups included) and a merged run reach
// exactly the tasks that fired it; a trigger conversation with no task, or without its record,
// reads nothing; an operator conversation gets no agent traffic access.
func TestTrafficReadsFollowTheTriggerScope(t *testing.T) {
	s, a, b, c, _ := delegateScopeFixture(t)
	s.m.traffic.SetReadScope(trafficReadTask)
	if err := s.m.SetTrafficEnabled(true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.m.SetTrafficEnabled(false) })
	seed := func(id string, task int64) {
		t.Helper()
		if _, err := s.m.traffic.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path,task_id) VALUES(?,1,'trigger.local','GET','/','http://trigger.local/',200,'text/plain',0,2,'',?)`, id, task); err != nil {
			t.Fatal(err)
		}
		if _, err := s.m.traffic.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,resp_head,req_body,resp_body) VALUES(?,'GET / HTTP/1.1','HTTP/1.1 200 OK',?,?)`, id, []byte{}, []byte("ok")); err != nil {
			t.Fatal(err)
		}
	}
	seed("1700000001-0001", a)
	seed("1700000001-0002", b)
	seed("1700000001-0003", c)
	seed("1700000001-0004", 0)
	all := []string{"1700000001-0001", "1700000001-0002", "1700000001-0003", "1700000001-0004"}

	conv := func(title string, ids []int64, record bool) context.Context {
		t.Helper()
		cv, err := s.m.pg.CreateConversation("reporter", title, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.m.pg.DeleteConversation(cv.ID) })
		if record {
			if err := s.bindTriggeredConversation(cv.ID, ids); err != nil {
				t.Fatal(err)
			}
		}
		// Each turn, the first and any follow-up, loads the scope again from the record.
		return s.withConversationTaskScope(context.Background(), cv)
	}
	visible := func(ctx context.Context) []string {
		t.Helper()
		var out []string
		for _, id := range all {
			r, err := workflowTool(t, s.m.traffic.Tools(), "traffic_get").Call(ctx, []byte(`{"id":"`+id+`"}`), nil)
			if err != nil {
				t.Fatal(err)
			}
			if !r.IsError {
				out = append(out, id)
			}
		}
		return out
	}
	evidence := func(ctx context.Context) []string {
		var out []string
		for _, id := range all {
			if s.m.traffic.ReadEvidence(ctx, []string{id}, func(traffic.EvidenceExchange) error { return nil }) == nil {
				out = append(out, id)
			}
		}
		return out
	}
	for _, tc := range []struct {
		name     string
		ctx      context.Context
		tools    []string
		evidence []string
	}{
		{"single trigger, first turn", conv("Finding trigger · a", []int64{a}, true), []string{all[0]}, []string{all[0]}},
		{"single trigger, follow-up turn", conv("Finding trigger · a again", []int64{a}, true), []string{all[0]}, []string{all[0]}},
		{"merged run of a and b", conv("Merged triggers · task#1 · 2 items", []int64{a, b}, true), all[:2], all[:2]},
		{"trigger for no task", conv("Scheduled trigger · interval", nil, true), nil, nil},
		{"trigger without its record", conv("Finding trigger · old", nil, false), nil, nil},
		{"operator conversation", conv("my notes", nil, false), nil, all},
		{"task run of c", taskBoundCtx(c), []string{all[2]}, []string{all[2]}},
	} {
		if got := visible(tc.ctx); strings.Join(got, ",") != strings.Join(tc.tools, ",") {
			t.Errorf("%s: traffic tools see %v, want %v", tc.name, got, tc.tools)
		}
		if got := evidence(tc.ctx); strings.Join(got, ",") != strings.Join(tc.evidence, ",") {
			t.Errorf("%s: evidence reads %v, want %v", tc.name, got, tc.evidence)
		}
	}
}
