package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/mkilijanek/artex/chatbridge"
	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/intercept"
)

// GHSA-hx8x / CVE-2026-162821: the approval excerpt is the tool input, which is serialized JSON. A credential inside
// a JSON string is written with escaped quotes (\"password\":\"...\"), a value that holds JSON is encoded twice, and
// a task credential that contains a quote is stored escaped. None of them may reach the chat.

// excerptRig is an approval rig on a bridge with excerpts on, whose task carries a stored credential.
func excerptRig(t *testing.T, password string) (*approvalRig, string) {
	t.Helper()
	s, task, fake := bridgeCommandServer(t)
	r := &approvalRig{s: s, fake: fake, kind: fakeBridgeKind}
	r.trust = &trustBridge{plainBridge: plainBridge{fake}, state: chatbridge.TrustTrusted}
	s.chatBridges.transport = func(kind string) (chatbridge.Transport, bool) { return r.trust, kind == fakeBridgeKind }
	r.configure(t, []string{"100"}, true)
	t.Cleanup(func() { _, _ = s.m.pg.Exec(`DELETE FROM intercept_pending WHERE agent_name='approval-test'`) })
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	if _, err := s.m.PG().UpsertTaskCredential(tid, db.TaskCredentialInput{Domain: "app.example", Username: "admin", Password: password, Source: "user"}); err != nil {
		t.Fatal(err)
	}
	return r, task.ID
}

// excerptOf offers input as a task's pending request and returns the excerpt between << and >> ("" when none).
func (r *approvalRig) excerptOf(t *testing.T, taskID, tool, input string) (push, excerpt string) {
	t.Helper()
	id := r.pending(t, tool, input)
	r.s.offerApprovalTo(context.Background(), r.kind, intercept.PendingInfo{ID: id, TaskID: taskID, ToolName: tool, Input: []byte(input)})
	push = r.lastPush(t)
	start, end := strings.Index(push, "<<"), strings.LastIndex(push, ">>")
	if start >= 0 && end > start {
		excerpt = push[start+2 : end]
	}
	return push, excerpt
}

func jsonOf(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestApprovalExcerptMasksEscapedNestedAndTaskSecrets(t *testing.T) {
	const taskSecret = `pa"ss-W0rd\9`
	r, taskID := excerptRig(t, taskSecret)
	inner := jsonOf(t, map[string]any{"Auth": map[string]any{"PassWord": "SENTINEL-B2"}})
	cases := []struct {
		name, input string
		leaks       []string
	}{
		{"escaped JSON inside a shell command",
			jsonOf(t, map[string]string{"command": `curl -d '{"password":"SENTINEL-A1"}' http://127.0.0.1:9/login`}),
			[]string{"SENTINEL-A1"}},
		{"double-encoded nested JSON with mixed-case keys",
			jsonOf(t, map[string]string{"body": inner}),
			[]string{"SENTINEL-B2"}},
		{"triple-encoded JSON",
			jsonOf(t, map[string]string{"body": jsonOf(t, map[string]string{"wrapped": jsonOf(t, map[string]string{"client_secret": "SENTINEL-T3"})})}),
			[]string{"SENTINEL-T3"}},
		{"header map",
			jsonOf(t, map[string]any{"url": "http://127.0.0.1:9/", "Headers": map[string]string{"Proxy-Authorization": "Basic SENTINEL-H4", "Cookie": "a=SENTINEL-H5"}}),
			[]string{"SENTINEL-H4", "SENTINEL-H5"}},
		{"header list in a string",
			jsonOf(t, map[string]any{"headers": []string{"X-Auth-Token: SENTINEL-H6"}}),
			[]string{"SENTINEL-H6"}},
		{"name/value header pair",
			jsonOf(t, map[string]any{"headers": []map[string]string{{"name": "Authorization", "value": "SENTINEL-H7"}}}),
			[]string{"SENTINEL-H7"}},
		// Review of #903 (G1).
		{"short key pass", `{"user":"admin","pass":"SENTINEL-P1"}`, []string{"SENTINEL-P1"}},
		{"key with a space", `{"Api Key":"SENTINEL-P2"}`, []string{"SENTINEL-P2"}},
		{"unterminated escaped quote",
			jsonOf(t, map[string]string{"command": `echo {\"password\":\"SENTINEL-P3 tail`}),
			[]string{"SENTINEL-P3"}},
		{"mysql inline password", jsonOf(t, map[string]string{"command": "mysql -h 127.0.0.1 -pSENTINEL-P4 lab"}), []string{"SENTINEL-P4"}},
		{"task credential with a quote, escaped by JSON",
			jsonOf(t, map[string]string{"note": "log in as admin / " + taskSecret + " now"}),
			[]string{taskSecret, `W0rd`}},
		{"task credential inside escaped JSON in a string",
			jsonOf(t, map[string]string{"command": "curl -d '" + jsonOf(t, map[string]string{"user": "admin", "pw": taskSecret}) + "' http://127.0.0.1:9/"}),
			[]string{"W0rd"}},
	}
	for _, c := range cases {
		push, ex := r.excerptOf(t, taskID, "Bash", c.input)
		for _, leak := range c.leaks {
			if strings.Contains(push, leak) {
				t.Errorf("%s: %q leaked in the push %q", c.name, leak, push)
			}
		}
		_ = ex
	}
}

func TestApprovalExcerptKeepsOrdinaryInputAndFailsClosed(t *testing.T) {
	r, taskID := excerptRig(t, "Correct-Horse-9")
	_, ex := r.excerptOf(t, taskID, "Bash", jsonOf(t, map[string]string{"command": "nmap -sV 127.0.0.1", "description": "service scan of the lab host"}))
	if !strings.Contains(ex, "nmap -sV 127.0.0.1") || !strings.Contains(ex, "service scan of the lab host") {
		t.Fatalf("an ordinary input lost its excerpt: %q", ex)
	}
	// Input that is not JSON cannot be masked on its structure: no excerpt, the rest of the push stays.
	// (The stored row needs valid JSON; the pushed input is what the excerpt is made of.)
	id := r.pending(t, "Bash", `{}`)
	r.s.offerApprovalTo(context.Background(), r.kind, intercept.PendingInfo{ID: id, TaskID: taskID, ToolName: "Bash", Input: []byte(`{"command": "curl -d '{\"password\":\"SENTINEL-X9\"`)})
	push := r.lastPush(t)
	if strings.Contains(push, "<<") || strings.Contains(push, "SENTINEL-X9") {
		t.Fatalf("an unparsable input was excerpted: %q", push)
	}
	if !strings.Contains(push, fmt.Sprintf("/deny %d", id)) {
		t.Fatalf("the push lost its block line: %q", push)
	}
}

// Pushes for several requests at once share the bridge, the code key and the masking; -race checks them.
func TestApprovalExcerptConcurrentPushes(t *testing.T) {
	r, taskID := excerptRig(t, "Correct-Horse-9")
	input := jsonOf(t, map[string]string{"command": `curl -d '{"password":"SENTINEL-R1"}' http://127.0.0.1:9/`})
	var wg sync.WaitGroup
	for range 8 {
		id := r.pending(t, "Bash", input)
		wg.Add(1)
		go func() {
			defer wg.Done()
			r.s.offerApprovalTo(context.Background(), r.kind, intercept.PendingInfo{ID: id, TaskID: taskID, ToolName: "Bash", Input: []byte(input)})
		}()
	}
	wg.Wait()
	r.fake.mu.Lock()
	defer r.fake.mu.Unlock()
	if len(r.fake.sent["100"]) != 8 {
		t.Fatalf("pushed %d, want 8", len(r.fake.sent["100"]))
	}
	for _, m := range r.fake.sent["100"] {
		if strings.Contains(m, "SENTINEL-R1") {
			t.Fatalf("leaked under concurrency: %q", m)
		}
	}
}

// GHSA-6rjm: an excerpt that the filter changed (a value masked, code dropped, the text cut) must say so, and the
// push must then not offer Allow in the chat: the person would allow something they were not shown. Block stays.
func TestIncompleteApprovalExcerptSaysSoAndWithholdsAllow(t *testing.T) {
	r, taskID := excerptRig(t, "Correct-Horse-9")
	cases := []struct{ name, input string }{
		{"cookie header followed by more input", jsonOf(t, map[string]string{"command": "curl -H 'cookie: a=b' http://127.0.0.1:9/ && echo tail-of-the-command"})},
		{"secret key", jsonOf(t, map[string]string{"command": "id", "password": "hunter2hunter2"})},
		{"fenced code", jsonOf(t, map[string]string{"command": "```rm -rf /tmp/x```"})},
		{"longer than the cut", jsonOf(t, map[string]string{"command": "echo " + strings.Repeat("x", 600)})},
		{"task credential", jsonOf(t, map[string]string{"command": "login admin Correct-Horse-9"})},
		{"escaped secret", jsonOf(t, map[string]string{"command": `curl -d '{"password":"SENTINEL-A1"}' http://127.0.0.1:9/`})},
	}
	for _, c := range cases {
		push, ex := r.excerptOf(t, taskID, "Bash", c.input)
		if ex == "" || !strings.Contains(push, approvalExcerptIncompleteNote) {
			t.Errorf("%s: no explicit incomplete note: %q", c.name, push)
		}
		if strings.Contains(push, "/allow") {
			t.Errorf("%s: Allow offered on an incomplete excerpt: %q", c.name, push)
		}
		if !strings.Contains(push, "/deny ") {
			t.Errorf("%s: Block missing: %q", c.name, push)
		}
	}
	// An excerpt shown whole keeps Allow and carries no note.
	push, ex := r.excerptOf(t, taskID, "Bash", jsonOf(t, map[string]string{"command": "id"}))
	if !strings.Contains(ex, `"command":"id"`) || strings.Contains(push, approvalExcerptIncompleteNote) || !allowLineRe.MatchString(push) {
		t.Fatalf("a complete excerpt lost Allow or got the note: %q", push)
	}
}

func TestIncompleteApprovalExcerptHasNoAllowButton(t *testing.T) {
	r := newApprovalRig(t, true)
	r.configure(t, []string{"100"}, true)
	input := jsonOf(t, map[string]string{"command": "curl -H 'cookie: a=b' http://127.0.0.1:9/ && echo tail"})
	id := r.pending(t, "Bash", input)
	r.offer(t, id, "Bash", input, 0)
	r.fake.mu.Lock()
	defer r.fake.mu.Unlock()
	if len(r.fake.buttons) != 1 {
		t.Fatalf("%d button messages", len(r.fake.buttons))
	}
	msg := r.fake.buttons[0]
	for _, row := range msg.rows {
		for _, b := range row {
			if strings.HasPrefix(b.Data, approvalCallbackPrefix+"a:") {
				t.Fatalf("Allow button on an incomplete excerpt: %+v", msg.rows)
			}
		}
	}
	if len(msg.rows) != 1 || len(msg.rows[0]) != 1 || msg.rows[0][0].Data != fmt.Sprintf("ap:d:%d", id) {
		t.Fatalf("want only the Block button: %+v", msg.rows)
	}
	if !strings.Contains(msg.text, approvalExcerptIncompleteNote) || strings.Contains(msg.text, "buttons below") && !strings.Contains(msg.text, "Block") {
		t.Fatalf("button push text: %q", msg.text)
	}
}
