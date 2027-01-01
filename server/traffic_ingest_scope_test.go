package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/traffic"
)

// GHSA-8rf2-rphq-f7j4 (#842): the extension ingest keeps only what is in the
// capture task's scope, never ARTEX's own requests, and no credentials.

func ingestAs(t *testing.T, s *Server, token, body string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest("POST", "/api/traffic/ingest", strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	return w
}

type ingestCounts struct{ Ingested, Failed, Rejected int }

func ingestResult(t *testing.T, w *httptest.ResponseRecorder) ingestCounts {
	t.Helper()
	if w.Code != 200 {
		t.Fatalf("ingest status %d: %s", w.Code, w.Body)
	}
	var c ingestCounts
	if err := json.Unmarshal(w.Body.Bytes(), &c); err != nil {
		t.Fatal(err)
	}
	return c
}

func exchangeJSON(method, rawURL string, reqHeaders, respHeaders map[string]string, reqBody, respBody string) map[string]any {
	return map[string]any{"method": method, "url": rawURL, "status": 200, "requestHeaders": reqHeaders,
		"responseHeaders": respHeaders, "requestBody": reqBody, "responseBody": respBody}
}

func ingestBody(t *testing.T, task int64, ex ...map[string]any) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"task_id": task, "exchanges": ex})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestTrafficIngestKeepsOnlyTheTaskScopeAndRedacts(t *testing.T) {
	s, _ := ingestServer(t)
	withIngestScope(t, s)
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	keep := []map[string]any{
		exchangeJSON("POST", "https://api.example.com/login",
			map[string]string{"authorization": "Bearer placeholder-target-token", "Cookie": "sid=placeholder-cookie", "x-echo": "token " + token},
			map[string]string{"set-cookie": "sid=placeholder-new-cookie", "content-type": "text/plain"},
			"user=u1&tok="+token, "welcome placeholder-body"),
		exchangeJSON("GET", "https://deep.sub.example.com/x", nil, nil, "", "sub"),
		exchangeJSON("GET", "http://192.0.2.5:8080/y", nil, nil, "", "cidr"),
	}
	// The bypass class: hosts that only look like the scope, other origins,
	// and ARTEX itself (httptest's Host is example.com, which is in scope).
	drop := []map[string]any{
		exchangeJSON("GET", "https://unrelated.test/", nil, nil, "", "x"),
		exchangeJSON("GET", "https://example.com.unrelated.test/", nil, nil, "", "x"),
		exchangeJSON("GET", "https://notexample.com/", nil, nil, "", "x"),
		exchangeJSON("GET", "https://example.co/", nil, nil, "", "x"),
		exchangeJSON("GET", "http://192.0.3.5/", nil, nil, "", "x"),
		exchangeJSON("GET", "http://[::1]/", nil, nil, "", "x"),
		exchangeJSON("GET", "http://example.com/api/tasks", map[string]string{"authorization": "Bearer " + token}, nil, "", "own"),
		exchangeJSON("GET", "https://EXAMPLE.com:8443/api/me", nil, nil, "", "own"),
	}
	c := ingestResult(t, ingestAs(t, s, token, ingestBody(t, 7, append(append([]map[string]any{}, keep...), drop...)...)))
	if c.Ingested != len(keep) || c.Rejected != len(drop) || c.Failed != 0 {
		t.Fatalf("counts = %+v, want ingested %d rejected %d", c, len(keep), len(drop))
	}
	tr := s.m.Traffic()
	if n, _ := tr.Count(); n != len(keep) {
		t.Fatalf("stored %d exchanges, want %d", n, len(keep))
	}
	rows, _, err := tr.Page(traffic.PageQuery{RespMin: -1, RespMax: -1}, 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		req, resp, err := tr.Get(row.ID)
		if err != nil {
			t.Fatal(err)
		}
		all := row.URL + "\n" + req + "\n" + resp
		for _, secret := range []string{token, "placeholder-target-token", "placeholder-cookie", "placeholder-new-cookie"} {
			if strings.Contains(all, secret) {
				t.Errorf("%s stored a credential (%.24s…): %q", row.URL, secret, all)
			}
		}
		if strings.Contains(row.URL, "/login") && (!strings.Contains(req, traffic.RedactedIngest) || !strings.Contains(resp, traffic.RedactedIngest) || !strings.Contains(resp, "welcome placeholder-body")) {
			t.Errorf("the login exchange lost its marker or its body: %q / %q", req, resp)
		}
		if strings.Contains(row.URL, "unrelated") || strings.Contains(row.URL, "/api/") {
			t.Errorf("stored an exchange outside the scope: %s", row.URL)
		}
	}
	// Stored for task 7: its agents see it, another task's do not.
	tr.SetReadScope(trafficReadTask)
	search := func(task int64) string {
		for _, tool := range tr.Tools() {
			if tool.Name() == "traffic_search" {
				res, err := tool.Call(agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: task}), []byte(`{"host":"api.example.com"}`), nil)
				if err != nil {
					t.Fatal(err)
				}
				return fmt.Sprint(res.Content)
			}
		}
		return ""
	}
	if out := search(7); !strings.Contains(out, "/login") {
		t.Errorf("task 7 does not see its ingested exchange: %s", out)
	}
	if out := search(8); strings.Contains(out, "/login") {
		t.Errorf("task 8 sees task 7's ingested exchange: %s", out)
	}
}

func TestTrafficIngestPreconditions(t *testing.T) {
	s, _ := ingestServer(t)
	withIngestScope(t, s)
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	one := exchangeJSON("GET", "https://api.example.com/", nil, nil, "", "x")
	if w := ingestAs(t, s, token, ingestBody(t, 0, one)); w.Code != 400 {
		t.Errorf("no task_id: status %d, want 400", w.Code)
	}
	if c := ingestResult(t, ingestAs(t, s, token, ingestBody(t, 8, one))); c.Ingested != 0 || c.Rejected != 1 {
		t.Errorf("a task with an empty scope stored %+v", c)
	}
	prev := ingestTaskScope
	ingestTaskScope = func(*Server, int64) ([]string, []string, error) { return nil, nil, errors.New("unavailable") }
	if w := ingestAs(t, s, token, ingestBody(t, 7, one)); w.Code != 409 {
		t.Errorf("unreadable scope: status %d, want 409", w.Code)
	}
	ingestTaskScope = prev
	s.m.trafficOn = false
	if w := ingestAs(t, s, token, ingestBody(t, 7, one)); w.Code != 409 {
		t.Errorf("capture off: status %d, want 409", w.Code)
	}
	if n, _ := s.m.Traffic().Count(); n != 0 {
		t.Fatalf("stored %d exchanges; want 0", n)
	}
	s.m.trafficOn = true
	if c := ingestResult(t, ingestAs(t, s, token, ingestBody(t, 7, one))); c.Ingested != 1 {
		t.Errorf("the legitimate capture was not stored: %+v", c)
	}
}

// TestTrafficIngestConcurrentTasks posts batches for two tasks at once, under
// -race: each exchange lands on its own task.
func TestTrafficIngestConcurrentTasks(t *testing.T) {
	s, _ := ingestServer(t)
	prev := ingestTaskScope
	ingestTaskScope = func(_ *Server, taskID int64) ([]string, []string, error) {
		return []string{fmt.Sprintf("t%d.example.org", taskID)}, nil, nil
	}
	t.Cleanup(func() { ingestTaskScope = prev })
	s.m.trafficOn = true
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for _, task := range []int64{7, 8} {
		for i := 0; i < 3; i++ {
			wg.Add(1)
			go func(task int64, i int) {
				defer wg.Done()
				body := ingestBody(t, task,
					exchangeJSON("GET", fmt.Sprintf("https://t%d.example.org/%d", task, i), nil, nil, "", "x"),
					exchangeJSON("GET", fmt.Sprintf("https://t%d.example.org/%d", 15-task, i), nil, nil, "", "x"))
				if w := ingestAs(t, s, token, body); w.Code != 200 {
					t.Errorf("status %d", w.Code)
				}
			}(task, i)
		}
	}
	wg.Wait()
	db := s.m.Traffic().DB()
	for _, task := range []int64{7, 8} {
		var own, other int
		if err := db.QueryRow(`SELECT count(*) FROM exchanges WHERE task_id=? AND host=?`, task, fmt.Sprintf("t%d.example.org", task)).Scan(&own); err != nil {
			t.Fatal(err)
		}
		if err := db.QueryRow(`SELECT count(*) FROM exchanges WHERE task_id=? AND host<>?`, task, fmt.Sprintf("t%d.example.org", task)).Scan(&other); err != nil {
			t.Fatal(err)
		}
		if own != 3 || other != 0 {
			t.Errorf("task %d: %d own, %d other exchanges; want 3 and 0", task, own, other)
		}
	}
}
