package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/artex/db"
)

func TestASMAPIExtractNotFoundIsNotAnOperation(t *testing.T) {
	u, _ := url.Parse("http://www.asm-t.example/.env")
	for _, st := range []int{404, 405, 410, 501} {
		r := &asmHTTPResp{Status: st, Header: fixtureHeader("application/json"), Body: []byte(`{"error":"not found"}`)}
		if obs, note := asmAPIExtract(context.Background(), 7, "www.asm-t.example", u, r); obs != nil || note != "status_not_operation" {
			t.Errorf("status %d: %v %q", st, obs, note)
		}
	}
	for _, st := range []int{200, 301, 400, 401, 403, 422} {
		r := &asmHTTPResp{Status: st, Header: fixtureHeader("application/json")}
		if obs, _ := asmAPIExtract(context.Background(), 7, "www.asm-t.example", u, r); obs == nil {
			t.Errorf("status %d produced no observation", st)
		}
	}
}

func TestASMAPIExtractDropsDynamicMapKeys(t *testing.T) {
	u, _ := url.Parse("http://www.asm-t.example/")
	var sb strings.Builder
	sb.WriteString(`{"users":{`)
	for i := 0; i < 40; i++ {
		if i > 0 {
			sb.WriteString(",")
		}
		sb.WriteString(`"` + string(rune('a'+i%26)) + string(rune('a'+i/26)) + `name":{"age":1}`)
	}
	sb.WriteString(`},"id":1,"name":"x","email":"y","active":true,"tags":[]}`)
	r := &asmHTTPResp{Status: 200, Header: fixtureHeader("application/json"), Body: []byte(sb.String())}
	obs, note := asmAPIExtract(context.Background(), 7, "www.asm-t.example", u, r)
	if obs == nil || note != "body_redacted" {
		t.Fatalf("%v %q", obs, note)
	}
	var paths []string
	for _, p := range obs.params {
		if p.Location == "body" {
			b, _ := json.Marshal(p.BodyPath)
			paths = append(paths, string(b))
		}
	}
	all := strings.Join(paths, "|")
	if strings.Contains(all, "aaname") || strings.Contains(all, `"age"`) {
		t.Fatalf("dynamic keys leaked: %s", all)
	}
	for _, want := range []string{`"users"`, `"email"`, `"active"`, `"tags"`} {
		if !strings.Contains(all, want) {
			t.Errorf("%s missing from %s", want, all)
		}
	}
}

func TestASMAPIE2ECatchAllNotFoundYieldsNoOperations(t *testing.T) {
	f := newRunFixture(t, func(in *db.ASMScheduleInput) {
		in.Scope = json.RawMessage(`{"seed_domains":["asm-t.example"],"owned_cidrs":["203.0.113.0/24"],"sensitive_paths":["/.env","/boom","/boom2"]}`)
		in.Limits = json.RawMessage(`{"user_agent":"` + asmActiveUA + `","top_ports":5}`)
	})
	f.modelOnly() // the subject is what the model's scripted probes add per run (see newASMFXFixture)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/boom2" {
			w.WriteHeader(401)
		} else {
			w.WriteHeader(404)
		}
		_, _ = w.Write([]byte(`{"error":"x"}`))
	}))
	t.Cleanup(srv.Close)
	nf := &asmNetFix{routes: map[string]string{}}
	nf.route("203.0.113.10:80", srv)
	f.s.asmRT().dial = nf.dial
	f.s.asmRT().connectTimeout = time.Second
	f.drive(func(ctx context.Context, _ *db.Conversation) error {
		return f.callAll(ctx, [][2]string{
			{"asm_ct_lookup", `{"domain":"asm-t.example"}`},
			{"asm_record_asset", `{"host":"www.asm-t.example"}`},
			{"asm_path_check", `{"host":"www.asm-t.example","scheme":"http","index":0}`},
			{"asm_path_check", `{"host":"www.asm-t.example","scheme":"http","index":1}`},
			{"asm_finish_run", `{"summary":"done"}`},
		}...)
	})
	f.mustRun(ASMRunRequest{})
	if n := apiCount(t, f.s.m.pg, "asm_api_operations", f.sched.ID); n != 0 {
		t.Fatalf("404 probes produced %d operations", n)
	}
	f.drive(func(ctx context.Context, _ *db.Conversation) error {
		return f.callAll(ctx, [][2]string{
			{"asm_record_asset", `{"host":"www.asm-t.example"}`},
			{"asm_path_check", `{"host":"www.asm-t.example","scheme":"http","index":2}`},
			{"asm_finish_run", `{"summary":"done"}`},
		}...)
	})
	f.mustRun(ASMRunRequest{})
	if n := apiCount(t, f.s.m.pg, "asm_api_operations", f.sched.ID); n != 1 {
		t.Fatalf("401 probe produced %d operations", n)
	}
}
