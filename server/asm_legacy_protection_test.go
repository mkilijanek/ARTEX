package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// Owner decision Q-R of 2026-12-26 on #675: the protection of the originals of a schedule that v0.8.9m imported with
// runs_truncated > 0 is shown to an admin and removed only by the explicit, authorized and audited release action. An
// analyst is refused and changes nothing; the release needs {"confirm": true}; every attempt writes one [audit] line
// naming the operator, the schedule, what was protected and the outcome, never artifact content.
func TestASMLegacyProtectionReleaseIsAdminOnlyAndAudited(t *testing.T) {
	f := newASMFixture(t, "")
	restoreTestAdmin(t, f.s.m.pg)
	ctx := context.Background()
	pg := f.s.m.pg
	sid := f.sched.ID
	started := time.Date(2026, 12, 8, 2, 0, 0, 0, time.UTC)
	seen := started.Add(time.Minute)
	www := []asm.Asset{{Host: "www.example.test", IPs: []string{"192.0.2.1"}, Ownership: asm.OwnershipOwned, FirstSeen: seen, LastSeen: seen}}
	legacyServerRun(t, f.s, sid, started, www, nil)
	doc, err := asm.MarshalAssets(www)
	if err != nil {
		t.Fatal(err)
	}
	cut := legacyServerRun(t, f.s, sid, started.Add(7*24*time.Hour), nil, doc[:len(doc)-3])
	if _, err := pg.Exec(`UPDATE asm_run_artifacts SET truncated = true WHERE run_id = $1`, cut.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Exec(`INSERT INTO asm_legacy_imports (schedule_id, counts, over_cap) VALUES ($1, '{"runs_imported":1,"runs_truncated":1}'::jsonb, false)`, sid); err != nil {
		t.Fatal(err)
	}
	path := fmt.Sprintf("/api/asm/schedules/%d/legacy-protection", sid)
	state := func() db.ASMLegacyTruncatedProtection {
		t.Helper()
		w := f.request("GET", path, "")
		if w.Code != 200 {
			t.Fatalf("GET %s: %d %s", path, w.Code, w.Body)
		}
		var v asmLegacyProtectionView
		if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
			t.Fatal(err)
		}
		return v.TruncatedOriginals
	}
	if st := state(); !st.Protected || st.Artifacts != 2 || st.RunsTruncated != 1 || st.Release != nil {
		t.Fatalf("state %+v, want 2 protected originals", st)
	}

	_, analystTok := makeTestAnalyst(t, f.s, "qr-analyst")
	asAnalyst := func(method, p, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, p, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+analystTok)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		f.s.Handler().ServeHTTP(w, r)
		return w
	}
	logged := captureLog(t, func() {
		if w := asAnalyst("POST", path+"/release", `{"confirm":true}`); w.Code != 403 {
			t.Errorf("analyst release: %d, want 403", w.Code)
		}
		if w := asAnalyst("GET", path, ""); w.Code != 403 {
			t.Errorf("analyst read: %d, want 403", w.Code)
		}
		for _, body := range []string{"", `{}`, `{"confirm":false}`, `{"confirm":"yes"}`, `{"confirm":true,"x":1}`} {
			if w := f.request("POST", path+"/release", body); w.Code != 400 && w.Code != 415 {
				t.Errorf("release with body %q: %d, want 400", body, w.Code)
			}
		}
	})
	// The analyst never reaches the handler (the admin route refuses it); each unconfirmed admin attempt is audited.
	if n := strings.Count(logged, "[audit] asm legacy-protection release:"); n != 5 || strings.Count(logged, "result=unconfirmed") != 5 {
		t.Errorf("%d audit lines for the 5 unconfirmed attempts, want 5 with result=unconfirmed:\n%s", n, logged)
	}
	if st := state(); !st.Protected || st.Release != nil {
		t.Fatalf("a refused release changed the state: %+v", st)
	}
	if pr, err := pg.PruneASMArtifacts(ctx, sid, 1, 0); err != nil || pr.TruncatedOriginalsKept != 1 {
		t.Fatalf("prune before the release: %+v %v, want the older original kept", pr, err)
	}

	logged = captureLog(t, func() {
		w := f.request("POST", path+"/release", `{"confirm":true}`)
		if w.Code != 200 {
			t.Fatalf("admin release: %d %s", w.Code, w.Body)
		}
		var got db.ASMLegacyTruncatedProtection
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got.Protected || got.Artifacts != 0 || got.Release == nil || got.Release.Artifacts != 2 || got.Release.ReleasedBy != "ARTEX" {
			t.Errorf("release response %+v, want the state after the release", got)
		}
		if w := f.request("POST", path+"/release", `{"confirm":true}`); w.Code != 409 {
			t.Errorf("second release: %d, want 409", w.Code)
		}
	})
	for _, want := range []string{
		fmt.Sprintf("[audit] asm legacy-protection release: schedule=%d operator=ARTEX ", sid),
		"runs_truncated=1 artifacts=2 ", "result=ok",
		"result=already_released",
	} {
		if !strings.Contains(logged, want) {
			t.Errorf("audit log lacks %q:\n%s", want, logged)
		}
	}
	if strings.Contains(logged, "www.example.test") {
		t.Errorf("the audit line quotes artifact content:\n%s", logged)
	}
	st := state()
	if st.Protected || st.Release == nil || st.Release.ReleasedBy != "ARTEX" || st.Release.Artifacts != 2 {
		t.Errorf("state after the release: %+v", st)
	}
	if pr, err := pg.PruneASMArtifacts(ctx, sid, 1, 0); err != nil || pr.TruncatedOriginalsKept != 0 || pr.Deleted != 1 {
		t.Errorf("prune after the release: %+v %v, want the older original deleted", pr, err)
	}

	// A schedule without protection, and a missing one.
	other, err := pg.CreateASMSchedule(ctx, db.ASMScheduleInput{Name: f.sched.Name + "-plain", Cron: "0 2 * * 1", Timezone: "UTC", WindowStart: "01:00",
		WindowEnd: "05:00", Scope: json.RawMessage(asmTestScope), Limits: json.RawMessage(`{"user_agent":"ASM-agent/1.0 (+mailto:soc@asm-t.example)"}`)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM asm_schedules WHERE id=$1`, other.ID) })
	if w := f.request("POST", fmt.Sprintf("/api/asm/schedules/%d/legacy-protection/release", other.ID), `{"confirm":true}`); w.Code != 409 {
		t.Errorf("release of a schedule without protection: %d, want 409", w.Code)
	}
	if w := f.request("POST", "/api/asm/schedules/999999999/legacy-protection/release", `{"confirm":true}`); w.Code != 404 {
		t.Errorf("release of a missing schedule: %d, want 404", w.Code)
	}
}
