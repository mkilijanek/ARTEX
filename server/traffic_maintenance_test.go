package server

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mkilijanek/artex/db/dbtest"
	"github.com/mkilijanek/artex/traffic"
)

// TestTrafficMaintenanceStatusAndAdminAction covers the observable #656 cleanup
// states on GET /api/traffic/maintenance, GET /api/traffic and /api/stats, and
// the administrator's physical-cleanup action refusing when nothing is pending.
func TestTrafficMaintenanceStatusAndAdminAction(t *testing.T) {
	_, request := ingestServer(t)
	w := request("GET", "/api/traffic/maintenance", "")
	if w.Code != 200 {
		t.Fatalf("status: %d %s", w.Code, w.Body)
	}
	var st traffic.MaintenanceStatus
	if err := json.Unmarshal(w.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if st.LogicalSanitization != traffic.StateDone || st.IndexSanitization != traffic.StateDone ||
		st.PhysicalCleanup != traffic.StateNotNeeded || st.Recording != traffic.RecordingActive {
		t.Fatalf("fresh store status: %+v", st)
	}
	for _, path := range []string{"/api/traffic", "/api/stats"} {
		w = request("GET", path, "")
		var out map[string]json.RawMessage
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		key := "maintenance"
		if path == "/api/stats" {
			key = "traffic_maintenance"
		}
		if len(out[key]) == 0 {
			t.Errorf("%s lacks %s", path, key)
		}
	}
	w = request("POST", "/api/traffic/maintenance/physical-cleanup", "")
	if w.Code != 409 {
		t.Errorf("cleanup with nothing pending = %d, want 409", w.Code)
	}
}

// TestTrafficForcedPhysicalCleanup (#670 F1): {"force":true} reruns the
// physical cleanup on a store that reports it not needed, and the request is
// audited (actor, action, outcome). The route is admin-only (route_classes.txt).
func TestTrafficForcedPhysicalCleanup(t *testing.T) {
	s, request := ingestServer(t)
	// The test database outlives a run: start from an empty audit list.
	if err := s.m.pg.SetSetting(trafficMaintenanceAuditSetting, "[]"); err != nil {
		t.Fatal(err)
	}
	if w := request("POST", "/api/traffic/maintenance/physical-cleanup", `{"force":"yes"}`); w.Code != 400 {
		t.Errorf("malformed body = %d, want 400", w.Code)
	}
	w := request("POST", "/api/traffic/maintenance/physical-cleanup", `{"force":true}`)
	if w.Code != 202 {
		t.Fatalf("forced cleanup = %d %s, want 202", w.Code, w.Body)
	}
	deadline := time.Now().Add(30 * time.Second)
	var st traffic.MaintenanceStatus
	for time.Now().Before(deadline) {
		st = s.m.Traffic().Maintenance()
		if st.PhysicalCleanup == traffic.StateDone {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if st.PhysicalCleanup != traffic.StateDone || st.LastPhysicalCleanup == nil || st.LastPhysicalCleanup.Trigger != "admin" || st.PhysicalInvalidated != "" {
		t.Fatalf("after the forced cleanup: %+v", st)
	}
	v, ok, err := s.m.pg.GetSetting(trafficMaintenanceAuditSetting)
	if err != nil || !ok {
		t.Fatalf("audit list missing: %v", err)
	}
	var list []map[string]any
	if err := json.Unmarshal([]byte(v), &list); err != nil {
		t.Fatal(err)
	}
	var actions []string
	for _, ev := range list {
		actions = append(actions, ev["action"].(string))
		if ev["by"] == nil || ev["by"] == "" {
			t.Errorf("audit event without actor: %v", ev)
		}
	}
	if !strings.Contains(strings.Join(actions, ","), "force") {
		t.Fatalf("forced cleanup not audited: %v", list)
	}
}

// TestTrafficPhysicalCleanupRequiresAdmin (#670 delta review F4): the forced
// cleanup is refused to an analyst (403) and to an anonymous caller (401), and
// neither request changes the cleanup state, starts a cleanup or is audited.
func TestTrafficPhysicalCleanupRequiresAdmin(t *testing.T) {
	s, _ := ingestServer(t)
	if err := s.m.pg.SetSetting(trafficMaintenanceAuditSetting, "[]"); err != nil {
		t.Fatal(err)
	}
	_, analystTok := makeTestAnalyst(t, s, "fc-analyst")
	before := s.m.Traffic().Maintenance()
	for name, tc := range map[string]struct {
		token string
		want  int
	}{
		"analyst":   {analystTok, 403},
		"anonymous": {"", 401},
	} {
		r := httptest.NewRequest("POST", "/api/traffic/maintenance/physical-cleanup", strings.NewReader(`{"force":true}`))
		r.Header.Set("Content-Type", "application/json")
		if tc.token != "" {
			r.Header.Set("Authorization", "Bearer "+tc.token)
		}
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Errorf("%s: forced cleanup = %d, want %d", name, w.Code, tc.want)
		}
	}
	time.Sleep(200 * time.Millisecond) // a cleanup wrongly started would be visible by now
	after := s.m.Traffic().Maintenance()
	if after.PhysicalCleanup != before.PhysicalCleanup || after.PhysicalInvalidated != "" || after.LastPhysicalCleanup != nil {
		t.Errorf("a refused request changed the cleanup state: before %+v, after %+v", before, after)
	}
	if v, _, _ := s.m.pg.GetSetting(trafficMaintenanceAuditSetting); v != "[]" {
		t.Errorf("a refused request was audited as an action: %s", v)
	}
}

// TestTrafficMaintenanceAuditConcurrent (#731 review F1): concurrent
// physical-cleanup requests each leave exactly one audit entry (the append runs
// under a row lock), and the list keeps the newest trafficMaintenanceAuditMax.
func TestTrafficMaintenanceAuditConcurrent(t *testing.T) {
	noSeed(t)
	tmp := dbtest.TempDatabase(t, dbtest.RequireServer(t), "traffic_maint_audit")
	m, err := NewManager(t.TempDir(), "", tmp.DSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	s := &Server{m: m}
	run := func(n int) {
		t.Helper()
		var wg sync.WaitGroup
		errs := make(chan error, n)
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				r := adminReq(httptest.NewRequest("POST", "/api/traffic/maintenance/physical-cleanup", nil))
				action := "start"
				if i%2 == 0 {
					action = "force"
				}
				if err := s.auditTrafficMaintenance(r, action, nil); err != nil {
					errs <- err
				}
			}(i)
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Errorf("audit write: %v", err)
		}
	}
	list := func() []map[string]any {
		t.Helper()
		v, ok, err := s.m.pg.GetSetting(trafficMaintenanceAuditSetting)
		if err != nil || !ok {
			t.Fatalf("audit list: %q %v %v", v, ok, err)
		}
		var l []map[string]any
		if err := json.Unmarshal([]byte(v), &l); err != nil {
			t.Fatal(err)
		}
		return l
	}
	const n = 16
	run(n)
	if got := len(list()); got != n {
		t.Fatalf("%d concurrent audit writes left %d entries", n, got)
	}
	run(trafficMaintenanceAuditMax)
	if got := len(list()); got != trafficMaintenanceAuditMax {
		t.Fatalf("audit list holds %d entries, want the cap %d", got, trafficMaintenanceAuditMax)
	}
}
