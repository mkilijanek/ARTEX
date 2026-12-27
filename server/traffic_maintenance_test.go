package server

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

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
