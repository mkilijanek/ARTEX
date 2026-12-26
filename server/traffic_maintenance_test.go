package server

import (
	"encoding/json"
	"testing"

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
