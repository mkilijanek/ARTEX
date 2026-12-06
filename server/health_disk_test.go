package server

import (
	"encoding/json"
	"net/http/httptest"
	"testing"

	"github.com/mkilijanek/artex/diskguard"
)

func TestHealthReportsDegradedDiskWithoutFailingLiveness(t *testing.T) {
	orig := diskHealth
	defer func() { diskHealth = orig }()
	diskHealth = func() *diskguard.Report {
		return &diskguard.Report{State: diskguard.Critical, Paths: []diskguard.Usage{{Path: "/", TotalB: 100, FreeB: 1, FreePct: 1, State: diskguard.Critical}}}
	}
	w := httptest.NewRecorder()
	(&Server{}).health(w, httptest.NewRequest("GET", "/api/health", nil))
	if w.Code != 200 {
		t.Fatalf("liveness must stay 200, got %d", w.Code)
	}
	var out struct {
		OK     bool   `json:"ok"`
		Status string `json:"status"`
		Disk   struct {
			State string `json:"state"`
			Paths []struct {
				Path    string  `json:"path"`
				FreePct float64 `json:"free_pct"`
			} `json:"paths"`
		} `json:"disk"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if !out.OK || out.Status != "degraded" || out.Disk.State != "critical" || len(out.Disk.Paths) != 1 || out.Disk.Paths[0].FreePct != 1 {
		t.Fatalf("%s", w.Body.String())
	}

	diskHealth = func() *diskguard.Report { return nil } // probe failed: omitted, still healthy
	w = httptest.NewRecorder()
	(&Server{}).health(w, httptest.NewRequest("GET", "/api/health", nil))
	var plain map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &plain)
	if plain["ok"] != true || plain["disk"] != nil || plain["status"] != nil {
		t.Fatalf("%s", w.Body.String())
	}
}
