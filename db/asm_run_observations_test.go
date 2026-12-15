package db

import (
	"context"
	"testing"
	"time"
)

// Read side of the assets.json projection (#386 [ASM-CORE-M3], ADR 0022 C7).

// ListASMRunObservations returns one run's observations of one schedule only.
func TestASMListRunObservationsScoped(t *testing.T) {
	d, sid, runID := asmInvTestDB(t, "asm_list_run_obs")
	ctx := context.Background()
	other, err := d.CreateASMRun(ctx, ASMRun{ScheduleID: sid, Status: "running"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.RecordASMObservation(ctx, asmTestObservation(sid, runID, "www.example.test", asmT0)); err != nil {
		t.Fatal(err)
	}
	ep := asmTestEndpointObservation(sid, runID, "www.example.test", "192.0.2.10", "http", map[string]any{"status": 200}, asmT0.Add(time.Minute))
	if _, err := d.RecordASMObservation(ctx, ep); err != nil {
		t.Fatal(err)
	}
	if _, err := d.RecordASMObservation(ctx, asmTestObservation(sid, other.ID, "api.example.test", asmT0)); err != nil {
		t.Fatal(err)
	}
	got, err := d.ListASMRunObservations(ctx, sid, runID)
	if err != nil || len(got) != 2 {
		t.Fatalf("%+v %v", got, err)
	}
	if got[0].Kind != "dns_a" || got[0].EndpointKey != "" || got[1].Kind != "http" || got[1].Port != 443 || got[1].IP.String() != "192.0.2.10" ||
		got[1].Scheme != "https" || got[1].Fields["status"] != float64(200) || !got[1].ObservedAt.Equal(asmT0.Add(time.Minute)) || got[0].Host != "www.example.test" {
		t.Fatalf("rows %+v", got)
	}
	if got, err := d.ListASMRunObservations(ctx, sid+1000, runID); err != nil || len(got) != 0 {
		t.Fatalf("other schedule: %+v %v", got, err)
	}
}
