package db

import (
	"context"
	"errors"
	"testing"

	"github.com/mkilijanek/artex/asm"
)

// Tests of the scoped reads of the API inventory (issue #324 slice 1). They need PostgreSQL (ARTEX_PG_DSN).

func TestAPIInventoryReadsAreScopedAndPaged(t *testing.T) {
	d := apiTestDB(t, "apiread")
	ctx := context.Background()
	a, b := apiTestSchedule(t, d, "read-a"), apiTestSchedule(t, d, "read-b")

	// Empty schedule: empty pages, unknown coverage.
	if rows, next, err := d.ListAPIOrigins(ctx, a, "", 0); err != nil || len(rows) != 0 || next != "" {
		t.Fatalf("empty origins = %v %q %v", rows, next, err)
	}
	if c, err := d.APIInventoryCoverageOf(ctx, a); err != nil || c.Status != "unknown" || c.Operations != 0 {
		t.Fatalf("empty coverage = %+v %v", c, err)
	}

	if _, err := d.IngestAPIRevision(ctx, apiTestRevision(a, "spec1", "r1", "complete", "specification", 5)); err != nil {
		t.Fatal(err)
	}
	if _, err := d.IngestAPIRevision(ctx, apiTestRevision(a, "obs1", "o1", "partial", "observation", 2)); err != nil {
		t.Fatal(err)
	}
	if _, err := d.IngestAPIRevision(ctx, apiTestRevision(b, "specB", "rb", "complete", "specification", 1)); err != nil {
		t.Fatal(err)
	}

	origins, _, err := d.ListAPIOrigins(ctx, a, "", 0)
	if err != nil || len(origins) != 1 || origins[0].Host != "api.example.test" {
		t.Fatalf("origins = %+v %v", origins, err)
	}
	services, _, err := d.ListAPIServices(ctx, a, "", 0)
	if err != nil || len(services) != 1 || services[0].ID != "svc1" || services[0].Operations != 7 {
		t.Fatalf("services = %+v %v", services, err)
	}
	sources, _, err := d.ListAPISources(ctx, a, "", 1)
	if err != nil || len(sources) != 1 || sources[0].ID != "obs1" || sources[0].LatestCoverage != "partial" {
		t.Fatalf("sources page 1 = %+v %v", sources, err)
	}
	c, err := d.APIInventoryCoverageOf(ctx, a)
	if err != nil || c.Status != "partial" || c.Sources["complete"] != 1 || c.Sources["partial"] != 1 || c.Operations != 7 {
		t.Fatalf("coverage = %+v %v", c, err)
	}
	if cb, _ := d.APIInventoryCoverageOf(ctx, b); cb.Status != "latest_revisions_complete" || cb.Operations != 1 {
		t.Fatalf("coverage of b = %+v", cb)
	}

	// Pagination of the operations is stable and complete.
	all, _, err := d.ListAPIOperations(ctx, a, "", 0)
	if err != nil || len(all) != 7 {
		t.Fatalf("all = %d %v", len(all), err)
	}
	var walked []string
	after := ""
	for i := 0; i < 10; i++ {
		rows, next, err := d.ListAPIOperations(ctx, a, after, 3)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rows {
			walked = append(walked, r.ID)
		}
		if next == "" {
			break
		}
		after = next
	}
	if len(walked) != len(all) {
		t.Fatalf("walked %d of %d", len(walked), len(all))
	}
	for i := range all {
		if walked[i] != all[i].ID {
			t.Fatalf("page walk differs at %d", i)
		}
	}

	// Another schedule's ids are not found.
	bOps, _, _ := d.ListAPIOperations(ctx, b, "", 0)
	if _, err := d.GetAPIOperation(ctx, a, bOps[0].ID); !errors.Is(err, ErrAPINotFound) {
		t.Fatalf("cross-schedule operation = %v", err)
	}
	if _, err := d.GetAPIOperation(ctx, b, bOps[0].ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.GetAPISourceRevision(ctx, a, "specB", "rb"); !errors.Is(err, ErrAPINotFound) {
		t.Fatalf("cross-schedule revision = %v", err)
	}
	if ok, err := d.APISourceExists(ctx, a, "specB"); err != nil || ok {
		t.Fatalf("cross-schedule source = %v %v", ok, err)
	}
	if obs, _, err := d.ListAPIOperationObservations(ctx, a, all[0].ID, APIObservationCursor{}, 0); err != nil || len(obs) == 0 || obs[0].EvidenceRef == "" {
		t.Fatalf("observations = %+v %v", obs, err)
	}

	// Malformed cursors.
	if _, _, err := d.ListAPIOrigins(ctx, a, "x'; --", 0); !errors.Is(err, ErrAPICursor) {
		t.Fatalf("origin cursor = %v", err)
	}
	if _, _, err := d.ListAPIServices(ctx, a, "bad cursor", 0); !errors.Is(err, ErrAPICursor) {
		t.Fatalf("service cursor = %v", err)
	}
	if _, _, err := d.ListAPISources(ctx, a, "bad/cursor", 0); !errors.Is(err, ErrAPICursor) {
		t.Fatalf("source cursor = %v", err)
	}
	if _, _, err := d.ListAPIOperationObservations(ctx, a, all[0].ID, APIObservationCursor{SourceID: "s"}, 0); !errors.Is(err, ErrAPICursor) {
		t.Fatalf("observation cursor = %v", err)
	}
}

func TestAPIInventoryProjectionSnapshot(t *testing.T) {
	d := apiTestDB(t, "apiproj")
	ctx := context.Background()
	a, b := apiTestSchedule(t, d, "proj-a"), apiTestSchedule(t, d, "proj-b")
	in := apiTestRevision(a, "spec1", "r1", "complete", "specification", 4)
	for i := range in.Parameters {
		in.Parameters[i].EvidenceRef = "pev"
	}
	if _, err := d.IngestAPIRevision(ctx, in); err != nil {
		t.Fatal(err)
	}
	if _, err := d.IngestAPIRevision(ctx, apiTestRevision(b, "spec1", "r1", "complete", "specification", 2)); err != nil {
		t.Fatal(err)
	}
	snap, err := d.LoadAPIProjection(ctx, a, APIProjectionSelection{}, 100, 100)
	if err != nil || len(snap.Operations) != 4 || len(snap.Parameters) != 4 || len(snap.Origins) != 1 || snap.OperationsTruncated || snap.ParametersTruncated {
		t.Fatalf("snapshot = %+v %v", snap, err)
	}
	for _, o := range snap.Operations {
		if o.SourceID != "spec1" || o.EvidenceRef == "" || o.OriginID != snap.Origins[0].ID {
			t.Fatalf("operation evidence = %+v", o)
		}
	}
	// The bounds cut by id and say so.
	cut, err := d.LoadAPIProjection(ctx, a, APIProjectionSelection{}, 2, 1)
	if err != nil || len(cut.Operations) != 2 || !cut.OperationsTruncated || len(cut.Parameters) != 1 || !cut.ParametersTruncated {
		t.Fatalf("bounded snapshot = %+v %v", cut, err)
	}
	if cut.Operations[0].ID != snap.Operations[0].ID || cut.Operations[1].ID != snap.Operations[1].ID {
		t.Fatal("the bound does not keep the first operations by id")
	}
	// One operation: only it and its parameters; one of another schedule: nothing.
	one, err := d.LoadAPIProjection(ctx, a, APIProjectionSelection{OperationID: snap.Operations[2].ID}, 100, 100)
	if err != nil || len(one.Operations) != 1 || len(one.Parameters) != 1 || one.Parameters[0].OperationID != snap.Operations[2].ID {
		t.Fatalf("selected = %+v %v", one, err)
	}
	bSnap, _ := d.LoadAPIProjection(ctx, b, APIProjectionSelection{}, 100, 100)
	foreign, err := d.LoadAPIProjection(ctx, a, APIProjectionSelection{OperationID: bSnap.Operations[0].ID}, 100, 100)
	if err != nil || len(foreign.Operations) != 0 || len(foreign.Origins) != 0 {
		t.Fatalf("cross-schedule selection = %+v %v", foreign, err)
	}
	svc, err := d.LoadAPIProjection(ctx, a, APIProjectionSelection{ServiceID: "svc1"}, 100, 100)
	if err != nil || len(svc.Operations) != 4 {
		t.Fatalf("service selection = %d %v", len(svc.Operations), err)
	}
	if _, err := d.LoadAPIProjection(ctx, a, APIProjectionSelection{OperationID: "not-a-digest"}, 100, 100); !errors.Is(err, ErrAPINotFound) {
		t.Fatalf("bad selection = %v", err)
	}
	// The stored records recompute to their ids (what the export checks).
	for _, o := range snap.Operations {
		key, err := asm.APIOperationKey(asm.APIOperationIdentity{ScheduleID: a, ServiceID: o.ServiceID, Method: o.Method, Kind: o.Kind, SafePath: o.SafePath})
		if err != nil || key != o.ID {
			t.Fatalf("operation key = %s %v, want %s", key, err, o.ID)
		}
	}
}
