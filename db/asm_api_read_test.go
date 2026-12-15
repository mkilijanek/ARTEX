package db

import (
	"context"
	"errors"
	"testing"

	"github.com/mkilijanek/artex/asm"
)

// Tests of the per-operation reads of #486 (asm_api_read.go): every read is bound to its schedule (and operation) in SQL,
// and malformed filters and cursors are refused. They need PostgreSQL (ARTEX_PG_DSN).

func TestAPIPerOperationReadsAreScoped(t *testing.T) {
	d := apiTestDB(t, "apiopread")
	ctx := context.Background()
	a, b := apiTestSchedule(t, d, "opread-a"), apiTestSchedule(t, d, "opread-b")
	ra := apiTestRevision(a, "spec1", "r1", "complete", "specification", 2)
	ra.Operations[0].Claims = []APIIngestClaim{{Kind: asm.APIOperationClaimKindAuth, Value: "http-bearer", Confidence: "high"}}
	ra.Parameters[0].Claims = []APIIngestClaim{{Kind: "type", Value: "string", Confidence: "high"}}
	if _, err := d.IngestAPIRevision(ctx, ra); err != nil {
		t.Fatal(err)
	}
	ra2 := apiTestRevision(a, "spec1", "r2", "complete", "specification", 2)
	ra2.ObservedAt = ra.ObservedAt.Add(1)
	ra2.Operations[0].Claims = []APIIngestClaim{{Kind: asm.APIOperationClaimKindAuth, Value: "http-bearer", Confidence: "high"},
		{Kind: asm.APIOperationClaimKindAuth, Value: "oauth2", Confidence: "high"}}
	ra2.Parameters[0].Claims = []APIIngestClaim{{Kind: "type", Value: "integer", Confidence: "high"}}
	if _, err := d.IngestAPIRevision(ctx, ra2); err != nil {
		t.Fatal(err)
	}
	rb := apiTestRevision(b, "spec1", "r2", "complete", "specification", 2)
	if _, err := d.IngestAPIRevision(ctx, rb); err != nil {
		t.Fatal(err)
	}
	opA0, _ := asm.APIOperationKey(ra.Operations[0].Identity)
	opA1, _ := asm.APIOperationKey(ra.Operations[1].Identity)
	pA0, _ := asm.APIParameterKey(ra.Parameters[0].Identity)
	pA1, _ := asm.APIParameterKey(ra.Parameters[1].Identity)
	opB0, _ := asm.APIOperationKey(rb.Operations[0].Identity)
	pB0, _ := asm.APIParameterKey(rb.Parameters[0].Identity)

	// The parameter must belong to the schedule and to the operation.
	if p, err := d.GetAPIParameter(ctx, a, opA0, pA0); err != nil || p.ID != pA0 {
		t.Fatalf("own parameter = %+v %v", p, err)
	}
	for name, ids := range map[string][3]any{"other schedule": {b, opA0, pA0}, "other operation": {a, opA1, pA0}, "foreign param": {a, opA0, pB0}, "bad id": {a, opA0, "x"}} {
		if _, err := d.GetAPIParameter(ctx, ids[0].(int64), ids[1].(string), ids[2].(string)); !errors.Is(err, ErrAPINotFound) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if rows, _, err := d.ListAPIParameterEvidence(ctx, b, opA0, pA0, APIObservationCursor{}, 0); err != nil || len(rows) != 0 {
		t.Errorf("evidence across schedules = %+v %v", rows, err)
	}
	if rows, _, err := d.ListAPIParameterEvidence(ctx, a, opA0, pA0, APIObservationCursor{}, 0); err != nil || len(rows) != 2 ||
		rows[0].RevisionSeq != 1 || rows[1].RevisionSeq != 2 || rows[0].SourceKind != "specification" {
		t.Errorf("evidence = %+v %v", rows, err)
	}

	// The schema page of an operation holds only its parameters; a cursor naming another operation's parameter is refused.
	if rows, next, err := d.ListAPIOperationSchemaParameters(ctx, a, opA0, "", 0); err != nil || len(rows) != 1 || rows[0].ID != pA0 || next != "" {
		t.Errorf("schema parameters = %+v %q %v", rows, next, err)
	}
	if rows, _, err := d.ListAPIOperationSchemaParameters(ctx, b, opA0, "", 0); err != nil || len(rows) != 0 {
		t.Errorf("schema parameters across schedules = %+v %v", rows, err)
	}
	for _, after := range []string{pA1, pB0, "x"} {
		if _, _, err := d.ListAPIOperationSchemaParameters(ctx, a, opA0, after, 0); !errors.Is(err, ErrAPICursor) {
			t.Errorf("cursor %s: %v", after, err)
		}
	}
	if g, cut, err := d.ListAPIOperationSchemaGroups(ctx, a, opA0, 10); err != nil || cut || len(g) != 1 || g[0].Parameters != 1 || g[0].Location != "query" {
		t.Errorf("groups = %+v %v %v", g, cut, err)
	}

	// Claim changes: by operation and by revision range, never another schedule's.
	byOp, _, err := d.ListAPIClaimChangeEntries(ctx, a, APIClaimChangeFilter{OperationID: opA0}, APIClaimChangeEntryCursor{}, 0)
	if err != nil || len(byOp) != 2 || byOp[0].Entity != "operation" || byOp[0].Added[0] != "oauth2" || byOp[1].ParameterID != pA0 || byOp[1].OperationID != opA0 {
		t.Fatalf("by operation = %+v %v", byOp, err)
	}
	if rows, _, err := d.ListAPIClaimChangeEntries(ctx, b, APIClaimChangeFilter{OperationID: opA0}, APIClaimChangeEntryCursor{}, 0); err != nil || len(rows) != 0 {
		t.Errorf("claim changes across schedules = %+v %v", rows, err)
	}
	if rows, _, err := d.ListAPIClaimChangeEntries(ctx, a, APIClaimChangeFilter{SourceID: "spec1", FromSeq: 0, ToSeq: 1}, APIClaimChangeEntryCursor{}, 0); err != nil || len(rows) != 0 {
		t.Errorf("claim changes of r1 = %+v %v", rows, err)
	}
	page1, next, err := d.ListAPIClaimChangeEntries(ctx, a, APIClaimChangeFilter{SourceID: "spec1", FromSeq: 1, ToSeq: 2}, APIClaimChangeEntryCursor{}, 1)
	if err != nil || len(page1) != 1 || next == nil {
		t.Fatalf("page 1 = %+v %v %v", page1, next, err)
	}
	page2, next2, err := d.ListAPIClaimChangeEntries(ctx, a, APIClaimChangeFilter{SourceID: "spec1", FromSeq: 1, ToSeq: 2}, *next, 1)
	if err != nil || len(page2) != 1 || next2 != nil || page2[0].Entity != "parameter" {
		t.Fatalf("page 2 = %+v %v %v", page2, next2, err)
	}
	for name, f := range map[string]APIClaimChangeFilter{"empty": {}, "bad op": {OperationID: "x"}, "bad range": {SourceID: "spec1", FromSeq: 2, ToSeq: 2},
		"range without source": {OperationID: opA0, ToSeq: 1}, "bad source": {SourceID: "a/b", ToSeq: 1}} {
		if _, _, err := d.ListAPIClaimChangeEntries(ctx, a, f, APIClaimChangeEntryCursor{}, 0); !errors.Is(err, ErrAPICursor) {
			t.Errorf("%s filter: %v", name, err)
		}
	}
	if _, _, err := d.ListAPIClaimChangeEntries(ctx, a, APIClaimChangeFilter{OperationID: opA0}, APIClaimChangeEntryCursor{SourceID: "spec1"}, 0); !errors.Is(err, ErrAPICursor) {
		t.Errorf("partial cursor: %v", err)
	}
	if pruned, err := d.APIClaimChangesPruned(ctx, a, APIClaimChangeFilter{OperationID: opA0}); err != nil || pruned {
		t.Errorf("pruned before retention = %v %v", pruned, err)
	}
	if _, err := d.PruneAPISourceRevisions(ctx, a, "spec1", 1); err != nil {
		t.Fatal(err)
	}
	if pruned, err := d.APIClaimChangesPruned(ctx, a, APIClaimChangeFilter{OperationID: opA0}); err != nil || !pruned {
		t.Errorf("pruned after retention = %v %v", pruned, err)
	}
	if pruned, err := d.APIClaimChangesPruned(ctx, a, APIClaimChangeFilter{SourceID: "spec1", FromSeq: 1, ToSeq: 2}); err != nil || pruned {
		t.Errorf("pruned in r2 = %v %v", pruned, err)
	}
	if pruned, err := d.APIClaimChangesPruned(ctx, b, APIClaimChangeFilter{OperationID: opB0}); err != nil || pruned {
		t.Errorf("pruned in b = %v %v", pruned, err)
	}
}
