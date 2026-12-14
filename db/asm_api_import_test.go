package db

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/mkilijanek/artex/asm"
)

// Issue 394: the shape of an offline OpenAPI import (one documented, partial "specification" revision with request
// parameters, request and response body nodes and a response header) goes through the fault injector of the ingest. A
// failure in the middle of the transaction leaves no row in any inventory table; the next delivery is the first revision
// and a replay of it is a no-op.

func apiTestImportRevision(t *testing.T, sid int64) APIRevisionInput {
	t.Helper()
	origin := asm.APIOriginIdentity{ScheduleID: sid, Scheme: "https", Host: "api.example.test", BasePath: "/api"}
	org, err := asm.NewAPIOrigin(origin)
	if err != nil {
		t.Fatal(err)
	}
	op := asm.APIOperationIdentity{ScheduleID: sid, ServiceID: org.ID, Method: "POST", Kind: asm.APIDeclaredTemplate, SafePath: "/orders/{orderId}"}
	key, err := asm.APIOperationKey(op)
	if err != nil {
		t.Fatal(err)
	}
	prop := []asm.APIPathSegment{{Kind: "property", Name: "id"}}
	in := APIRevisionInput{ScheduleID: sid, SourceID: "import-" + org.ID, SourceKind: "specification", RevisionID: "imp-r1",
		ScopeRevision: "scope1", ParserRevision: "offline-openapi-1", PolicyRevision: "import-policy", Coverage: "partial", ObservedAt: apiT0,
		Operations: []APIIngestOperation{{Identity: op, Origin: &origin, EvidenceRef: "imp-r1"}}}
	for _, p := range []asm.APIParameterIdentity{
		{Direction: "request", Location: "path", Name: "orderId"},
		{Direction: "request", Location: "body", MediaType: "application/json"},
		{Direction: "request", Location: "body", MediaType: "application/json", BodyPath: prop},
		{Direction: "response", ResponseSelector: "201", Location: "header", Name: "x-rate-limit"},
		{Direction: "response", ResponseSelector: "201", Location: "body", MediaType: "application/json", BodyPath: prop},
	} {
		p.ScheduleID, p.OperationID = sid, key
		in.Parameters = append(in.Parameters, APIIngestParameter{Identity: p, EvidenceRef: "imp-r1"})
	}
	return in
}

func TestAPIInventoryOfflineImportFaultLeavesNothing(t *testing.T) {
	d := apiTestDB(t, "apiinvimport")
	ctx := context.Background()
	sid := apiTestSchedule(t, d, "import")
	in := apiTestImportRevision(t, sid)
	for _, stage := range []string{"after_inventory", "before_commit"} {
		opt := apiIngestOptions{fault: func(s string) error {
			if s == stage {
				return errors.New("injected failure")
			}
			return nil
		}}
		if _, err := d.ingestAPIRevision(ctx, in, opt); err == nil || !strings.Contains(err.Error(), "injected") {
			t.Fatalf("%s: %v, want the injected failure", stage, err)
		}
		for tbl, n := range apiTotals(t, d, sid) {
			if n != 0 {
				t.Errorf("%s: %d rows left in %s after the failure", stage, n, tbl)
			}
		}
	}
	res, err := d.IngestAPIRevision(ctx, in)
	if err != nil || res.Replay || res.Seq != 1 {
		t.Fatalf("ingest after the failures: %+v, %v", res, err)
	}
	ops := apiAllOps(t, d, sid)
	if len(ops) != 1 || ops[0].DocumentedFirstAt == nil || ops[0].ObservedFirstAt != nil {
		t.Fatalf("operations %+v", ops)
	}
	revs, _, err := d.ListAPISourceRevisions(ctx, sid, in.SourceID, 0, 10)
	if err != nil || len(revs) != 1 || revs[0].FactKind != "documented" || revs[0].Coverage != "partial" || revs[0].Parameters != 5 {
		t.Fatalf("ledger %+v %v", revs, err)
	}
	before := apiTotals(t, d, sid)
	if res, err := d.IngestAPIRevision(ctx, in); err != nil || !res.Replay {
		t.Fatalf("replay: %+v %v", res, err)
	}
	for tbl, n := range apiTotals(t, d, sid) {
		if before[tbl] != n {
			t.Errorf("replay changed %s: %d -> %d", tbl, before[tbl], n)
		}
	}
}
