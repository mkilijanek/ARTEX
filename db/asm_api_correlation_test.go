package db

import (
	"context"
	"testing"

	"github.com/mkilijanek/artex/asm"
)

// LoadAPICorrelationGroups reads only authorities with an import origin (a base-path origin serving a declared operation
// of its own service), whole or truncated, and never another schedule's rows (#431).
func TestAPICorrelationGroups(t *testing.T) {
	d := apiTestDB(t, "apicorr")
	ctx := context.Background()
	a, b := apiTestSchedule(t, d, "corr-a"), apiTestSchedule(t, d, "corr-b")
	// Root-only authority api.example.test (svc1 operations on the root origin).
	if _, err := d.IngestAPIRevision(ctx, apiTestRevision(a, "obs1", "o1", "partial", "observation", 3)); err != nil {
		t.Fatal(err)
	}
	root := APIAuthority{Scheme: "https", Host: "api.example.test", Port: 443}
	if g, err := d.LoadAPICorrelationGroups(ctx, a, []APIAuthority{root}, 10); err != nil || len(g) != 0 {
		t.Fatalf("root-only authority read: %v %v", g, err)
	}
	// An import keyed by its /api/v2 origin on the same authority makes the group readable.
	org := asm.APIOriginIdentity{ScheduleID: a, Scheme: "https", Host: "api.example.test", BasePath: "/api/v2"}
	o, err := asm.NewAPIOrigin(org)
	if err != nil {
		t.Fatal(err)
	}
	in := APIRevisionInput{ScheduleID: a, SourceID: "spec1", SourceKind: "specification", RevisionID: "r1", ScopeRevision: "scope1",
		ParserRevision: "parser1", PolicyRevision: "policy1", Coverage: "complete", ObservedAt: apiT0,
		Operations: []APIIngestOperation{{Identity: asm.APIOperationIdentity{ScheduleID: a, ServiceID: o.ID, Method: "GET", Kind: asm.APIDeclaredTemplate,
			SafePath: "/o/{id}"}, Origin: &org, EvidenceRef: "ev"}}}
	if _, err := d.IngestAPIRevision(ctx, in); err != nil {
		t.Fatal(err)
	}
	g, err := d.LoadAPICorrelationGroups(ctx, a, []APIAuthority{root, root}, 10)
	if err != nil || len(g) != 1 || len(g[0].Origins) != 2 || len(g[0].Operations) != 4 || g[0].Truncated {
		t.Fatalf("group: %+v %v", g, err)
	}
	if g, err := d.LoadAPICorrelationGroups(ctx, a, []APIAuthority{root}, 3); err != nil || len(g) != 1 || len(g[0].Operations) != 3 || !g[0].Truncated {
		t.Fatalf("truncated group: %+v %v", g, err)
	}
	if g, err := d.LoadAPICorrelationGroups(ctx, b, []APIAuthority{root}, 10); err != nil || len(g) != 0 {
		t.Fatalf("other schedule read: %v %v", g, err)
	}
	if got, err := d.GetAPIOrigin(ctx, a, o.ID); err != nil || got.BasePath != "/api/v2" {
		t.Fatalf("GetAPIOrigin: %+v %v", got, err)
	}
	if _, err := d.GetAPIOrigin(ctx, b, o.ID); err != ErrAPINotFound {
		t.Fatalf("GetAPIOrigin of another schedule: %v", err)
	}
}
