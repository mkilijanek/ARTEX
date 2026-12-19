package db

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/mkilijanek/artex/asm"
)

// Response declarations of a specification revision (#324, migration 5024): stored with the revision, replayed, hashed,
// refused when invalid or observed, read from the latest revision of each source only, isolated by schedule, pruned
// with the details of the revision.

func respOpKeys(t *testing.T, sid int64, n int) []string {
	t.Helper()
	var out []string
	for i := 1; i <= n; i++ {
		out = append(out, apiTestOpKey(t, sid, "specification", i))
	}
	return out
}

func TestAPIResponseDeclarationsStoreReplayAndConflict(t *testing.T) {
	d := apiTestDB(t, "resp_store")
	ctx := context.Background()
	sid := apiTestSchedule(t, d, "store")
	in := responseTestRevision(sid, "spec1", "r1")
	if res, err := d.IngestAPIRevision(ctx, in); err != nil || res.Replay {
		t.Fatalf("%+v %v", res, err)
	}
	rows := responseRows(t, d)
	if len(rows) != 5 {
		t.Fatalf("%d rows: %v", len(rows), rows)
	}
	// Replay: identical content is a no-op.
	if res, err := d.IngestAPIRevision(ctx, responseTestRevision(sid, "spec1", "r1")); err != nil || !res.Replay {
		t.Fatalf("replay %+v %v", res, err)
	}
	if got := responseRows(t, d); strings.Join(got, "\n") != strings.Join(rows, "\n") {
		t.Errorf("the replay changed the rows")
	}
	// The digest covers the declarations: another description under the same revision id is a conflict.
	changed := responseTestRevision(sid, "spec1", "r1")
	changed.Operations[0].Responses.Declarations[1].Description = "Removed."
	if _, err := d.IngestAPIRevision(ctx, changed); !errors.Is(err, ErrAPIRevisionConflict) {
		t.Errorf("a changed description under the same revision id: %v", err)
	}
	// So does dropping the sets (a v4 digest of the same content).
	bare := responseTestRevision(sid, "spec1", "r1")
	bare.Operations[0].Responses, bare.Operations[1].Responses = nil, nil
	if _, err := d.IngestAPIRevision(ctx, bare); !errors.Is(err, ErrAPIRevisionConflict) {
		t.Errorf("the same revision without sets: %v", err)
	}

	sets, truncated, err := d.LoadAPIExportResponseDeclarations(ctx, sid, respOpKeys(t, sid, 2), 100)
	if err != nil || truncated || len(sets) != 2 {
		t.Fatalf("%+v %v %v", sets, truncated, err)
	}
	byOp := map[string]APIResponseSetRow{}
	for _, s := range sets {
		byOp[s.OperationID] = s
	}
	o1, o2 := byOp[apiTestOpKey(t, sid, "specification", 1)], byOp[apiTestOpKey(t, sid, "specification", 2)]
	if o1.Status != APIResponsesDeclared || o1.SourceID != "spec1" || o1.RevisionID != "r1" || len(o1.Declarations) != 3 {
		t.Fatalf("o1 %+v", o1)
	}
	if got := o1.Declarations; got[0].Selector != "200" || !got[0].DeclaresContent || got[0].Description != "The order." ||
		got[1].Selector != "204" || got[1].DeclaresContent || got[1].Description != "Deleted." ||
		got[2].Selector != "404" || got[2].DescriptionStatus != asm.OfflineOpenAPIDescriptionRedacted || got[2].Description != "" {
		t.Errorf("o1 declarations %+v", got)
	}
	if o2.Status != APIResponsesNone || len(o2.Declarations) != 0 {
		t.Errorf("o2 %+v", o2)
	}
	if _, truncated, err := d.LoadAPIExportResponseDeclarations(ctx, sid, respOpKeys(t, sid, 2), 3); err != nil || !truncated {
		t.Errorf("4 rows over a bound of 3: truncated=%v %v", truncated, err)
	}
}

func TestAPIResponseDeclarationsRefuseInvalidInput(t *testing.T) {
	d := apiTestDB(t, "resp_invalid")
	ctx := context.Background()
	sid := apiTestSchedule(t, d, "invalid")
	mutate := map[string]func(in *APIRevisionInput){
		"an observation revision": func(in *APIRevisionInput) {
			obs := apiTestRevision(sid, "obs1", "r1", "partial", "observation", 1)
			obs.Operations[0].Responses = &APIIngestResponseSet{Status: APIResponsesNone}
			*in = obs
		},
		"markup":              func(in *APIRevisionInput) { in.Operations[0].Responses.Declarations[0].Description = "<b>x</b>" },
		"a control character": func(in *APIRevisionInput) { in.Operations[0].Responses.Declarations[0].Description = "a\nb" },
		"1025 bytes": func(in *APIRevisionInput) {
			in.Operations[0].Responses.Declarations[0].Description = strings.Repeat("a", 1025)
		},
		"invalid UTF-8":        func(in *APIRevisionInput) { in.Operations[0].Responses.Declarations[0].Description = "a\xffb" },
		"empty retained":       func(in *APIRevisionInput) { in.Operations[0].Responses.Declarations[0].Description = "" },
		"text on withheld":     func(in *APIRevisionInput) { in.Operations[0].Responses.Declarations[2].Description = "x" },
		"a lower-case range":   func(in *APIRevisionInput) { in.Operations[0].Responses.Declarations[0].Selector = "2xx" },
		"a duplicate selector": func(in *APIRevisionInput) { in.Operations[0].Responses.Declarations[1].Selector = "200" },
		"an unknown status":    func(in *APIRevisionInput) { in.Operations[0].Responses.Declarations[0].DescriptionStatus = "edited" },
		"an unknown set":       func(in *APIRevisionInput) { in.Operations[1].Responses.Status = "maybe" },
		"declarations on none": func(in *APIRevisionInput) {
			in.Operations[1].Responses.Declarations = []APIIngestResponseDeclaration{{Selector: "200", DescriptionStatus: "absent"}}
		},
	}
	for name, m := range mutate {
		in := responseTestRevision(sid, "spec1", "r-"+strings.ReplaceAll(name, " ", "_"))
		m(&in)
		if _, err := d.IngestAPIRevision(ctx, in); !errors.Is(err, ErrAPIRevisionInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if n := len(responseRows(t, d)); n != 0 {
		t.Errorf("refused revisions stored %d rows", n)
	}
	// A capped set (the caller's answer to APIMaxResponseDeclarationsPerRevision) is stored without declarations.
	in := apiTestRevision(sid, "spec1", "big", "partial", "specification", 1)
	in.Operations[0].Responses = &APIIngestResponseSet{Status: APIResponsesCapped}
	if _, err := d.IngestAPIRevision(ctx, in); err != nil {
		t.Errorf("a capped set: %v", err)
	}
}

// The export reads the latest revision of each specification source: a newer revision replaces the declarations of an
// older one (an older description never appears), another source's set stays beside it, another schedule is invisible,
// and an operation of a revision without sets has none (unknown).
func TestAPIResponseDeclarationsLatestRevisionAndIsolation(t *testing.T) {
	d := apiTestDB(t, "resp_latest")
	ctx := context.Background()
	sid := apiTestSchedule(t, d, "latest")
	other := apiTestSchedule(t, d, "other")
	if _, err := d.IngestAPIRevision(ctx, responseTestRevision(sid, "spec1", "r1")); err != nil {
		t.Fatal(err)
	}
	r2 := responseTestRevision(sid, "spec1", "r2")
	r2.Operations[0].Responses.Declarations[1].Description = "Removed."
	if _, err := d.IngestAPIRevision(ctx, r2); err != nil {
		t.Fatal(err)
	}
	b1 := responseTestRevision(sid, "spec2", "b1")
	b1.Operations[0].Responses = &APIIngestResponseSet{Status: APIResponsesDeclared, Declarations: []APIIngestResponseDeclaration{
		{Selector: "default", DescriptionStatus: asm.OfflineOpenAPIDescriptionRetained, Description: "Any error."}}}
	if _, err := d.IngestAPIRevision(ctx, b1); err != nil {
		t.Fatal(err)
	}
	o := responseTestRevision(other, "spec1", "r1")
	o.Operations[0].Responses.Declarations[1].Description = "Other schedule."
	if _, err := d.IngestAPIRevision(ctx, o); err != nil {
		t.Fatal(err)
	}
	// spec3 has a legacy-shaped revision (no sets).
	if _, err := d.IngestAPIRevision(ctx, apiTestRevisionOps(sid, "spec3", "c1", "partial", "specification", []int{3})); err != nil {
		t.Fatal(err)
	}
	sets, _, err := d.LoadAPIExportResponseDeclarations(ctx, sid, respOpKeys(t, sid, 3), 100)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, s := range sets {
		line := s.SourceID + "/" + s.RevisionID + " " + s.Status
		for _, dcl := range s.Declarations {
			line += " " + dcl.Selector + ":" + dcl.Description
		}
		got = append(got, line)
	}
	all := strings.Join(got, "\n")
	for _, w := range []string{"spec1/r2 declared 200:The order. 204:Removed. 404:", "spec2/b1 declared default:Any error.", "spec1/r2 none"} {
		if !strings.Contains(all, w) {
			t.Errorf("missing %q in\n%s", w, all)
		}
	}
	for _, bad := range []string{"Deleted.", "Other schedule.", "spec3", "r1 "} {
		if strings.Contains(all, bad) {
			t.Errorf("%q leaked into\n%s", bad, all)
		}
	}
	if len(sets) != 4 {
		t.Errorf("%d sets, want 4:\n%s", len(sets), all)
	}
	// Bad input is refused.
	if _, _, err := d.LoadAPIExportResponseDeclarations(ctx, sid, []string{"nope"}, 10); err == nil {
		t.Error("a malformed operation id was accepted")
	}
}

// Pruning the details of a revision removes its declarations with its operation observations; the ledger row stays.
func TestAPIResponseDeclarationsArePrunedWithTheRevision(t *testing.T) {
	d := apiTestDB(t, "resp_prune")
	ctx := context.Background()
	sid := apiTestSchedule(t, d, "prune")
	for _, rev := range []string{"r1", "r2"} {
		if _, err := d.IngestAPIRevision(ctx, responseTestRevision(sid, "spec1", rev)); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(responseRows(t, d)); n != 10 {
		t.Fatalf("%d rows before pruning", n)
	}
	if _, err := d.PruneAPISourceRevisions(ctx, sid, "spec1", 1); err != nil {
		t.Fatal(err)
	}
	var revs []string
	r, err := d.Query(`SELECT DISTINCT revision_id FROM asm_api_response_sets WHERE schedule_id = $1`, sid)
	if err != nil {
		t.Fatal(err)
	}
	for r.Next() {
		var s string
		_ = r.Scan(&s)
		revs = append(revs, s)
	}
	r.Close()
	if len(revs) != 1 || revs[0] != "r2" || len(responseRows(t, d)) != 5 {
		t.Errorf("after pruning: revisions %v, %d rows", revs, len(responseRows(t, d)))
	}
	if n := apiCount(t, d, "asm_api_source_revisions", sid); n != 2 {
		t.Errorf("%d ledger rows after pruning, want 2", n)
	}
}
