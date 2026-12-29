package server

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// Issue #426 variant (a): an import whose mapped revision has at least asmImportLargeRows rows gets 30 s, every other
// import keeps 10 s, both counted from the start of the normalization. The rollback of an ingest that overruns its
// deadline is proved in db (TestAPIInventoryIngestDeadlineOverrunLeavesNothing).

func TestASMImportDeadlineClassConstants(t *testing.T) {
	if asmImportTimeout != 10*time.Second || asmImportLargeTimeout != 30*time.Second || asmImportLargeRows != 15500 {
		t.Fatalf("deadlines %v/%v, threshold %d: the #426 owner decision is 10 s, 30 s for large imports, and the documented threshold 15,500 rows",
			asmImportTimeout, asmImportLargeTimeout, asmImportLargeRows)
	}
}

func TestASMImportDeadlineClassBoundary(t *testing.T) {
	params := func(n int) db.APIRevisionInput {
		return db.APIRevisionInput{Parameters: make([]db.APIIngestParameter, n)}
	}
	for _, c := range []struct {
		rows int
		want time.Duration
	}{
		{0, asmImportTimeout},
		{1, asmImportTimeout},
		{asmImportLargeRows - 1, asmImportTimeout},
		{asmImportLargeRows, asmImportLargeTimeout},
		{asmImportLargeRows + 1, asmImportLargeTimeout},
		{62000, asmImportLargeTimeout},
	} {
		in := params(c.rows)
		if got := asmImportRows(in); got != c.rows {
			t.Fatalf("rows of %d parameters: %d", c.rows, got)
		}
		if got := asmImportDeadline(in, asmImportSource); got != c.want {
			t.Errorf("%d rows: deadline %v, want %v", c.rows, got, c.want)
		}
	}
	// Every row kind counts: operations, operation claims, declared responses, parameters and parameter claims.
	claim := db.APIIngestClaim{Kind: asm.APISchemaKindType, Value: "string"}
	in := db.APIRevisionInput{
		Operations: []db.APIIngestOperation{
			{Claims: []db.APIIngestClaim{claim, claim}, Responses: &db.APIIngestResponseSet{Declarations: make([]db.APIIngestResponseDeclaration, 3)}},
			{},
		},
		Parameters: []db.APIIngestParameter{{Claims: []db.APIIngestClaim{claim}}, {}, {Claims: []db.APIIngestClaim{claim, claim}}},
	}
	if got := asmImportRows(in); got != 2+2+3+3+1+2 {
		t.Fatalf("rows %d, want 13", got)
	}
}

// One window from one start (#801 review, mutants N3 and N7): the normalization ends exactly start+10 s, whatever the
// class; the ingest ends exactly start+class, never counted from when the ingest begins. A source without LargeClass
// keeps 10 s for a large revision; each source says in one place whether it may use the large class.
func TestASMImportWindowsFromOneStart(t *testing.T) {
	start := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	large := db.APIRevisionInput{Parameters: make([]db.APIIngestParameter, asmImportLargeRows)}
	small := db.APIRevisionInput{Parameters: make([]db.APIIngestParameter, asmImportLargeRows-1)}
	if got := asmImportNormalizeBy(start); !got.Equal(start.Add(10 * time.Second)) {
		t.Errorf("normalization ends %v after the start, want exactly 10 s", got.Sub(start))
	}
	noLarge := asmImportSource
	noLarge.LargeClass = false
	for _, c := range []struct {
		name string
		in   db.APIRevisionInput
		src  asmSpecSource
		want time.Duration
	}{
		{"large import", large, asmImportSource, 30 * time.Second},
		{"normal import", small, asmImportSource, 10 * time.Second},
		{"large, source without the large class", large, noLarge, 10 * time.Second},
		{"normal, source without the large class", small, noLarge, 10 * time.Second},
	} {
		if got := asmImportIngestBy(start, c.in, c.src); !got.Equal(start.Add(c.want)) {
			t.Errorf("%s: ingest ends %v after the start, want exactly %v", c.name, got.Sub(start), c.want)
		}
	}
	if !asmImportSource.LargeClass {
		t.Error("the offline import source does not use the large class")
	}
	if got := asmAPIDocSource("/openapi.json", 1).LargeClass; got != asmAPIDocLargeClass {
		t.Errorf("the discovery source's LargeClass is %v, not asmAPIDocLargeClass (%v)", got, asmAPIDocLargeClass)
	}
}

// asmImportDeadlineSeen imports doc through the production entry point with a hook that records the ingest deadline and
// stops before the ingest; it returns the deadline relative to the call and the rows of the mapped revision.
func asmImportDeadlineSeen(t *testing.T, f *asmFixture, ctx context.Context, doc []byte, mapping asm.APIOriginIdentity) (lo, hi time.Time, dl time.Time, rows int) {
	t.Helper()
	stop := errors.New("stop before the ingest")
	called := false
	asmImportBeforeIngest = func(ctx context.Context, in db.APIRevisionInput) error {
		called = true
		var ok bool
		if dl, ok = ctx.Deadline(); !ok {
			t.Error("the ingest context has no deadline")
		}
		rows = asmImportRows(in)
		return stop
	}
	t.Cleanup(func() { asmImportBeforeIngest = nil })
	lo = time.Now()
	_, err := f.s.asmImportOfflineOpenAPI(ctx, f.sched.ID, doc, mapping)
	hi = time.Now()
	asmImportBeforeIngest = nil
	if !called || !errors.Is(err, errASMImportStore) || !errors.Is(err, stop) {
		t.Fatalf("import: hook called %v, err %v", called, err)
	}
	return lo, hi, dl, rows
}

func TestASMImportAppliesClassDeadline(t *testing.T) {
	f := newASMFixtureWith(t, "", nil)
	mapping := func(name string) asm.APIOriginIdentity {
		return asm.APIOriginIdentity{ScheduleID: f.sched.ID, Scheme: "https", Host: "www.asm-t.example", BasePath: "/" + name}
	}
	// Ten parameters a GET operation, each with a type and a requiredness claim: 31 rows an operation. 499 operations
	// are the largest such import of the 10 s class (15,469 rows), 500 the smallest large one (15,500), 2,000 the largest
	// the limits admit (62,000).
	for _, c := range []struct {
		ops  int
		rows int
		want time.Duration
	}{
		{10, 310, asmImportTimeout},
		{499, 15469, asmImportTimeout},
		{500, 15500, asmImportLargeTimeout},
		{2000, 62000, asmImportLargeTimeout},
	} {
		lo, hi, dl, rows := asmImportDeadlineSeen(t, f, context.Background(), asmImportCapDoc(c.ops, 10, 0, 0), mapping("d"+asmImportLetters(c.ops)))
		if rows != c.rows {
			t.Fatalf("%d operations: %d rows, want %d", c.ops, rows, c.rows)
		}
		if dl.Before(lo.Add(c.want)) || dl.After(hi.Add(c.want)) {
			t.Errorf("%d operations (%d rows): ingest deadline %v after the call started (call took %v), want %v from the start of the normalization",
				c.ops, rows, dl.Sub(lo), hi.Sub(lo), c.want)
		}
	}
	// A caller's earlier deadline still bounds a large import.
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	parent, _ := ctx.Deadline()
	_, _, dl, _ := asmImportDeadlineSeen(t, f, ctx, asmImportCapDoc(2000, 10, 0, 0), mapping("parent"))
	if dl.After(parent) {
		t.Errorf("ingest deadline %v is after the caller's %v", dl, parent)
	}
	// Nothing was stored: every import stopped before the ingest.
	var n int
	if err := f.s.m.pg.QueryRow(`SELECT count(*) FROM asm_api_source_revisions WHERE schedule_id = $1`, f.sched.ID).Scan(&n); err != nil || n != 0 {
		t.Fatalf("%d revisions stored (%v), want 0", n, err)
	}
}
