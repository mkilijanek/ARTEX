package server

// The four provenance kinds of #322's owner decision are visible to every reader (#463): a documented-discovered source
// (disc-…) is presented as documented-discovered, never as documented-imported, by the read API, the canonical JSON,
// the CSV and OpenAPI exports and the graph export. The kind is derived from the source id (asm.APISourceProvenance);
// nothing is stored.

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/mkilijanek/artex/asm"
)

func TestASMAPIInventoryPresentsTheProvenanceKind(t *testing.T) {
	f := newAPIInvFixture(t)
	sid := f.e
	ctx := context.Background()
	want := map[string]string{}
	var discOp, impOp, scanOp string
	for _, c := range []struct {
		source, kind string
		idx          int
		op           *string
	}{{"disc-o-p", "specification", 1, &discOp}, {"import-o", "specification", 2, &impOp}, {"scan-o", "observation", 3, &scanOp}} {
		in, ids := apiInvRevision(t, sid, c.source, c.kind, "r-"+c.source, "partial", "svc1", "q", []int{c.idx}, true)
		if _, err := f.s.m.pg.IngestAPIRevision(ctx, in); err != nil {
			t.Fatal(err)
		}
		*c.op = ids[0]
		want[c.source] = asm.APISourceProvenance(c.source)
	}
	if want["disc-o-p"] != asm.APIProvenanceDocumentedDiscovered || want["import-o"] != asm.APIProvenanceDocumentedImported || want["scan-o"] != asm.APIProvenanceObserved {
		t.Fatalf("kinds %v", want)
	}
	b := f.base(sid)
	decode := func(path string, items any) {
		t.Helper()
		p := decodePage(t, f.get(t, path))
		raw, _ := json.Marshal(p.Items)
		if err := json.Unmarshal(raw, items); err != nil {
			t.Fatal(err)
		}
	}
	// Read API: the sources, the ledger of the discovered source and the observations of each operation.
	var sources []struct {
		ID   string `json:"id"`
		Kind string `json:"provenance_kind"`
	}
	decode(b+"/sources", &sources)
	if len(sources) != 3 {
		t.Fatalf("sources %+v", sources)
	}
	for _, s := range sources {
		if s.Kind != want[s.ID] {
			t.Fatalf("source %s: %q", s.ID, s.Kind)
		}
	}
	var revs []struct {
		SourceID string `json:"source_id"`
		Kind     string `json:"provenance_kind"`
	}
	decode(b+"/sources/disc-o-p/revisions", &revs)
	if len(revs) != 1 || revs[0].Kind != asm.APIProvenanceDocumentedDiscovered {
		t.Fatalf("revisions %+v", revs)
	}
	for op, src := range map[string]string{discOp: "disc-o-p", impOp: "import-o", scanOp: "scan-o"} {
		var obs []struct {
			SourceID string `json:"source_id"`
			Kind     string `json:"provenance_kind"`
		}
		decode(b+"/operations/"+op, &obs)
		if len(obs) != 1 || obs[0].SourceID != src || obs[0].Kind != want[src] {
			t.Fatalf("observations of %s: %+v", src, obs)
		}
	}
	// Canonical JSON: sources, latest evidence and claims of every record name the kind.
	w := f.get(t, b+"/api_inventory.json")
	if w.Code != 200 {
		t.Fatalf("canonical %d %s", w.Code, w.Body)
	}
	var canon struct {
		Sources []struct {
			ID   string `json:"id"`
			Kind string `json:"provenance_kind"`
		} `json:"sources"`
		Operations []struct {
			ID       string `json:"id"`
			Evidence *struct {
				SourceID string `json:"source_id"`
				Kind     string `json:"provenance_kind"`
			} `json:"latest_evidence"`
		} `json:"operations"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &canon); err != nil {
		t.Fatal(err)
	}
	for _, s := range canon.Sources {
		if s.Kind != want[s.ID] {
			t.Fatalf("canonical source %s: %q", s.ID, s.Kind)
		}
	}
	if len(canon.Operations) != 3 {
		t.Fatalf("canonical operations %d", len(canon.Operations))
	}
	for _, o := range canon.Operations {
		if o.Evidence == nil || o.Evidence.Kind != want[o.Evidence.SourceID] {
			t.Fatalf("canonical operation %s evidence %+v", o.ID, o.Evidence)
		}
	}
	// CSV: the closed kind token of the latest evidence source, never the source id.
	for file, cols := range map[string][]string{"api_operations.csv": apiCSVOperationColumns, "api_parameters.csv": apiCSVParameterColumns} {
		w := f.get(t, b+"/"+file)
		body := w.Body.String()
		if w.Code != 200 || strings.Contains(body, "disc-o-p") || strings.Contains(body, "import-o") {
			t.Fatalf("%s = %d:\n%s", file, w.Code, body)
		}
		header, rows := apiCSVParse(t, body, cols)
		ki, oi := -1, -1
		for i, h := range header {
			switch h {
			case "latest_provenance_kind":
				ki = i
			case "operation_id":
				oi = i
			}
		}
		seen := map[string]bool{}
		for _, r := range rows {
			k := r[ki]
			switch r[oi] {
			case discOp:
				seen[k] = k == asm.APIProvenanceDocumentedDiscovered
			case impOp:
				seen[k] = k == asm.APIProvenanceDocumentedImported
			case scanOp:
				seen[k] = k == asm.APIProvenanceObserved
			}
		}
		if len(seen) != 3 || !seen[asm.APIProvenanceDocumentedDiscovered] || !seen[asm.APIProvenanceDocumentedImported] || !seen[asm.APIProvenanceObserved] {
			t.Fatalf("%s kinds %v:\n%s", file, seen, body)
		}
	}
	// OpenAPI: every operation and parameter names its source kind.
	w = f.get(t, b+"/openapi.json?origin="+apiInvFixtureOrigin(t, sid))
	doc := w.Body.String()
	for _, s := range []string{`"x-artex-source":"disc-o-p","x-artex-source-kind":"documented-discovered"`,
		`"x-artex-source":"import-o","x-artex-source-kind":"documented-imported"`, `"x-artex-source":"scan-o","x-artex-source-kind":"observed"`} {
		if w.Code != 200 || !strings.Contains(doc, s) {
			t.Fatalf("openapi %d lacks %s:\n%s", w.Code, s, doc)
		}
	}
	// Graph export: every operation and parameter node names its source kind.
	w = f.get(t, b+"/graph.json")
	var g struct {
		Graph asm.APIInventoryGraph `json:"graph"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &g); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, node := range g.Graph.Nodes {
		switch {
		case node.Operation != nil:
			n++
			if node.Operation.SourceKind != want[node.Operation.SourceID] {
				t.Fatalf("graph operation %s: %q", node.Operation.SourceID, node.Operation.SourceKind)
			}
		case node.Parameter != nil:
			n++
			if node.Parameter.SourceKind != want[node.Parameter.SourceID] {
				t.Fatalf("graph parameter %s: %q", node.Parameter.SourceID, node.Parameter.SourceKind)
			}
		}
	}
	if n != 12 {
		t.Fatalf("graph has %d sourced nodes", n)
	}
}
