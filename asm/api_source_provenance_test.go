package asm

import (
	"strings"
	"testing"
)

func TestAPISourceProvenance(t *testing.T) {
	for id, want := range map[string]string{
		"disc-" + "0123-abcd": APIProvenanceDocumentedDiscovered,
		"import-0123":         APIProvenanceDocumentedImported,
		"scan-0123":           APIProvenanceObserved,
		"":                    APIProvenanceUnknown,
		"imports-0123":        APIProvenanceUnknown,
		"discovery":           APIProvenanceUnknown,
		"src-a":               APIProvenanceUnknown,
	} {
		if got := APISourceProvenance(id); got != want {
			t.Errorf("%q: %q, want %q", id, got, want)
		}
	}
}

// The graph and the OpenAPI projection name the provenance kind of every operation and parameter source: a discovered
// source is documented-discovered, never documented-imported.
func TestAPIProjectionsNameTheSourceKind(t *testing.T) {
	in, _ := apiGraphFixture(t)
	in.Operations[0].SourceID, in.Operations[1].SourceID = "disc-o-1", "import-o"
	in.Parameters[0].SourceID, in.Parameters[1].SourceID = "disc-o-1", "scan-o"
	want := map[string]string{"disc-o-1": APIProvenanceDocumentedDiscovered, "import-o": APIProvenanceDocumentedImported, "scan-o": APIProvenanceObserved}
	g, err := BuildAPIInventoryGraph(in, "")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, node := range g.Nodes {
		switch {
		case node.Operation != nil:
			if node.Operation.SourceKind != want[node.Operation.SourceID] {
				t.Fatalf("operation %s: %q", node.Operation.SourceID, node.Operation.SourceKind)
			}
			n++
		case node.Parameter != nil:
			if node.Parameter.SourceKind != want[node.Parameter.SourceID] {
				t.Fatalf("parameter %s: %q", node.Parameter.SourceID, node.Parameter.SourceKind)
			}
			n++
		}
	}
	if n != 4 {
		t.Fatalf("%d nodes with a source", n)
	}
	proj, err := BuildAPIOpenAPI31(in, in.Origins[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	doc := string(proj.Document)
	for _, s := range []string{`"x-artex-source":"disc-o-1","x-artex-source-kind":"documented-discovered"`,
		`"x-artex-source":"import-o","x-artex-source-kind":"documented-imported"`} {
		if !strings.Contains(doc, s) {
			t.Fatalf("OpenAPI lacks %s:\n%s", s, doc)
		}
	}
}
