package server

import (
	"reflect"
	"testing"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// apiMergeResponseSets combines the sets of one operation's documenting sources: the highest status wins, selectors
// are unioned, content flags OR'd, one retained text wins over withheld ones, different retained texts are a conflict
// (never one source's text over another's).
func TestAPIMergeResponseSetsAcrossSources(t *testing.T) {
	ret := func(sel, text string, content bool) db.APIResponseDeclarationRow {
		return db.APIResponseDeclarationRow{Selector: sel, DeclaresContent: content, DescriptionStatus: asm.OfflineOpenAPIDescriptionRetained, Description: text}
	}
	got := apiMergeResponseSets([]db.APIResponseSetRow{
		{SourceID: "a", Status: db.APIResponsesDeclared, Declarations: []db.APIResponseDeclarationRow{
			ret("200", "OK from a.", false), ret("404", "Missing.", false),
			{Selector: "500", DescriptionStatus: asm.OfflineOpenAPIDescriptionRedacted}}},
		{SourceID: "b", Status: db.APIResponsesNone},
		{SourceID: "c", Status: db.APIResponsesDeclared, Declarations: []db.APIResponseDeclarationRow{
			ret("200", "OK from c.", true), {Selector: "404", DescriptionStatus: asm.OfflineOpenAPIDescriptionSourcePolicy},
			ret("500", "Server error.", false), ret("default", "Other.", false)}},
	})
	want := asm.APIDeclaredResponses{Status: db.APIResponsesDeclared, Responses: []asm.APIDeclaredResponse{
		{Selector: "200", DeclaresContent: true, DescriptionStatus: asm.APIDeclaredDescriptionConflict},
		{Selector: "404", DescriptionStatus: asm.OfflineOpenAPIDescriptionRetained, Description: "Missing."},
		{Selector: "500", DescriptionStatus: asm.OfflineOpenAPIDescriptionRetained, Description: "Server error."},
		{Selector: "default", DescriptionStatus: asm.OfflineOpenAPIDescriptionRetained, Description: "Other."},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("merged\n%+v\nwant\n%+v", got, want)
	}
	// Status rank: declared > invalid > capped > none; a set that is not declared carries no responses.
	for _, c := range []struct {
		in   []string
		want string
	}{{[]string{"none", "capped"}, "capped"}, {[]string{"capped", "invalid", "none"}, "invalid"}, {[]string{"none"}, "none"}} {
		var rows []db.APIResponseSetRow
		for _, s := range c.in {
			rows = append(rows, db.APIResponseSetRow{Status: s})
		}
		if got := apiMergeResponseSets(rows); got.Status != c.want || got.Responses != nil {
			t.Errorf("%v: %+v, want %s", c.in, got, c.want)
		}
	}
}

// Over the per-revision bound every operation's set is capped with no declaration, never a truncated list.
func TestASMImportResponseSetsAreCappedWhole(t *testing.T) {
	mk := func(n int) asm.OfflineOpenAPIOperation {
		op := asm.OfflineOpenAPIOperation{ID: string(rune('a' + n)), ResponsesStatus: asm.OfflineOpenAPIResponsesDeclared}
		for i := 0; i < 500; i++ {
			op.Responses = append(op.Responses, asm.OfflineOpenAPIResponse{Selector: "200", DescriptionStatus: asm.OfflineOpenAPIDescriptionAbsent})
		}
		return op
	}
	var ops []asm.OfflineOpenAPIOperation
	for i := 0; i*500 <= db.APIMaxResponseDeclarationsPerRevision; i++ {
		ops = append(ops, mk(i))
	}
	sets := asmImportResponseSets(ops)
	for id, s := range sets {
		if s.Status != db.APIResponsesCapped || len(s.Declarations) != 0 {
			t.Fatalf("%s: %+v", id, s.Status)
		}
	}
	if sets := asmImportResponseSets(ops[:1]); sets[ops[0].ID].Status != db.APIResponsesDeclared || len(sets[ops[0].ID].Declarations) != 500 {
		t.Error("under the bound the set is not kept whole")
	}
}

// A declared set merged with a co-source whose set is capped or invalid hides what that source declared: the merged
// entry names the hidden sets so the export lists them. Without a declared set nothing is hidden.
func TestAPIMergeResponseSetsNamesHiddenSets(t *testing.T) {
	decl := db.APIResponseSetRow{SourceID: "a", Status: db.APIResponsesDeclared, Declarations: []db.APIResponseDeclarationRow{
		{Selector: "200", DescriptionStatus: asm.OfflineOpenAPIDescriptionAbsent}}}
	for _, c := range []struct {
		name string
		rows []db.APIResponseSetRow
		want []string
	}{
		{"capped", []db.APIResponseSetRow{decl, {SourceID: "b", Status: db.APIResponsesCapped}}, []string{"response_set_capped"}},
		{"invalid", []db.APIResponseSetRow{decl, {SourceID: "b", Status: db.APIResponsesInvalid}}, []string{"response_set_invalid"}},
		{"both", []db.APIResponseSetRow{decl, {SourceID: "b", Status: db.APIResponsesInvalid}, {SourceID: "c", Status: db.APIResponsesCapped}},
			[]string{"response_set_capped", "response_set_invalid"}},
		{"none beside declared", []db.APIResponseSetRow{decl, {SourceID: "b", Status: db.APIResponsesNone}}, nil},
		{"no declared set", []db.APIResponseSetRow{{SourceID: "a", Status: db.APIResponsesCapped}, {SourceID: "b", Status: db.APIResponsesInvalid}}, nil},
	} {
		if got := apiMergeResponseSets(c.rows).Hidden; !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: hidden %v, want %v", c.name, got, c.want)
		}
	}
}

// A stored retained text that fails the check of the import (written outside the import, or stored under an older
// rule or filter) is merged as a withheld description with the status the check gives, so api_inventory.json and
// openapi.json agree.
func TestAPIMergeResponseSetsWithholdsUnsafeStoredText(t *testing.T) {
	row := func(text string) db.APIResponseSetRow {
		return db.APIResponseSetRow{SourceID: "a", Status: db.APIResponsesDeclared, Declarations: []db.APIResponseDeclarationRow{
			{Selector: "200", DescriptionStatus: asm.OfflineOpenAPIDescriptionRetained, Description: text}}}
	}
	for text, want := range map[string]string{
		"[x](javascript&colon;alert(1))": asm.OfflineOpenAPIDescriptionMarkup, "![t](//evil.example/p.png)": asm.OfflineOpenAPIDescriptionMarkup,
		"See www.evil.example/login": asm.OfflineOpenAPIDescriptionMarkup, "Use key sk_live_4f9a8b7c6d5e4f3a2b1c": asm.OfflineOpenAPIDescriptionRedacted,
		"See https://internal.example/x": asm.OfflineOpenAPIDescriptionRedacted, "a\x07b": asm.OfflineOpenAPIDescriptionUnsafe,
	} {
		got := apiMergeResponseSets([]db.APIResponseSetRow{row(text)}).Responses[0]
		if got.DescriptionStatus != want || got.Description != "" {
			t.Errorf("%q merged as %+v, want %s", text, got, want)
		}
	}
	if got := apiMergeResponseSets([]db.APIResponseSetRow{row("Not found")}).Responses[0]; got.Description != "Not found" {
		t.Errorf("a safe text is not kept: %+v", got)
	}
}
