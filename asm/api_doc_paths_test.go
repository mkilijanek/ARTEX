package asm

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

const apiDocBaseScope = "seed_domains: [example.test]\n"

func parseAPIDocScope(t *testing.T, doc string) *Scope {
	t.Helper()
	sc, err := ParseScope([]byte(doc), ScopeOptions{})
	if err != nil {
		t.Fatalf("parse %q: %v", doc, err)
	}
	return sc
}

func TestAPIDocPathsDefaultWhenAbsent(t *testing.T) {
	want := []string{"/openapi.json", "/swagger.json", "/v3/api-docs", "/openapi.yaml"}
	if got := DefaultAPIDocPaths(); !slices.Equal(got, want) {
		t.Fatalf("DefaultAPIDocPaths = %v, want %v", got, want)
	}
	for _, doc := range []string{apiDocBaseScope, apiDocBaseScope + "api_doc_paths:\n", apiDocBaseScope + "api_doc_paths: null\n"} {
		sc := parseAPIDocScope(t, doc)
		if sc.APIDocPaths != nil {
			t.Errorf("%q: APIDocPaths = %#v, want nil (absent)", doc, sc.APIDocPaths)
		}
		if got := sc.EffectiveAPIDocPaths(); !slices.Equal(got, want) {
			t.Errorf("%q: effective = %v, want the default %v", doc, got, want)
		}
	}
	// The caller owns the returned slices: changing one changes neither the default nor the scope.
	d := DefaultAPIDocPaths()
	d[0] = "/changed"
	sc := parseAPIDocScope(t, apiDocBaseScope+"api_doc_paths: [/a.json]\n")
	e := sc.EffectiveAPIDocPaths()
	e[0] = "/changed"
	if DefaultAPIDocPaths()[0] != "/openapi.json" || sc.APIDocPaths[0] != "/a.json" {
		t.Fatal("a returned slice aliases the default or the scope")
	}
}

func TestAPIDocPathsExplicitEmptyDisables(t *testing.T) {
	for _, doc := range []string{apiDocBaseScope + "api_doc_paths: []\n", `{"seed_domains": ["example.test"], "api_doc_paths": []}`} {
		sc := parseAPIDocScope(t, doc)
		if sc.APIDocPaths == nil || len(sc.APIDocPaths) != 0 {
			t.Fatalf("%q: APIDocPaths = %#v, want a non-nil empty list", doc, sc.APIDocPaths)
		}
		if got := sc.EffectiveAPIDocPaths(); len(got) != 0 {
			t.Fatalf("%q: effective = %v, want none (disabled)", doc, got)
		}
	}
}

func TestAPIDocPathsKeepsOrderAndValidForms(t *testing.T) {
	list := []string{"/v3/api-docs", "/api/openapi.json", "/docs/v1:spec", "/a~b/c_d-e.yaml", "/x%20y/openapi.json", "/@scope/$x(1)*+,;=!&'"}
	doc := apiDocBaseScope + "api_doc_paths:\n"
	for _, p := range list {
		doc += "  - \"" + p + "\"\n"
	}
	sc := parseAPIDocScope(t, doc)
	if !slices.Equal(sc.APIDocPaths, list) || !slices.Equal(sc.EffectiveAPIDocPaths(), list) {
		t.Fatalf("APIDocPaths = %v, want %v in that order", sc.APIDocPaths, list)
	}
	eight := make([]string, MaxAPIDocPaths)
	for i := range eight {
		eight[i] = "/p" + string(rune('a'+i)) + ".json"
	}
	sc = parseAPIDocScope(t, apiDocBaseScope+"api_doc_paths: ["+strings.Join(eight, ", ")+"]\n")
	if len(sc.APIDocPaths) != MaxAPIDocPaths {
		t.Fatalf("%d entries kept, want %d", len(sc.APIDocPaths), MaxAPIDocPaths)
	}
	long := "/" + strings.Repeat("a", MaxAPIDocPathBytes-1)
	if sc := parseAPIDocScope(t, apiDocBaseScope+"api_doc_paths: [\""+long+"\"]\n"); sc.APIDocPaths[0] != long {
		t.Fatal("a path of exactly MaxAPIDocPathBytes was not kept as is")
	}
}

func TestAPIDocPathsRejectsEveryInvalidForm(t *testing.T) {
	if MaxAPIDocPaths != 8 || MaxAPIDocPathBytes != 128 {
		t.Fatalf("caps %d and %d, want 8 and 128 (#462)", MaxAPIDocPaths, MaxAPIDocPathBytes)
	}
	cases := map[string]string{
		"empty":                  "",
		"relative":               "openapi.json",
		"too long":               "/" + strings.Repeat("a", MaxAPIDocPathBytes),
		"scheme":                 "https://example.test/openapi.json",
		"scheme without slashes": "http:/openapi.json",
		"host (network path)":    "//example.test/openapi.json",
		"empty segment":          "/api//openapi.json",
		"query":                  "/openapi.json?x=1",
		"fragment":               "/openapi.json#x",
		"dot-dot":                "/api/../openapi.json",
		"trailing dot-dot":       "/api/..",
		"dot segment":            "/./openapi.json",
		"encoded slash":          "/api%2Fopenapi.json",
		"encoded slash lower":    "/api%2fopenapi.json",
		"encoded backslash":      "/api%5Copenapi.json",
		"encoded dot":            "/%2E%2E/openapi.json",
		"bad escape":             "/api%zzopenapi.json",
		"short escape":           "/api%2",
		"space":                  "/open api.json",
		"leading space":          " /openapi.json",
		"trailing space":         "/openapi.json ",
		"tab":                    "/open\tapi.json",
		"newline":                "/openapi.json\n",
		"control":                "/open\x01api.json",
		"DEL":                    "/open\x7fapi.json",
		"non-ASCII":              "/öpenapi.json",
		"backslash":              "/api\\openapi.json",
		"angle bracket":          "/<openapi>.json",
		"quote":                  "/open\"api.json",
	}
	for name, p := range cases {
		t.Run(name, func(t *testing.T) {
			err := validAPIDocPath(p)
			if err == nil {
				t.Fatalf("%q was accepted", p)
			}
			// Through ParseScope as well: the error names the key and the scope is refused, nothing is trimmed.
			doc := apiDocBaseScope + "api_doc_paths: [" + yamlQuote(p) + "]\n"
			sc, perr := ParseScope([]byte(doc), ScopeOptions{})
			if perr == nil || sc != nil || !strings.Contains(perr.Error(), "api_doc_paths") {
				t.Fatalf("ParseScope(%q) = %v, %v; want a refusal naming api_doc_paths", doc, sc, perr)
			}
		})
	}

	nine := make([]string, MaxAPIDocPaths+1)
	for i := range nine {
		nine[i] = "/p" + string(rune('a'+i)) + ".json"
	}
	_, err := ParseScope([]byte(apiDocBaseScope+"api_doc_paths: ["+strings.Join(nine, ", ")+"]\n"), ScopeOptions{})
	if err == nil || !strings.Contains(err.Error(), "api_doc_paths has 9 entries, max 8") {
		t.Fatalf("nine entries: %v, want the cap error (no truncation)", err)
	}
	_, err = ParseScope([]byte(apiDocBaseScope+"api_doc_paths: [/a.json, /b.json, /a.json]\n"), ScopeOptions{})
	if err == nil || !strings.Contains(err.Error(), `"/a.json" is listed twice`) {
		t.Fatalf("duplicate: %v, want a duplicate error (no silent dedup)", err)
	}
	_, err = ParseScope([]byte(apiDocBaseScope+"api_doc_paths: /openapi.json\n"), ScopeOptions{})
	if err == nil {
		t.Fatal("a scalar instead of a list was accepted")
	}
	// Every problem is reported, together with the other keys' problems.
	_, err = ParseScope([]byte(apiDocBaseScope+"custom_ports: [0]\napi_doc_paths: [relative, \"/a?b\"]\n"), ScopeOptions{})
	if err == nil || strings.Count(err.Error(), "api_doc_paths:") != 2 || !strings.Contains(err.Error(), "custom_ports") {
		t.Fatalf("errors not all reported: %v", err)
	}
}

func yamlQuote(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"' || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r < 0x20 || r == 0x7f:
			b.WriteString(`\x`)
			b.WriteByte("0123456789abcdef"[r>>4])
			b.WriteByte("0123456789abcdef"[r&15])
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// The stored document keeps absent, explicit empty and a custom list apart, and ParseScope of it yields an equal scope.
func TestAPIDocPathsCanonicalJSONRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		doc      string
		wantJSON string // substring of the canonical JSON, or "" when the key must be absent
	}{
		{apiDocBaseScope, ""},
		{apiDocBaseScope + "api_doc_paths: []\n", `"api_doc_paths":[]`},
		{apiDocBaseScope + "api_doc_paths: [/b.json, /a.json]\n", `"api_doc_paths":["/b.json","/a.json"]`},
	} {
		sc := parseAPIDocScope(t, tc.doc)
		raw, err := sc.CanonicalJSON()
		if err != nil {
			t.Fatal(err)
		}
		if tc.wantJSON == "" && strings.Contains(string(raw), "api_doc_paths") {
			t.Errorf("%q: canonical JSON %s has api_doc_paths, want it absent", tc.doc, raw)
		}
		if tc.wantJSON != "" && !strings.Contains(string(raw), tc.wantJSON) {
			t.Errorf("%q: canonical JSON %s lacks %s", tc.doc, raw, tc.wantJSON)
		}
		back := parseAPIDocScope(t, string(raw))
		if (back.APIDocPaths == nil) != (sc.APIDocPaths == nil) || !slices.Equal(back.APIDocPaths, sc.APIDocPaths) {
			t.Errorf("%q: round trip gave %#v, want %#v", tc.doc, back.APIDocPaths, sc.APIDocPaths)
		}
	}
}

// An older stored scope, written before the key existed, still parses and gets the default.
func TestAPIDocPathsOlderScopeStillParses(t *testing.T) {
	old := `{"seed_domains":["example.test"],"owned_cidrs":["192.0.2.0/24"],"owned_asns":[],"exclusions":{"domains":[],"cidrs":[],"ips":[]},"custom_ports":[8443],"sensitive_paths":["/admin"]}`
	sc := parseAPIDocScope(t, old)
	if sc.APIDocPaths != nil || !slices.Equal(sc.EffectiveAPIDocPaths(), DefaultAPIDocPaths()) {
		t.Fatalf("older scope: APIDocPaths %#v, effective %v; want absent and the default", sc.APIDocPaths, sc.EffectiveAPIDocPaths())
	}
	raw, err := sc.CanonicalJSON()
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != old {
		t.Fatalf("the canonical form of an older scope changed:\n got %s\nwant %s", raw, old)
	}
}

func TestAPIDocPathsTakePartInTheScopeRevision(t *testing.T) {
	rev := func(doc string) string {
		t.Helper()
		k, err := APIScopeRevision(parseAPIDocScope(t, doc))
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	absent := rev(apiDocBaseScope)
	// Pinned: a scope without the key keeps the revision it had before #462, so stored revisions and work items of
	// existing schedules stay current after the upgrade. This is the key of apiDocBaseScope under the pre-#462 parts.
	// (JSON null for the lists the old code built by appending to nil, [] for those it built with make.)
	legacy, err := apiKey(APIInventoryKeyVersion, "scope", []string{"example.test"}, []string{}, []uint32(nil),
		[]string(nil), []string{}, []string{}, []int(nil), []string(nil), []string(nil))
	if err != nil {
		t.Fatal(err)
	}
	if absent != legacy {
		t.Fatal("a scope without api_doc_paths changed its revision")
	}
	if got := rev(apiDocBaseScope + "api_doc_paths: [/openapi.json, /swagger.json, /v3/api-docs, /openapi.yaml]\n"); got != absent {
		t.Fatal("the explicit default list has another revision than the absent key (same effective list)")
	}
	empty := rev(apiDocBaseScope + "api_doc_paths: []\n")
	custom := rev(apiDocBaseScope + "api_doc_paths: [/a.json, /b.json]\n")
	reordered := rev(apiDocBaseScope + "api_doc_paths: [/b.json, /a.json]\n")
	defaultReordered := rev(apiDocBaseScope + "api_doc_paths: [/swagger.json, /openapi.json, /v3/api-docs, /openapi.yaml]\n")
	seen := map[string]string{absent: "absent"}
	for name, k := range map[string]string{"empty": empty, "custom": custom, "reordered": reordered, "default reordered": defaultReordered} {
		if prev, dup := seen[k]; dup {
			t.Errorf("%s has the same revision as %s", name, prev)
		}
		seen[k] = name
	}
	if again := rev("api_doc_paths: [/a.json, /b.json]\n" + apiDocBaseScope); again != custom {
		t.Fatal("key order in the document changed the revision")
	}
}

func TestAPIDocBudget(t *testing.T) {
	b := DefaultAPIDocBudget()
	if b.FetchesPerOrigin != APIDocFetchesPerOrigin || b.FetchesPerRun != APIDocFetchesPerRun ||
		APIDocFetchesPerOrigin != MaxAPIDocPaths || APIDocFetchesPerRun != 64 {
		t.Fatalf("budget %+v, want %d per origin and %d per run", b, MaxAPIDocPaths, 64)
	}
	// The document size cap is the offline import's, not a new number.
	if b.Document != DefaultOfflineOpenAPILimits() || b.Document.JSON.MaxBytes != 2<<20 {
		t.Fatalf("document limits %+v, want DefaultOfflineOpenAPILimits", b.Document)
	}

	f, err := NewAPIDocFetchBudget(b)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < APIDocFetchesPerOrigin; i++ {
		if err := f.Take("https://a.example.test:443"); err != nil {
			t.Fatalf("fetch %d on one origin: %v", i+1, err)
		}
	}
	if err := f.Take("https://a.example.test:443"); !errors.Is(err, ErrAPIDocBudget) {
		t.Fatalf("fetch %d on one origin: %v, want ErrAPIDocBudget", APIDocFetchesPerOrigin+1, err)
	}
	if f.Used() != APIDocFetchesPerOrigin {
		t.Fatalf("a refused fetch was counted: used %d", f.Used())
	}
	for i := 0; f.Used() < APIDocFetchesPerRun; i++ {
		if err := f.Take("origin-" + string(rune('a'+i/APIDocFetchesPerOrigin))); err != nil {
			t.Fatalf("fetch %d in total: %v", f.Used()+1, err)
		}
	}
	if err := f.Take("a-new-origin"); !errors.Is(err, ErrAPIDocBudget) {
		t.Fatalf("fetch %d in total: %v, want ErrAPIDocBudget", APIDocFetchesPerRun+1, err)
	}

	for name, bad := range map[string]APIDocBudget{
		"zero per origin":    {FetchesPerOrigin: 0, FetchesPerRun: 1, Document: DefaultOfflineOpenAPILimits()},
		"over per origin":    {FetchesPerOrigin: APIDocFetchesPerOrigin + 1, FetchesPerRun: 1, Document: DefaultOfflineOpenAPILimits()},
		"over per run":       {FetchesPerOrigin: 1, FetchesPerRun: APIDocFetchesPerRun + 1, Document: DefaultOfflineOpenAPILimits()},
		"no document limits": {FetchesPerOrigin: 1, FetchesPerRun: 1},
	} {
		if _, err := NewAPIDocFetchBudget(bad); err == nil {
			t.Errorf("%s: accepted, want rejected (not clamped)", name)
		}
	}
	var zero APIDocFetchBudget
	if err := zero.Take("x"); !errors.Is(err, ErrAPIDocBudget) {
		t.Fatal("the zero budget allowed a fetch")
	}
}
