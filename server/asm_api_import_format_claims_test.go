package server

import (
	"context"
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// #323 (offline-openapi/2): documented format and presence-flag claims from an offline import. Security requirements are
// operation-level auth claims (#442), never parameter claims. The sentinel stands in every value place: a non-allowlisted format, a pattern, enum members, a default, an
// example, descriptions, security scheme names, URLs and scopes. Synthetic data only. The DB tests need ARTEX_PG_DSN.
const asmFmtDoc = `{"openapi":"3.1.0","info":{"title":"t","version":"1","description":"` + asmImportSentinel + `"},
 "security":[{"k` + asmImportSentinel + `":[]}],
 "components":{"securitySchemes":{
  "k` + asmImportSentinel + `":{"type":"apiKey","in":"header","name":"X-` + asmImportSentinel + `","description":"` + asmImportSentinel + `"},
  "b":{"type":"http","scheme":"basic"},"br":{"type":"http","scheme":"bearer","bearerFormat":"` + asmImportSentinel + `"},
  "o":{"type":"oauth2","flows":{"clientCredentials":{"tokenUrl":"https://` + asmImportSentinel + `.example.test/t","scopes":{"` + asmImportSentinel + `":"x"}}}},
  "oi":{"type":"openIdConnect","openIdConnectUrl":"https://` + asmImportSentinel + `.example.test/c"},
  "m":{"type":"mutualTLS"},"u":{"type":"` + asmImportSentinel + `"}}},
 "paths":{"/things":{
  "get":{"security":[],"parameters":[
   {"name":"when","in":"query","schema":{"type":"string","format":"date-time"}},
   {"name":"odd","in":"query","schema":{"type":"string","format":"` + asmImportSentinel + `"}},
   {"name":"bounded","in":"query","schema":{"type":"integer","format":"int32","minimum":4471,"maximum":4472}},
   {"name":"rich","in":"query","schema":{"type":"string","pattern":"` + asmImportSentinel + `","enum":["` + asmImportSentinel + `"],
     "default":"` + asmImportSentinel + `","example":"` + asmImportSentinel + `","deprecated":true,"readOnly":true,"maxLength":4473}},
   {"name":"counted","in":"query","schema":{"type":"integer","example":5517,"minimum":-5,"exclusiveMaximum":100}},
   {"name":"ranged","in":"query","schema":{"type":"string","maxLength":1234567890}},
   {"name":"badflag","in":"query","schema":{"type":"string","readOnly":"` + asmImportSentinel + `"}},
   {"name":"badformat","in":"query","schema":{"type":"string","format":7}}],
   "responses":{"200":{"description":"ok","content":{"application/json":{"schema":{"type":"object","properties":{
    "mail":{"type":"string","format":"email","writeOnly":true},
    "tags":{"type":"array","uniqueItems":true,"items":{"type":"string","format":"uuid"}}}}}}}}},
  "post":{"security":[{"b":[]},{"u":[]}],"requestBody":{"required":true,"content":{"application/json":{"schema":{"type":"string","format":"binary"}}}}}}}}`

// asmFmtWant are the claims of asmFmtDoc by parameter: allowlisted formats and presence flags, never a value or an auth
// claim (auth is an operation-level claim since #442, see asmFmtOpAuth); a malformed keyword leaves its node without claims.
var asmFmtWant = map[string]string{
	"request||query|when||":                            "format=date-time,type=string",
	"request||query|odd||":                             "type=string",
	"request||query|bounded||":                         "constraint=maximum=4472,constraint=minimum=4471,format=int32,type=integer",
	"request||query|rich||":                            "constraint=deprecated,constraint=has_default,constraint=has_enum,constraint=has_pattern,constraint=max_length=4473,constraint=read_only,type=string",
	"request||query|counted||":                         "constraint=exclusive_maximum=100,constraint=minimum=-5,type=integer",
	"response|200|body||" + asmClaimsJSON + "|":        "media_type=application/json,type=object",
	"response|200|body||" + asmClaimsJSON + "|mail":    "constraint=write_only,format=email,media_type=application/json,requiredness=optional,type=string",
	"response|200|body||" + asmClaimsJSON + "|tags":    "constraint=unique_items,media_type=application/json,requiredness=optional,type=array",
	"response|200|body||" + asmClaimsJSON + "|tags.[]": "format=uuid,media_type=application/json,type=string",
	"request||body||" + asmClaimsJSON + "|":            "format=binary,media_type=application/json,requiredness=required,type=string",
}

// asmFmtOpAuth are the operation claims of asmFmtDoc by method.
var asmFmtOpAuth = map[string]string{"GET": "auth=none", "POST": ""}

// asmFmtBad are strings no claim, row or export may hold: the sentinel and the numeric example 5517 (a declared bound is
// claimed; an example never is).
var asmFmtBad = []string{strings.ToLower(asmImportSentinel), "=5517", ":5517"}

func TestOfflineImportFormatAndFlagClaims(t *testing.T) {
	in := asmClaimsImportInput(t, asmFmtDoc, 7)
	got := map[string]string{}
	for _, p := range in.Parameters {
		k := asmClaimsParamKey(p.Identity)
		for _, c := range p.Claims {
			if c.Kind == asm.APISchemaKindAuth {
				t.Errorf("%s: auth claim %q on a parameter (auth is an operation-level claim)", k, c.Value)
			}
			for _, bad := range asmFmtBad {
				if strings.Contains(strings.ToLower(c.Value), bad) {
					t.Errorf("%s: a document value reached a claim: %s", k, c.Value)
				}
			}
		}
		if len(p.Claims) > 0 {
			got[k] = asmClaimsSet(p.Claims)
		}
	}
	for k, want := range asmFmtWant {
		if got[k] != want {
			t.Errorf("%s: claims %q, want %q", k, got[k], want)
		}
	}
	for k, v := range got {
		if _, ok := asmFmtWant[k]; !ok {
			t.Errorf("%s: unexpected claims %q", k, v)
		}
	}
	// #442: the operation-level auth claims. GET has security: [] (none); POST names http basic or a scheme of an unknown
	// type, so it is partial and carries no claim. Before #442 neither had one; the positive GET claim is the new behaviour.
	for _, o := range in.Operations {
		var toks []string
		for _, c := range o.Claims {
			toks = append(toks, c.Kind+"="+c.Value)
		}
		if got, want := strings.Join(toks, ","), asmFmtOpAuth[o.Identity.Method]; got != want {
			t.Errorf("%s: operation claims %q, want %q", o.Identity.Method, got, want)
		}
	}
	// The same document keys the same revision; another format is another revision.
	if again := asmClaimsImportInput(t, asmFmtDoc+"\n", 7); again.RevisionID != in.RevisionID {
		t.Error("same document, other revision id")
	}
	if other := asmClaimsImportInput(t, strings.Replace(asmFmtDoc, `"format":"date-time"`, `"format":"date"`, 1), 7); other.RevisionID == in.RevisionID {
		t.Error("a changed format kept the revision id (the digest would conflict)")
	}
}

// Every allowlisted format and presence flag is keyable as a revision member, injectively; a value outside the token
// alphabet (a bound, an underscore in a format, upper case) is refused, never keyed.
func TestOfflineImportClaimTokens(t *testing.T) {
	member := regexp.MustCompile(`^[a-z0-9_]{1,64}$`)
	formats := []string{"int32", "int64", "float", "double", "byte", "binary", "date", "date-time", "time", "duration", "password",
		"email", "idn-email", "hostname", "idn-hostname", "ipv4", "ipv6", "uri", "uri-reference", "iri", "iri-reference",
		"uri-template", "uuid", "json-pointer", "relative-json-pointer", "regex"}
	flags := []string{"nullable", "deprecated", "read_only", "write_only", "unique_items", "has_pattern", "has_enum", "has_default"}
	seen := map[string]string{}
	check := func(kind string, values []string) {
		for _, v := range values {
			c := db.APIIngestClaim{Kind: kind, Value: v, Confidence: asmImportClaimConfidence}
			if !asmImportClaimOK(c) {
				t.Fatalf("%s %q is not a claim-model token", kind, v)
			}
			tok, ok := asmImportClaimToken(c)
			if !ok || !member.MatchString(tok) {
				t.Fatalf("%s %q: token %q %v", kind, v, tok, ok)
			}
			if prev, dup := seen[tok]; dup {
				t.Fatalf("%s %q and %s share the token %q", kind, v, prev, tok)
			}
			seen[tok] = kind + " " + v
		}
	}
	check(asm.APISchemaKindFormat, formats)
	check(asm.APISchemaKindConstraint, flags)
	check(asm.APISchemaKindConstraint, []string{"min_length=3", "min_length=30", "minimum=-5", "minimum=5", "exclusive_minimum=5",
		"maximum=999999999", "multiple_of=7", "max_properties=0"})
	if tok, _ := asmImportClaimToken(db.APIIngestClaim{Kind: asm.APISchemaKindConstraint, Value: "minimum=-5"}); tok != "c_minimum_n5" {
		t.Errorf("bound token %q", tok)
	}
	if tok, _ := asmImportClaimToken(db.APIIngestClaim{Kind: asm.APISchemaKindConstraint, Value: "nullable"}); tok != "c_nullable" {
		t.Errorf("the nullable token changed: %q (stored revision ids would change)", tok)
	}
	for _, c := range []db.APIIngestClaim{{Kind: asm.APISchemaKindConstraint, Value: "min_length=1.5"}, {Kind: asm.APISchemaKindConstraint, Value: "min_length=1234567890"},
		{Kind: asm.APISchemaKindConstraint, Value: "pattern=a"}, {Kind: asm.APISchemaKindConstraint, Value: "minimum=-0"}, {Kind: asm.APISchemaKindFormat, Value: "date_time"},
		{Kind: asm.APISchemaKindFormat, Value: "UUID"}, {Kind: asm.APISchemaKindType, Value: "int32"}, {Kind: asm.APISchemaKindAuth, Value: "none"},
		{Kind: asm.APISchemaKindFormat, Value: ""}} {
		if tok, ok := asmImportClaimToken(c); ok {
			t.Errorf("%s %q keyed as %q", c.Kind, c.Value, tok)
		}
	}
}

// The new claims are stored in the import transaction and exported (api_inventory.json schema 4, OpenAPI keywords); no
// value of the document reaches a row or an export.
func TestOfflineImportFormatClaimsStoredAndExported(t *testing.T) {
	f := newAPIInvFixture(t)
	pg, ctx, sid := f.s.m.pg, context.Background(), f.e
	mapping := asm.APIOriginIdentity{ScheduleID: sid, Scheme: "https", Host: "www.asm-t.example", BasePath: "/"}
	res, err := asm.NormalizeOfflineOpenAPI(ctx, []byte(asmFmtDoc), asm.DefaultOfflineOpenAPILimits(), mapping,
		asmImportPolicy())
	if err != nil {
		t.Fatal(err)
	}
	in, err := asmImportRevision(res, mapping, strings.Repeat("d", 64), time.Unix(1700000000, 0).UTC())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pg.IngestAPIRevision(ctx, in); err != nil {
		t.Fatal(err)
	}
	got := asmClaimsByKey(t, in, asmClaimsRows(t, pg, sid, in.RevisionID))
	for k, want := range asmFmtWant {
		if got[k] != want {
			t.Errorf("stored %s: %q, want %q", k, got[k], want)
		}
	}
	dump := strings.ToLower(asmImportSweep(t, pg, sid))
	if !strings.Contains(dump, `"claim_value":"max_length=4473"`) || !strings.Contains(dump, `"claim_value":"minimum=-5"`) {
		t.Error("the declared bounds were not stored")
	}
	for _, bad := range append([]string{"1234567890"}, asmFmtBad...) {
		if strings.Contains(dump, bad) {
			t.Errorf("the inventory holds %q", bad)
		}
	}
	// Auth is never a parameter claim; the one operation claim (GET security: []) is stored as such (#442).
	for _, r := range asmClaimsRows(t, pg, sid, in.RevisionID) {
		if r.kind == asm.APISchemaKindAuth {
			t.Errorf("a parameter auth claim was stored: %+v", r)
		}
	}
	if !strings.Contains(dump, `"claim_kind":"auth","claim_value":"none"`) {
		t.Error("the documented security: [] of GET was not stored as an operation claim")
	}

	base := f.base(sid)
	org, _ := asm.NewAPIOrigin(mapping)
	canon, openapi := f.get(t, base+"/api_inventory.json"), f.get(t, base+"/openapi.json?origin="+org.ID)
	for _, w := range []string{canon.Body.String(), openapi.Body.String()} {
		low := strings.ToLower(w)
		for _, bad := range asmFmtBad {
			if strings.Contains(low, bad) {
				t.Errorf("an export holds %q", bad)
			}
		}
	}
	if canon.Code != 200 || openapi.Code != 200 {
		t.Fatalf("exports %d %d", canon.Code, openapi.Code)
	}
	var c apiCanonTest
	if err := json.Unmarshal(canon.Body.Bytes(), &c); err != nil || c.SchemaVersion != 4 {
		t.Fatalf("canonical: %v version %d", err, c.SchemaVersion)
	}
	names := map[string]string{}
	for _, p := range in.Parameters {
		id, _ := asm.APIParameterKey(p.Identity)
		names[id] = asmClaimsParamKey(p.Identity)
	}
	byName := map[string]apiCanonSchema{}
	for _, p := range c.Parameters {
		byName[names[p.ID]] = p.Schema
	}
	one := func(s apiCanonClaimSet) string {
		if s.Status != "claimed" || len(s.Claims) != 1 {
			return s.Status
		}
		return s.Claims[0].Value
	}
	rich := byName["request||query|rich||"]
	for name, pair := range map[string][2]string{
		"when format":     {one(byName["request||query|when||"].Format), "date-time"},
		"odd format":      {one(byName["request||query|odd||"].Format), "not_exported"},
		"rich deprecated": {one(rich.Deprecated), "deprecated"},
		"rich read_only":  {one(rich.ReadOnly), "read_only"},
		"rich has_enum":   {one(rich.HasEnum), "has_enum"},
		"rich write_only": {one(rich.WriteOnly), "not_exported"},
		"mail write_only": {one(byName["response|200|body||"+asmClaimsJSON+"|mail"].WriteOnly), "write_only"},
		"tags unique":     {one(byName["response|200|body||"+asmClaimsJSON+"|tags"].UniqueItems), "unique_items"},
		"rich max_length": {one(rich.Bounds["max_length"]), "max_length=4473"},
		"counted minimum": {one(byName["request||query|counted||"].Bounds["minimum"]), "minimum=-5"},
		"ranged bound":    {one(byName["request||query|ranged||"].Bounds["max_length"]), "not_exported"},
	} {
		if pair[0] != pair[1] {
			t.Errorf("canonical %s: %s, want %s", name, pair[0], pair[1])
		}
	}
	// OpenAPI: the format and the boolean keywords; pattern, enum and default are named without a value.
	body := openapi.Body.String()
	for _, want := range []string{`"format":"date-time"`, `"format":"int32"`, `"deprecated":true`, `"readOnly":true`,
		`"x-artex-documented-constraints":["has_default","has_enum","has_pattern"]`, `"format":"binary"`, `"maxLength":4473`,
		`"minimum":4471`, `"maximum":4472`, `"minimum":-5`, `"exclusiveMaximum":100`} {
		if !strings.Contains(body, want) {
			t.Errorf("the OpenAPI document lacks %s", want)
		}
	}
	for _, bad := range []string{`"pattern"`, `"enum"`, `"default":"`, `"example"`, "1234567890"} {
		if strings.Contains(body, bad) {
			t.Errorf("the OpenAPI document holds %s", bad)
		}
	}
	// #511: the nested response body of the canonical export is inlined at its body paths, each nested schema naming its
	// canonical record by x-artex-id, with the stored documented claims and no projection omission.
	var doc struct {
		Paths map[string]map[string]struct {
			Responses map[string]struct {
				Content map[string]struct {
					Schema map[string]any `json:"schema"`
				} `json:"content"`
			} `json:"responses"`
		} `json:"paths"`
		Inventory struct {
			Omissions []asm.APIProjectionOmission `json:"omissions"`
		} `json:"x-artex-inventory"`
	}
	if err := json.Unmarshal(openapi.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Inventory.Omissions) != 0 {
		t.Errorf("projection omissions %+v", doc.Inventory.Omissions)
	}
	root := doc.Paths["/things"]["get"].Responses["200"].Content["application/json"].Schema
	var strip func(s map[string]any, path string) map[string]any
	strip = func(s map[string]any, path string) map[string]any {
		out := map[string]any{}
		for k, v := range s {
			switch k {
			case "x-artex-id":
				if want := "response|200|body||" + asmClaimsJSON + "|" + path; names[v.(string)] != want {
					t.Errorf("nested schema at %q names %s, want the record %s", path, names[v.(string)], want)
				}
			case "x-artex-source", "x-artex-source-kind", "x-artex-evidence":
			case "properties":
				props := map[string]any{}
				for n, c := range v.(map[string]any) {
					props[n] = strip(c.(map[string]any), strings.TrimPrefix(path+"."+n, "."))
				}
				out[k] = props
			case "items":
				out[k] = strip(v.(map[string]any), path+".[]")
			default:
				out[k] = v
			}
		}
		return out
	}
	nestedJSON, _ := json.Marshal(strip(root, ""))
	if want := `{"properties":{"mail":{"format":"email","type":"string","writeOnly":true,"x-artex-requiredness":"optional"},"tags":{"items":{"format":"uuid","type":"string","x-artex-requiredness":"unknown"},"type":"array","uniqueItems":true,"x-artex-requiredness":"optional"}},"type":"object"}`; string(nestedJSON) != want {
		t.Errorf("nested response schema\n got %s\nwant %s", nestedJSON, want)
	}
}

// The parser bump (offline-openapi/2) gives a document stored by the previous parser one new revision (never a conflict);
// importing it again is a no-op.
func TestOfflineImportParserBumpReplaysOnce(t *testing.T) {
	ctx := context.Background()
	g := newASMFixtureWith(t, "", nil)
	pg, sid := g.s.m.pg, g.sched.ID
	sched, err := pg.GetASMSchedule(ctx, sid)
	if err != nil {
		t.Fatal(err)
	}
	base, _, err := sched.Parse()
	if err != nil {
		t.Fatal(err)
	}
	// The revision offline-openapi/1 stored: the same membership, its claims (no format, no flag but nullable), its id.
	in := asmClaimsImportInput(t, asmFmtDoc, sid)
	if in.ScopeRevision, err = asm.APIScopeRevision(base); err != nil {
		t.Fatal(err)
	}
	in.ParserRevision = asmImportParserRevision("offline-openapi/1")
	for i := range in.Operations {
		in.Operations[i].Responses = nil // offline-openapi/1 stored no response sets (#324)
	}
	var opIDs, paramIDs []string
	claims := map[string][]db.APIIngestClaim{}
	for _, o := range in.Operations {
		id, _ := asm.APIOperationKey(o.Identity)
		opIDs = append(opIDs, id)
	}
	for i := range in.Parameters {
		id, _ := asm.APIParameterKey(in.Parameters[i].Identity)
		paramIDs = append(paramIDs, id)
		var keep []db.APIIngestClaim
		for _, c := range in.Parameters[i].Claims {
			if c.Kind != asm.APISchemaKindFormat && (c.Kind != asm.APISchemaKindConstraint || c.Value == "nullable") {
				keep = append(keep, c)
			}
		}
		in.Parameters[i].Claims = keep
		if len(keep) > 0 {
			claims[id] = keep
		}
	}
	if in.RevisionID, err = asmImportRevisionID(strings.TrimPrefix(in.SourceID, "import-"), in.ScopeRevision, "offline-openapi/1", opIDs, paramIDs, claims); err != nil {
		t.Fatal(err)
	}
	for i := range in.Operations {
		in.Operations[i].EvidenceRef = in.RevisionID
	}
	for i := range in.Parameters {
		in.Parameters[i].EvidenceRef = in.RevisionID
	}
	if _, err := pg.IngestAPIRevision(ctx, in); err != nil {
		t.Fatal(err)
	}
	old := in.RevisionID

	rid, err := g.s.asmImportOfflineOpenAPI(ctx, sid, []byte(asmFmtDoc), asmImportMapping(sid))
	if err != nil || rid == old {
		t.Fatalf("import after the parser bump: %q %v (old %q)", rid, err, old)
	}
	revs, _, err := pg.ListAPISourceRevisions(ctx, sid, in.SourceID, 0, 10)
	if err != nil || len(revs) != 2 || revs[0].RevisionID != rid || revs[0].ParserRevision != "offline-openapi-3" ||
		revs[1].RevisionID != old || revs[1].ParserRevision != "offline-openapi-1" {
		t.Fatalf("ledger: %v %+v", err, revs)
	}
	before := asmImportCounts(t, pg, sid)
	before["dump"] = len(asmImportSweep(t, pg, sid))
	again, err := g.s.asmImportOfflineOpenAPI(ctx, sid, []byte(" "+asmFmtDoc), asmImportMapping(sid))
	if err != nil || again != rid {
		t.Fatalf("second import after the bump: %q %v, want the replay of %q", again, err, rid)
	}
	after := asmImportCounts(t, pg, sid)
	after["dump"] = len(asmImportSweep(t, pg, sid))
	for k, n := range before {
		if after[k] != n {
			t.Errorf("the replay changed %s: %d -> %d", k, n, after[k])
		}
	}
}
