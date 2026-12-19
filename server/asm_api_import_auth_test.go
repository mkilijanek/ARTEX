package server

import (
	"context"
	"encoding/json"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// #442: documented operation-level auth claims from an offline import, stored in asm_api_operation_claims and exported.
// The sentinel stands in every scheme name, description, header name, URL, scope and bearer format; only the closed
// tokens (and synthetic artex_ scheme names in OpenAPI) may leave the normalizer. Synthetic data only; the DB tests need
// ARTEX_PG_DSN.
const asmAuthS = asmImportSentinel

const asmAuthDoc = `{"openapi":"3.1.0","info":{"title":"t","version":"1"},
 "security":[{"hk` + asmAuthS + `":[]}],
 "components":{"securitySchemes":{
  "hk` + asmAuthS + `":{"type":"apiKey","in":"header","name":"X-` + asmAuthS + `","description":"` + asmAuthS + `"},
  "qk":{"type":"apiKey","in":"query","name":"q` + asmAuthS + `"},
  "ck":{"type":"apiKey","in":"cookie","name":"c` + asmAuthS + `"},
  "ba":{"type":"http","scheme":"Basic"},
  "be":{"type":"http","scheme":"bearer","bearerFormat":"` + asmAuthS + `"},
  "dg":{"type":"http","scheme":"` + asmAuthS + `"},
  "oa":{"type":"oauth2","flows":{"authorizationCode":{"authorizationUrl":"https://` + asmAuthS + `.example.test/a","tokenUrl":"https://` + asmAuthS + `.example.test/t","scopes":{"` + asmAuthS + `":"` + asmAuthS + `"}}}},
  "oi":{"type":"openIdConnect","openIdConnectUrl":"https://` + asmAuthS + `.example.test/.well-known/openid-configuration"},
  "mt":{"type":"mutualTLS","description":"` + asmAuthS + `"},
  "un":{"type":"` + asmAuthS + `"}}},
 "paths":{
  "/alpha":{"get":{"responses":{"200":{"description":"ok"}}},
            "post":{"security":[],"responses":{"200":{"description":"ok"}}}},
  "/bravo":{"get":{"security":[{"ba":[]},{"be":[]}],"responses":{"200":{"description":"ok"}}},
            "post":{"security":[{"qk":[]}],"responses":{"200":{"description":"ok"}}}},
  "/charlie":{"get":{"security":[{"ck":[]}],"responses":{"200":{"description":"ok"}}},
              "post":{"security":[{"dg":[]}],"responses":{"200":{"description":"ok"}}}},
  "/delta":{"get":{"security":[{"oa":["` + asmAuthS + `"]}],"responses":{"200":{"description":"ok"}}},
            "post":{"security":[{"oi":["openid"]}],"responses":{"200":{"description":"ok"}}}},
  "/echo":{"get":{"security":[{"mt":[]}],"responses":{"200":{"description":"ok"}}},
           "post":{"security":[{"qk":[],"ba":[]}],"responses":{"200":{"description":"ok"}}}},
  "/foxtrot":{"get":{"security":[{"un":[]}],"responses":{"200":{"description":"ok"}}},
              "post":{"security":[{"oa":[]},{}],"responses":{"200":{"description":"ok"}}},
              "put":{"security":[{"missing` + asmAuthS + `":[]}],"responses":{"200":{"description":"ok"}}}}}}`

// asmAuthWant are the stored tokens by "METHOD path"; "" is an operation without a claim (partial security).
var asmAuthWant = map[string]string{
	"GET /alpha":    "apiKey-header", // root security, not overridden
	"POST /alpha":   "none",          // security: [] overrides the root
	"GET /bravo":    "http-basic,http-bearer",
	"POST /bravo":   "apiKey-query",
	"GET /charlie":  "apiKey-cookie",
	"POST /charlie": "http-other",
	"GET /delta":    "oauth2",
	"POST /delta":   "openIdConnect",
	"GET /echo":     "mutualTLS",
	"POST /echo":    "",            // a requirement of two schemes (AND) is partial
	"GET /foxtrot":  "",            // an unknown scheme type is partial
	"POST /foxtrot": "none,oauth2", // {} is the anonymous alternative
	"PUT /foxtrot":  "",            // an undefined scheme name is partial
}

// asmAuthBad are strings no row or export may hold.
var asmAuthBad = []string{strings.ToLower(asmAuthS), "well-known", "x-sentinel", "openid-configuration", `"hk`, `"qk"`, `"ba"`, `"be"`, `"oa"`, `"oi"`, `"mt"`}

func asmAuthImport(t *testing.T, doc string, sid int64, mapping asm.APIOriginIdentity) (db.APIRevisionInput, asm.OfflineOpenAPIResult) {
	t.Helper()
	res, err := asm.NormalizeOfflineOpenAPI(context.Background(), []byte(doc), asm.DefaultOfflineOpenAPILimits(), mapping,
		asmImportPolicy())
	if err != nil {
		t.Fatal(err)
	}
	in, err := asmImportRevision(res, mapping, strings.Repeat("d", 64), time.Unix(1700000000, 0).UTC())
	if err != nil {
		t.Fatal(err)
	}
	return in, res
}

// asmAuthByOp folds operation claims of a revision input to asmAuthWant form, and maps operation ids to "METHOD path".
func asmAuthByOp(t *testing.T, in db.APIRevisionInput) (map[string]string, map[string]string) {
	t.Helper()
	got, names := map[string]string{}, map[string]string{}
	for _, o := range in.Operations {
		id, err := asm.APIOperationKey(o.Identity)
		if err != nil {
			t.Fatal(err)
		}
		k := o.Identity.Method + " " + o.Identity.SafePath
		names[id] = k
		var toks []string
		for _, c := range o.Claims {
			if c.Kind != asm.APIOperationClaimKindAuth || c.Confidence != asmImportClaimConfidence {
				t.Errorf("%s: claim %+v", k, c)
			}
			toks = append(toks, c.Value)
		}
		sort.Strings(toks)
		got[k] = strings.Join(toks, ",")
	}
	return got, names
}

func TestOfflineImportAuthClaimsNormalized(t *testing.T) {
	mapping := asmImportMapping(7)
	in, res := asmAuthImport(t, asmAuthDoc, 7, mapping)
	got, _ := asmAuthByOp(t, in)
	for k, want := range asmAuthWant {
		if got[k] != want {
			t.Errorf("%s: tokens %q, want %q", k, got[k], want)
		}
	}
	if len(got) != len(asmAuthWant) {
		t.Errorf("%d operations, want %d: %v", len(got), len(asmAuthWant), got)
	}
	// The operations without a claim are partial (their security could not be classified), the others are not on its account.
	for _, op := range res.Operations {
		k := op.Method + " " + op.Path
		if want, ok := asmAuthWant[k]; ok && want == "" && op.Status != asm.OfflineOpenAPIPartial {
			t.Errorf("%s: status %s, want partial", k, op.Status)
		}
	}
	raw, _ := json.Marshal(in)
	low := strings.ToLower(string(raw))
	for _, bad := range asmAuthBad {
		if strings.Contains(low, bad) {
			t.Errorf("the revision input holds %q", bad)
		}
	}

	// The revision id follows the classified tokens only: renaming a scheme, editing a description, a URL or a scope is the
	// same revision; another scheme type is another revision.
	for name, doc := range map[string]string{
		"a renamed scheme":     strings.ReplaceAll(asmAuthDoc, `"qk"`, `"renamed"`),
		"another description":  strings.Replace(asmAuthDoc, `"description":"`+asmAuthS+`"},`, `"description":"other"},`, 1),
		"another URL":          strings.ReplaceAll(asmAuthDoc, ".example.test/t", ".example.test/u"),
		"another scope":        strings.Replace(asmAuthDoc, `"oi":["openid"]`, `"oi":["profile"]`, 1),
		"another bearerFormat": strings.Replace(asmAuthDoc, `"bearerFormat":"`+asmAuthS+`"`, `"bearerFormat":"JWT"`, 1),
	} {
		if again, _ := asmAuthImport(t, doc, 7, mapping); again.RevisionID != in.RevisionID {
			t.Errorf("%s changed the revision id", name)
		}
	}
	for name, doc := range map[string]string{
		"basic to bearer":     strings.Replace(asmAuthDoc, `"scheme":"Basic"`, `"scheme":"bearer"`, 1),
		"query to header":     strings.Replace(asmAuthDoc, `"in":"query"`, `"in":"header"`, 1),
		"none to the root":    strings.Replace(asmAuthDoc, `"post":{"security":[],`, `"post":{`, 1),
		"the root to nothing": strings.Replace(asmAuthDoc, `"security":[{"hk`+asmAuthS+`":[]}],`, ``, 1),
	} {
		if again, _ := asmAuthImport(t, doc, 7, mapping); again.RevisionID == in.RevisionID {
			t.Errorf("%s kept the revision id (the digest would conflict)", name)
		}
	}
	// A document without any security keeps the revision id of a document that never had one: the id carries no auth section.
	plain := strings.Replace(asmFmtDoc, `"security":[{"k`+asmImportSentinel+`":[]}],`, ``, 1)
	plain = strings.Replace(plain, `"get":{"security":[],`, `"get":{`, 1)
	plain = strings.Replace(plain, `"post":{"security":[{"b":[]},{"u":[]}],`, `"post":{`, 1)
	p := asmClaimsImportInput(t, plain, 7)
	opIDs, paramIDs := []string{}, []string{}
	claims := map[string][]db.APIIngestClaim{}
	for _, o := range p.Operations {
		if len(o.Claims) != 0 {
			t.Fatalf("an operation of a document without security has claims: %+v", o.Claims)
		}
		id, _ := asm.APIOperationKey(o.Identity)
		opIDs = append(opIDs, id)
	}
	for _, x := range p.Parameters {
		id, _ := asm.APIParameterKey(x.Identity)
		paramIDs = append(paramIDs, id)
		if len(x.Claims) > 0 {
			claims[id] = x.Claims
		}
	}
	if rid, err := asmSpecRevisionIDWithResponses(asmImportSource, strings.TrimPrefix(p.SourceID, "import-"), p.ScopeRevision, p.ParserRevision, opIDs, paramIDs, claims, nil,
		asmTestResponses(p.Operations)); err != nil || rid != p.RevisionID {
		t.Errorf("a document without security: revision id %q (%v), want the id without an auth section %q", p.RevisionID, err, rid)
	}
}

func TestOfflineImportAuthClaimsStoredAndExported(t *testing.T) {
	f := newAPIInvFixture(t)
	pg, ctx, sid := f.s.m.pg, context.Background(), f.e
	mapping := asm.APIOriginIdentity{ScheduleID: sid, Scheme: "https", Host: "www.asm-t.example", BasePath: "/"}
	in, _ := asmAuthImport(t, asmAuthDoc, sid, mapping)
	if _, err := pg.IngestAPIRevision(ctx, in); err != nil {
		t.Fatal(err)
	}
	_, names := asmAuthByOp(t, in)

	// Stored: one row per token, documented, high; nothing else of the document.
	rows, err := pg.Query(`SELECT operation_id, claim_value FROM asm_api_operation_claims WHERE schedule_id = $1 AND revision_id = $2 ORDER BY operation_id, claim_value`, sid, in.RevisionID)
	if err != nil {
		t.Fatal(err)
	}
	stored := map[string][]string{}
	for rows.Next() {
		var op, v string
		if err := rows.Scan(&op, &v); err != nil {
			t.Fatal(err)
		}
		stored[names[op]] = append(stored[names[op]], v)
	}
	rows.Close()
	for k, want := range asmAuthWant {
		if got := strings.Join(stored[k], ","); got != want {
			t.Errorf("stored %s: %q, want %q", k, got, want)
		}
	}
	dump := strings.ToLower(asmImportSweep(t, pg, sid))
	for _, bad := range asmAuthBad {
		if strings.Contains(dump, bad) {
			t.Errorf("the inventory holds %q", bad)
		}
	}

	// A replay is a no-op: no row of any table changes.
	before := asmImportCounts(t, pg, sid)
	beforeDump := asmImportSweep(t, pg, sid)
	if res, err := pg.IngestAPIRevision(ctx, in); err != nil || !res.Replay {
		t.Fatalf("replay: %+v %v", res, err)
	}
	after := asmImportCounts(t, pg, sid)
	for k, n := range before {
		if after[k] != n {
			t.Errorf("the replay changed %s: %d -> %d", k, n, after[k])
		}
	}
	if asmImportSweep(t, pg, sid) != beforeDump {
		t.Error("the replay changed a row")
	}

	// Every export: no document value; the canonical JSON states the authentication from the claims.
	base := f.base(sid)
	org, _ := asm.NewAPIOrigin(mapping)
	paths := append(f.exportPaths(sid), base+"/graph.json", base+"/operations", base+"/openapi.json?origin="+org.ID)
	bodies := map[string]string{}
	for _, p := range paths {
		w := f.get(t, p)
		if w.Code != 200 {
			t.Fatalf("%s: %d %s", p, w.Code, w.Body)
		}
		bodies[p] = w.Body.String()
		low := strings.ToLower(w.Body.String())
		for _, bad := range asmAuthBad {
			if strings.Contains(low, bad) {
				t.Errorf("%s holds %q", p, bad)
			}
		}
	}
	var c struct {
		SchemaVersion int `json:"schema_version"`
		Operations    []struct {
			ID                   string           `json:"id"`
			Authentication       string           `json:"authentication"`
			AuthenticationClaims apiCanonClaimSet `json:"authentication_claims"`
		} `json:"operations"`
	}
	if err := json.Unmarshal([]byte(bodies[base+"/api_inventory.json"]), &c); err != nil || c.SchemaVersion != 4 {
		t.Fatalf("canonical: %v version %d", err, c.SchemaVersion)
	}
	seen := 0
	for _, o := range c.Operations {
		k, ok := names[o.ID]
		if !ok {
			continue
		}
		seen++
		var vals []string
		for _, cl := range o.AuthenticationClaims.Claims {
			vals = append(vals, cl.Value)
			if cl.Provenance != asm.APISchemaFactDocumented || cl.Confidence != "high" || cl.SourceID != in.SourceID || cl.RevisionID != in.RevisionID {
				t.Errorf("%s: claim %+v", k, cl)
			}
		}
		want, wantAuth, wantStatus := asmAuthWant[k], "documented", "claimed"
		if want == "" {
			wantAuth, wantStatus = "unknown", "not_exported"
		}
		if strings.Join(vals, ",") != want || o.Authentication != wantAuth || o.AuthenticationClaims.Status != wantStatus || o.AuthenticationClaims.Conflict {
			t.Errorf("canonical %s: %s %s %v, want %s %s %q", k, o.Authentication, o.AuthenticationClaims.Status, vals, wantAuth, wantStatus, want)
		}
	}
	if seen != len(asmAuthWant) {
		t.Errorf("the canonical export lists %d of the %d operations", seen, len(asmAuthWant))
	}

	// OpenAPI: the security of each operation under synthetic scheme names, and only the schemes it uses. Normalizing the
	// export again yields the same tokens (the round trip of the closed set).
	doc := bodies[base+"/openapi.json?origin="+org.ID]
	var m map[string]any
	if err := json.Unmarshal([]byte(doc), &m); err != nil {
		t.Fatal(err)
	}
	if _, root := m["security"]; root {
		t.Error("the export has a root security requirement")
	}
	schemes, _ := m["components"].(map[string]any)["securitySchemes"].(map[string]any)
	if len(schemes) != 9 {
		t.Errorf("%d security schemes, want the 9 distinct non-none tokens: %v", len(schemes), schemes)
	}
	apiOpenAPIWalk(t, m, "$")
	back, err := asm.NormalizeOfflineOpenAPI(ctx, []byte(doc), asm.DefaultOfflineOpenAPILimits(), mapping,
		asmImportPolicy())
	if err != nil {
		t.Fatalf("the exported document does not normalize: %v", err)
	}
	for _, op := range back.Operations {
		k := op.Method + " " + op.Path
		got := ""
		if op.Auth != nil && op.Auth.Status == asm.OfflineOpenAPIComplete {
			got = strings.Join(op.Auth.Tokens, ",")
		}
		if want, ok := asmAuthWant[k]; !ok || got != want {
			t.Errorf("round trip %s: %q, want %q", k, got, want)
		}
	}
	if len(back.Operations) != len(asmAuthWant) {
		t.Errorf("round trip: %d operations, want %d", len(back.Operations), len(asmAuthWant))
	}
}

// Two documenting sources that disagree on one operation's auth: the canonical JSON states the conflict with both claims
// and their sources, and the OpenAPI projection states neither as fact (no security, x-artex-authentication conflict). An
// operation both sources agree on stays documented.
func TestOfflineImportAuthClaimsConflictAcrossSources(t *testing.T) {
	f := newAPIInvFixture(t)
	pg, ctx, sid := f.s.m.pg, context.Background(), f.e
	mapping := asm.APIOriginIdentity{ScheduleID: sid, Scheme: "https", Host: "www.asm-t.example", BasePath: "/"}
	doc := func(getSecurity string) string {
		return `{"openapi":"3.1.0","info":{"title":"t","version":"1"},
 "components":{"securitySchemes":{"be":{"type":"http","scheme":"bearer"},"ba":{"type":"http","scheme":"basic"}}},
 "paths":{"/alpha":{"get":{"security":` + getSecurity + `,"responses":{"200":{"description":"ok"}}},
                    "post":{"security":[{"ba":[]}],"responses":{"200":{"description":"ok"}}}}}}`
	}
	first, _ := asmAuthImport(t, doc(`[{"be":[]}]`), sid, mapping)
	second, _ := asmAuthImport(t, doc(`[]`), sid, mapping)
	second.SourceID = first.SourceID + "-second"
	for _, in := range []db.APIRevisionInput{first, second} {
		if _, err := pg.IngestAPIRevision(ctx, in); err != nil {
			t.Fatal(err)
		}
	}
	_, names := asmAuthByOp(t, first)

	base := f.base(sid)
	var c struct {
		Operations []struct {
			ID                   string           `json:"id"`
			Authentication       string           `json:"authentication"`
			AuthenticationClaims apiCanonClaimSet `json:"authentication_claims"`
		} `json:"operations"`
	}
	if w := f.get(t, base+"/api_inventory.json"); w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &c) != nil {
		t.Fatalf("canonical: %d %s", w.Code, w.Body)
	}
	seen := map[string]bool{}
	for _, o := range c.Operations {
		k := names[o.ID]
		var got []string
		for _, cl := range o.AuthenticationClaims.Claims {
			got = append(got, cl.SourceID+"="+cl.Value)
		}
		switch k {
		case "GET /alpha":
			seen[k] = true
			want := first.SourceID + "=http-bearer," + second.SourceID + "=none"
			if o.Authentication != "conflict" || o.AuthenticationClaims.Status != "claimed" || !o.AuthenticationClaims.Conflict || strings.Join(got, ",") != want {
				t.Errorf("GET /alpha: %s %+v, want conflict with %s", o.Authentication, o.AuthenticationClaims, want)
			}
		case "POST /alpha":
			seen[k] = true
			if o.Authentication != "documented" || o.AuthenticationClaims.Conflict || len(got) != 2 {
				t.Errorf("POST /alpha: %s %+v, want documented by both sources", o.Authentication, o.AuthenticationClaims)
			}
		}
	}
	if len(seen) != 2 {
		t.Fatalf("the canonical export lacks an operation: %v", seen)
	}

	org, _ := asm.NewAPIOrigin(mapping)
	w := f.get(t, base+"/openapi.json?origin="+org.ID)
	var m map[string]any
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &m) != nil {
		t.Fatalf("openapi: %d %s", w.Code, w.Body)
	}
	paths, _ := m["paths"].(map[string]any)
	item, _ := paths["/alpha"].(map[string]any)
	get, _ := item["get"].(map[string]any)
	post, _ := item["post"].(map[string]any)
	if get == nil || post == nil {
		t.Fatalf("the OpenAPI export lacks /alpha: %v", paths)
	}
	if _, ok := get["security"]; ok || get["x-artex-authentication"] != "conflict" {
		t.Errorf("GET /alpha in OpenAPI: security %v, x-artex-authentication %v; want no security and conflict", get["security"], get["x-artex-authentication"])
	}
	if sec, _ := json.Marshal(post["security"]); string(sec) != `[{"artex_http_basic":[]}]` || post["x-artex-authentication"] != "documented" {
		t.Errorf("POST /alpha in OpenAPI: security %s, x-artex-authentication %v", sec, post["x-artex-authentication"])
	}
	schemes, _ := m["components"].(map[string]any)["securitySchemes"].(map[string]any)
	if _, ok := schemes["artex_http_bearer"]; ok || len(schemes) != 1 {
		t.Errorf("the conflicting token became a scheme: %v", schemes)
	}
	if strings.Contains(w.Body.String(), "http_bearer") {
		t.Error("the OpenAPI export states the conflicting bearer claim")
	}
}

// asmTestResponses are the response sets (#324) of an import input, by operation id, as asmSpecRevision keys them.
func asmTestResponses(ops []db.APIIngestOperation) map[string]*db.APIIngestResponseSet {
	out := map[string]*db.APIIngestResponseSet{}
	for _, o := range ops {
		if o.Responses == nil {
			continue
		}
		id, _ := asm.APIOperationKey(o.Identity)
		out[id] = o.Responses
	}
	return out
}
