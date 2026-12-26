package postman

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	goparser "go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/mkilijanek/artex/asm"
)

var update = flag.Bool("update", false, "rewrite the golden files")

// sentinel stands in every value slot of the fixtures.
const sentinel = "sentinelvalue"

var testOrigin = asm.APIOriginIdentity{ScheduleID: 7, Scheme: "https", Host: "api.example.com", BasePath: "/v1"}

func testPolicy() Policy {
	clean := func(s string) bool { return !strings.Contains(strings.ToLower(s), sentinel) }
	return Policy{
		ApprovePath: clean,
		ApproveName: func(_ []asm.APIPathSegment, n string) bool {
			l := strings.ToLower(n)
			return clean(n) && !strings.Contains(l, "token") && !strings.Contains(l, "password")
		},
		ApproveFolder: clean,
		BaseVariable:  "baseUrl",
	}
}

func fixture(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// collection wraps items into a v2.1 collection.
func collection(items string) []byte {
	return []byte(`{"info":{"name":"n","schema":"https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},"item":` + items + `}`)
}

func parse(t *testing.T, data []byte, origin asm.APIOriginIdentity, pol Policy) Result {
	t.Helper()
	r, err := Parse(context.Background(), data, DefaultLimits(), origin, pol)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func omitted(r Result, code string) int {
	for _, o := range r.Coverage.Omissions {
		if o.Code == code {
			return o.Count
		}
	}
	return 0
}

func TestGolden(t *testing.T) {
	var ops [][]Operation
	for _, name := range []string{"v21", "v20"} {
		r := parse(t, fixture(t, name+".json"), testOrigin, testPolicy())
		ops = append(ops, r.Operations)
		got, err := json.MarshalIndent(r, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, '\n')
		file := name + ".golden.json"
		if *update {
			if err := os.WriteFile(filepath.Join("testdata", file), got, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if want := fixture(t, file); !bytes.Equal(got, want) {
			t.Errorf("%s differs from the golden file:\n%s", name, got)
		}
	}
	if !reflect.DeepEqual(ops[0], ops[1]) {
		t.Error("v2.0 and v2.1 of the same collection give different operations")
	}
}

// Even with a policy that approves everything, no value slot reaches the
// result: only names and paths do, and the fixture's sentinel is in none that
// the parser itself accepts.
func TestValuesNeverReachTheResult(t *testing.T) {
	pol := testPolicy()
	pol.ApprovePath = func(string) bool { return true }
	pol.ApproveName = func([]asm.APIPathSegment, string) bool { return true }
	pol.ApproveFolder = func(string) bool { return true }
	for _, name := range []string{"v21.json", "v20.json"} {
		data := fixture(t, name)
		if !bytes.Contains(bytes.ToLower(data), []byte(sentinel)) {
			t.Fatal("the fixture has no sentinel")
		}
		b, err := parse(t, data, testOrigin, pol).CanonicalJSON()
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(bytes.ToLower(b), []byte(sentinel)) {
			t.Errorf("%s: a value reached the result: %s", name, b)
		}
	}
}

// An operation has the identity the OpenAPI import gives the same declaration.
func TestIdentityMatchesOpenAPI(t *testing.T) {
	r := parse(t, collection(`[{"request":{"method":"GET","url":"https://api.example.com/v1/users/:id?q=1"}}]`), testOrigin, testPolicy())
	spec := `{"openapi":"3.1.0","paths":{"/users/{id}":{"get":{"parameters":[{"name":"id","in":"path","required":true,"schema":{}},{"name":"q","in":"query","schema":{}}]}}}}`
	o, err := asm.NormalizeOfflineOpenAPI(context.Background(), []byte(spec), asm.DefaultOfflineOpenAPILimits(), testOrigin,
		asm.OfflineOpenAPIPolicy{ApprovePath: func(string) bool { return true }, ApproveName: func([]asm.APIPathSegment, string) bool { return true }})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Operations) != 1 || len(o.Operations) != 1 || r.Operations[0].ID != o.Operations[0].ID {
		t.Fatalf("operation identities differ: %+v / %+v", r.Operations, o.Operations)
	}
	ids := map[string]bool{}
	for _, p := range o.Operations[0].Parameters {
		ids[p.ID] = true
	}
	if len(ids) != 2 || len(r.Operations[0].Parameters) != 2 {
		t.Fatalf("want two parameters each: %+v", r.Operations[0].Parameters)
	}
	for _, p := range r.Operations[0].Parameters {
		if !ids[p.ID] {
			t.Errorf("parameter %s/%s has another identity", p.Location, p.Name)
		}
	}
}

func TestURLs(t *testing.T) {
	root := testOrigin
	root.BasePath = ""
	port := root
	port.Port = 8443
	for _, c := range []struct {
		origin asm.APIOriginIdentity
		url    string
		path   string // expected path, or
		code   string // the expected omission
	}{
		{root, `"https://api.example.com"`, "/", ""},
		{root, `"HTTPS://API.example.com:443/A/"`, "/A/", ""},
		{root, `"{{baseUrl}}"`, "/", ""},
		{root, `"https://{{baseUrl}}/a"`, "/a", ""},
		{root, `"{{baseUrl}}/users/:id/x:run"`, "/users/{id}/x:run", ""},
		{root, `{"protocol":"https","host":["api","example","com"],"path":["a",{"type":"string","value":":b"}]}`, "/a/{b}", ""},
		{root, `{"raw":"https://api.example.com/a"}`, "/a", ""},
		{root, `{"raw":"https://api.example.com/a","host":["other","example","com"],"protocol":"https","path":["a"]}`, "", "origin_mismatch"},
		{port, `"https://api.example.com:8443/a"`, "/a", ""},
		{port, `{"protocol":"https","host":"api.example.com","port":"8443","path":"a"}`, "/a", ""},
		{port, `"https://api.example.com/a"`, "", "origin_mismatch"},
		{testOrigin, `"https://api.example.com/v1/a"`, "/a", ""},
		{testOrigin, `"{{baseUrl}}/a"`, "/a", ""},
		{testOrigin, `"https://{{baseUrl}}/v1/a"`, "/a", ""},
		{testOrigin, `"https://{{baseUrl}}/a"`, "", "base_path_mismatch"},
		{testOrigin, `"https://api.example.com/v10/a"`, "", "base_path_mismatch"},
		{testOrigin, `"https://api.example.com/v1"`, "", "base_path_mismatch"},
		{testOrigin, `"{{baseUrl}}"`, "", "base_path_mismatch"},
		{root, `"http://api.example.com/a"`, "", "origin_mismatch"},
		{root, `"https://api.example.com.evil.test/a"`, "", "origin_mismatch"},
		{root, `"https://{{sub}}.example.com/a"`, "", "host_dynamic"},
		{root, `"{{baseUrl}}{{x}}/a"`, "", "host_dynamic"},
		{root, `"{{scheme}}://{{baseUrl}}/a"`, "", "host_dynamic"},
		{root, `"https://api.example.com:{{port}}/a"`, "", "host_dynamic"},
		{root, `"api.example.com/a"`, "", "scheme_missing"},
		{root, `"/a"`, "", "host_missing"},
		{root, `""`, "", "host_missing"},
		{root, `"https://exa mple/a"`, "", "host_invalid"},
		{root, `"https://u:p@api.example.com/a"`, "", "url_credentials"},
		{root, `null`, "", "url_invalid"},
		{root, `{}`, "", "url_invalid"},
		{root, `{"host":[1],"path":["a"]}`, "", "url_invalid"},
		{root, `"{{baseUrl}}/a/{{b}}"`, "", "path_dynamic"},
		{root, `"{{baseUrl}}/a/x{{b}}"`, "", "path_dynamic"},
		{root, `"{{baseUrl}}/{a}"`, "", "path_invalid"},
		{root, `"{{baseUrl}}/%7Ba%7D"`, "", "path_invalid"},
		{root, `"{{baseUrl}}/a/../b"`, "", "path_invalid"},
		{root, `"{{baseUrl}}/a/%2e%2e/b"`, "", "path_invalid"},
		{root, `"{{baseUrl}}//b"`, "", "path_invalid"},
		{root, `"{{baseUrl}}/a%zz"`, "", "path_invalid"},
		{root, `"{{baseUrl}}/a b"`, "", "path_invalid"},
		{root, `"{{baseUrl}}/a;v=1"`, "", "path_value"},
		{root, `"{{baseUrl}}/me%40example.com"`, "", "path_value"},
		{root, `"{{baseUrl}}/:"`, "", "path_parameter_invalid"},
		{root, `"{{baseUrl}}/:4111"`, "", "path_parameter_invalid"},
		{root, `"{{baseUrl}}/:a.json"`, "", "path_parameter_invalid"},
		{root, `"{{baseUrl}}/:a/:a"`, "", "path_parameter_invalid"},
		{root, `"{{baseUrl}}/sentinelvalue"`, "", "path_unapproved"},
	} {
		r := parse(t, collection(`[{"request":{"method":"GET","url":`+c.url+`}}]`), c.origin, testPolicy())
		if c.code != "" {
			if len(r.Operations) != 0 || omitted(r, c.code) != 1 || r.Coverage.RequestsOmitted != 1 {
				t.Errorf("%s: want omission %s, got %+v %+v", c.url, c.code, r.Operations, r.Coverage)
			}
			continue
		}
		if len(r.Operations) != 1 || r.Operations[0].Path != c.path || r.Operations[0].Status != asm.OfflineOpenAPIComplete {
			t.Errorf("%s: want %s, got %+v %+v", c.url, c.path, r.Operations, r.Coverage)
		}
	}
}

func TestNoBaseVariableOmitsVariableHosts(t *testing.T) {
	pol := testPolicy()
	pol.BaseVariable = ""
	r := parse(t, collection(`[{"request":{"method":"GET","url":"{{baseUrl}}/a"}},{"request":{"method":"GET","url":"{{}}/a"}}]`), testOrigin, pol)
	if len(r.Operations) != 0 || omitted(r, "host_dynamic") != 2 {
		t.Fatalf("a variable host was attributed: %+v", r)
	}
}

func TestFolderNames(t *testing.T) {
	names := []string{"  Billing\t(v2) ", "{{env}}", "<b>x</b>", "a\u202eb", strings.Repeat("a", 257), "SentinelValue", ""}
	items := make([]string, len(names))
	for i, n := range names {
		b, _ := json.Marshal(n)
		items[i] = fmt.Sprintf(`{"name":%s,"item":[]}`, b)
	}
	data := collection("[" + strings.Join(items, ",") + "]")
	r := parse(t, data, testOrigin, testPolicy())
	if len(r.Folders) != len(names) || r.Folders[0].Name != "Billing (v2)" || r.Folders[0].Withheld {
		t.Fatalf("folders: %+v", r.Folders)
	}
	for _, f := range r.Folders[1:] {
		if f.Name != "" || !f.Withheld {
			t.Errorf("folder name kept: %+v", f)
		}
	}
	if omitted(r, "folder_name_invalid") != 5 || omitted(r, "folder_name_unapproved") != 1 || !r.Coverage.Redacted {
		t.Errorf("coverage: %+v", r.Coverage)
	}
	pol := testPolicy()
	pol.ApproveFolder = nil
	if r := parse(t, data, testOrigin, pol); r.Folders[0].Name != "" || omitted(r, "folder_name_source_policy") != len(names) {
		t.Errorf("a nil folder policy must withhold every name: %+v", r)
	}
}

func TestMalformedPartsAreOmissions(t *testing.T) {
	const ok = `"method":"GET","url":"{{baseUrl}}/a"`
	for items, code := range map[string]string{
		`[1]`:                            "item_invalid",
		`[{}]`:                           "item_invalid",
		`[{"item":{}}]`:                  "item_invalid",
		`[{"item":[],"request":"x"}]`:    "item_invalid",
		`[{"request":1}]`:                "request_invalid",
		`[{"request":{"method":"get"}}]`: "method_unsupported",
		`[{"request":{"method":null}}]`:  "method_unsupported",
		`[{"request":{` + ok + `,"header":"X-A: b"}}]`:                                     "header_invalid",
		`[{"request":{` + ok + `,"header":[{"key":"X A"}]}}]`:                              "parameter_invalid",
		`[{"request":{` + ok + `,"header":[{"key":null}]}}]`:                               "header_invalid",
		`[{"request":{` + ok + `,"body":{"mode":"file","file":{"src":"x"}}}}]`:             "body_ignored",
		`[{"request":{` + ok + `,"body":1}}]`:                                              "body_ignored",
		`[{"request":{` + ok + `,"body":{"mode":"formdata"}}}]`:                            "body_invalid",
		`[{"request":{` + ok + `,"body":{"mode":"formdata","formdata":[{"key":""}]}}}]`:    "parameter_invalid",
		`[{"request":{` + ok + `,"body":{"mode":"urlencoded","disabled":true}}}]`:          "body_disabled",
		`[{"request":{"method":"GET","url":"{{baseUrl}}/a?bare"}}]`:                        "query_invalid",
		`[{"request":{"method":"GET","url":"{{baseUrl}}/a?%zz=1"}}]`:                       "query_invalid",
		`[{"request":{"method":"GET","url":{"host":"{{baseUrl}}","path":"a","query":1}}}]`: "query_invalid",
	} {
		if r := parse(t, collection(items), testOrigin, testPolicy()); omitted(r, code) != 1 {
			t.Errorf("%s: want omission %s, got %+v", items, code, r.Coverage)
		}
	}
}

func TestRejects(t *testing.T) {
	const s = sentinel
	info := `"info":{"schema":"https://schema.getpostman.com/json/collection/v2.1.0/collection.json"}`
	for name, doc := range map[string]string{
		"empty":           ``,
		"array":           `["` + s + `"]`,
		"v1":              `{"id":"` + s + `","requests":[]}`,
		"unknown schema":  `{"info":{"schema":"https://` + s + `.example/v2.1.0/collection.json"},"item":[]}`,
		"other version":   `{"info":{"schema":"https://schema.getpostman.com/json/collection/v3.0.0/collection.json"},"item":[]}`,
		"api wrapper":     `{"collection":{` + info + `,"item":[]}}`,
		"no items":        `{` + info + `}`,
		"items object":    `{` + info + `,"item":{"` + s + `":1}}`,
		"duplicate key":   `{` + info + `,"item":[],"item":["` + s + `"]}`,
		"trailing data":   `{` + info + `,"item":[]} ` + s,
		"invalid UTF-8":   "{" + info + ",\"item\":[\"" + s + "\xff\"]}",
		"truncated":       `{` + info + `,"item":["` + s,
		"oversized":       `{` + info + `,"item":["` + strings.Repeat(s, 2<<20/len(s)) + `"]}`,
		"too deep JSON":   `{` + info + `,"item":` + strings.Repeat("[", 70) + strings.Repeat("]", 70) + `}`,
		"too many values": `{` + info + `,"item":[0` + strings.Repeat(",0", 50000) + `]}`,
	} {
		r, err := Parse(context.Background(), []byte(doc), DefaultLimits(), testOrigin, testPolicy())
		if err == nil || !reflect.DeepEqual(r, Result{}) {
			t.Errorf("%s: accepted", name)
			continue
		}
		if strings.Contains(err.Error(), s) || len(err.Error()) > 200 {
			t.Errorf("%s: the error echoes the document", name)
		}
	}
}

// Every limit accepts its exact value and rejects the document whole above it.
func TestLimits(t *testing.T) {
	doc := collection(`[{"name":"f","item":[{"name":"g","item":[
		{"request":{"method":"GET","url":"{{baseUrl}}/a?x=1"}},
		{"request":{"method":"GET","url":"{{baseUrl}}/a?x=1"}},
		{"request":{"method":"GET","url":"{{baseUrl}}/b?x=1"}}]}]}]`)
	for name, c := range map[string]struct {
		set func(*Limits, int)
		at  int
	}{
		"items":      {func(l *Limits, n int) { l.MaxItems = n }, 5},
		"depth":      {func(l *Limits, n int) { l.MaxFolderDepth = n }, 2},
		"operations": {func(l *Limits, n int) { l.MaxOperations = n }, 2},
		"parameters": {func(l *Limits, n int) { l.MaxParameters = n }, 2},
	} {
		lim := DefaultLimits()
		c.set(&lim, c.at)
		if _, err := Parse(context.Background(), doc, lim, testOrigin, testPolicy()); err != nil {
			t.Errorf("%s: rejected at the limit: %v", name, err)
		}
		c.set(&lim, c.at-1)
		if r, err := Parse(context.Background(), doc, lim, testOrigin, testPolicy()); !errors.Is(err, ErrLimit) || !reflect.DeepEqual(r, Result{}) {
			t.Errorf("%s: want ErrLimit and no result above the limit, got %v", name, err)
		}
		c.set(&lim, 1<<30)
		if _, err := Parse(context.Background(), doc, lim, testOrigin, testPolicy()); !errors.Is(err, ErrPolicy) {
			t.Errorf("%s: a limit above the ceiling was accepted", name)
		}
	}
}

func TestCallerErrors(t *testing.T) {
	doc := collection(`[]`)
	for name, mut := range map[string]func(*Policy){
		"path":     func(p *Policy) { p.ApprovePath = nil },
		"name":     func(p *Policy) { p.ApproveName = nil },
		"variable": func(p *Policy) { p.BaseVariable = "a}}" },
	} {
		pol := testPolicy()
		mut(&pol)
		if _, err := Parse(context.Background(), doc, DefaultLimits(), testOrigin, pol); !errors.Is(err, ErrPolicy) {
			t.Errorf("%s: want ErrPolicy, got %v", name, err)
		}
	}
	if _, err := Parse(context.Background(), doc, DefaultLimits(), asm.APIOriginIdentity{}, testPolicy()); err == nil {
		t.Error("an empty origin mapping was accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Parse(ctx, doc, DefaultLimits(), testOrigin, testPolicy()); !errors.Is(err, context.Canceled) {
		t.Errorf("want context.Canceled, got %v", err)
	}
}

// The package itself has no way to reach the network, a file or a process.
func TestImports(t *testing.T) {
	allowed := map[string]bool{"context": true, "encoding/json": true, "errors": true, "net/url": true, "regexp": true,
		"sort": true, "strconv": true, "strings": true, "github.com/mkilijanek/artex/asm": true}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		a, err := goparser.ParseFile(token.NewFileSet(), f, nil, goparser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		checked++
		for _, i := range a.Imports {
			if p, _ := strconv.Unquote(i.Path.Value); !allowed[p] {
				t.Errorf("%s imports %s", f, p)
			}
		}
	}
	if checked == 0 {
		t.Fatal("no file was checked")
	}
}

// FuzzParse asserts, for any input: no panic, a deterministic and bounded
// result, valid identities and references, and that every document text in the
// result passed the policy. The seeds also run under plain go test.
func FuzzParse(f *testing.F) {
	f.Add(fixture(f, "v21.json"))
	f.Add(fixture(f, "v20.json"))
	f.Add([]byte(`{}`))
	f.Add(collection(`[{"name":"f","item":[{"request":"https://api.example.com/v1/a/:b?c=d&e"}]}]`))
	f.Add(collection(`[{"request":{"method":"PUT","url":{"protocol":"https","host":["api","example","com"],"port":"443","path":["v1","a",{"value":":b"}],"query":[{"key":"q"}]},"header":[{"key":"X-A"}],"body":{"mode":"formdata","formdata":[{"key":"f"}]}}}]`))
	lim := DefaultLimits()
	lim.JSON.MaxBytes, lim.MaxItems, lim.MaxFolderDepth, lim.MaxOperations, lim.MaxParameters = 64<<10, 60, 5, 30, 60
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := Parse(context.Background(), data, lim, testOrigin, testPolicy())
		again, err2 := Parse(context.Background(), data, lim, testOrigin, testPolicy())
		if (err == nil) != (err2 == nil) || !reflect.DeepEqual(r, again) {
			t.Fatal("not deterministic")
		}
		if err != nil {
			if len(err.Error()) > 200 || !reflect.DeepEqual(r, Result{}) {
				t.Fatal("a rejected document gave a result or a long error")
			}
			return
		}
		b, err := r.CanonicalJSON()
		if err != nil {
			t.Fatal(err)
		}
		if low := bytes.ToLower(b); bytes.Contains(low, []byte(sentinel)) || bytes.Contains(low, []byte("{{")) {
			t.Fatalf("a refused text or a dynamic expression reached the result: %s", b)
		}
		if !r.Coverage.Partial || r.Basis != "declared" || len(r.Operations) > lim.MaxOperations || len(r.Folders) > lim.MaxItems {
			t.Fatalf("coverage or limit invariant broken: %+v", r.Coverage)
		}
		for i, fo := range r.Folders {
			if fo.ID != i+1 || fo.Parent < 0 || fo.Parent >= fo.ID || fo.Withheld != (fo.Name == "") {
				t.Fatalf("invalid folder %+v", fo)
			}
		}
		params, seen := 0, map[string]bool{}
		for _, op := range r.Operations {
			id, err := asm.APIOperationKey(asm.APIOperationIdentity{ScheduleID: r.Origin.ScheduleID, ServiceID: r.Origin.ID,
				Method: op.Method, Kind: asm.APIDeclaredTemplate, SafePath: op.Path})
			if err != nil || id != op.ID || seen[id] {
				t.Fatalf("invalid or repeated operation %+v: %v", op, err)
			}
			seen[id] = true
			if len(op.Folders) == 0 || op.Folders[len(op.Folders)-1] > len(r.Folders) || (op.Status == asm.OfflineOpenAPIComplete) != (len(op.Reasons) == 0) {
				t.Fatalf("invalid folders or status %+v", op)
			}
			params += len(op.Parameters)
			for _, p := range op.Parameters {
				if ignoredHeaders[p.Name] && p.Location == "header" || seen[p.ID] {
					t.Fatalf("ignored header or repeated parameter %+v", p)
				}
				seen[p.ID] = true
			}
		}
		if params > lim.MaxParameters {
			t.Fatalf("parameter limit exceeded: %d", params)
		}
	})
}

// Token fixtures are split by concatenation so secret scanners do not flag them.
// Credential-shaped segments are values: they never reach a path or an
// operation identity, even under a policy that approves every path.
func TestCredentialSegmentsAreWithheld(t *testing.T) {
	for _, c := range []struct {
		seg  string
		want bool
	}{
		{"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl", true},
		{"eyJhbGciOiJIUzI1NiJ9.", true},
		{"sk" + "-proj-Ab12Cd34Ef56Gh78Ij90", true},
		{"sk" + "-1234567890abcdef1234", true},
		{"pk" + "_live_51HxYzAbCdEfGh1234", true},
		{"gh" + "p_1a2B3c4D5e6F7g8H9i0JkLmNoPqRsTuVwXyZ", true},
		{"gi" + "thub_pat_11ABCDEFG0123456789_abcdef", true},
		{"xo" + "xb-123456789012-abcdefghijklmnop", true},
		{"gl" + "pat-x1y2z3a4b5c6d7e8f9g0", true},
		{"AK" + "IAIOSFODNN7EXAMPLE", true},
		{"AI" + "zaSyA1b2C3d4E5f6G7h8I9j0KlMnOpQrStUv", true},
		{"d41d8cd98f00b204e9800998ecf8427e", true},         // 32 hex
		{"DA39A3EE5E6B4B0D3255BFEF95601890AFD80709", true}, // 40 hex
		{"Zx9_qL2mN8vR4tY6wE1uI3oP", true},                 // random base64url
		{"a8Kf3Lq9Zm2Xr7Vb", false},                        // shorter than 20
		{"users", false},
		{"getUserAccountSettings", false},
		{"oauth2AuthorizationCode", false},
		{"verify_email_address_v2", false},
		{"list-all-the-things-v2", false},
		{"sk-customer-settings-page", false},
		{"pk-products", false},
		{"eyJ", false},
		{"report.final-summary.pdf", false},
		{"A1B2C3D4E5F6G7H8I9J0K1L2", true},
		{"JBSWY3DPEHPK3PXPJBSWY3DP", true}, // base32 TOTP secret
		{"internationalization_settings", false},
		{"eyJhbGciOiJ9.e30.c2ln", true},            // short JWT
		{"abcdefabcdefabcdefabcdefabcdefab", true}, // 32 hex letters
		{"abcdefabcdefabcdefabcdefabcdefa", false}, // 31
		{"token.Zx9_qL2mN8vR4tY6wE1uI3oP", true},
		{"x.eyJhbGciOiJIUzI1NiJ9.e30", true},
		{"ABCDEFGHIJKLMNOPQRSTUVWX", false}, // one case, no digits
		{"x:run", false},
		{"v1.json", false},
		// A token split by '.', '-' or '_' into runs shorter than 20 is one token.
		{"aB3dE5gH9j" + ".kL2mN4pQ6r", true},
		{"d41d8cd98f00b204" + ".e9800998ecf8427e", true},
		{"aB3dE5gH9j" + "-kL2mN4pQ6r", true},
		{"aB3dE5gH9j" + "_kL2mN4pQ6r", true},
		{"d41d8cd9" + "-8f00b204-e9800998-ecf8427e", true},
		{"README.md", false},
		{"api-docs", false},
		{"v1.2.3", false},
		{"oauth2", false},
		{"authorize", false},
		{"Microsoft.Graph.Users.GetById", false},
		{"com.example.service.v1.2.3-beta", false},
		{"user-profile-settings-2024-v3", false},
		{"Get-User-Account-Settings-V2", false},
		{"openapi.v3.yaml", false},
		{"AWS.EC2.DescribeInstances", false},
		{"AWS.EC2.Describe-Instances", false},
		{"EU-WEST-1A.Prod.Cluster01", false},
		{"IMG_20240101_123456.jpg", false},
		{"main.a1b2c3d4e5f6a7b8.js", false}, // content-hashed asset
		{"Microsoft.Graph.Beta.Users.Item.GetMemberGroups", false},
		{"bootstrap-5.3.2.bundle.min.js", false},
	} {
		if got := credentialSegment(c.seg); got != c.want {
			t.Errorf("credentialSegment(%q) = %v, want %v", c.seg, got, c.want)
		}
	}

	pol := testPolicy()
	pol.ApprovePath = func(string) bool { return true }
	for _, u := range []string{
		"{{baseUrl}}/reset/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl",
		"{{baseUrl}}/keys/sk" + "-proj-Ab12Cd34Ef56Gh78Ij90",
		"{{baseUrl}}/blobs/d41d8cd98f00b204e9800998ecf8427e/raw",
		"{{baseUrl}}/invite/Zx9_qL2mN8vR4tY6wE1uI3oP",
		"{{baseUrl}}/keys/sk" + "-proj-Ab12Cd34Ef56Gh78Ij90%2F",
		"{{baseUrl}}/invite/aB3dE5gH9j" + ".kL2mN4pQ6r",
	} {
		r := parse(t, collection(`[{"request":{"method":"GET","url":"`+u+`"}}]`), testOrigin, pol)
		if len(r.Operations) != 0 || omitted(r, "path_value") != 1 {
			t.Errorf("%s: want omission path_value, got %+v %+v", u, r.Operations, r.Coverage)
		}
	}
}

// Concrete numeric and UUID identifiers become template parameters, so
// requests for different records share one operation.
func TestConcreteIdentifiersBecomeParameters(t *testing.T) {
	for _, c := range []struct{ in, path, names string }{
		{"/users/42", "/users/{id}", "id"},
		{"/users/42/orders/7", "/users/{id}/orders/{id2}", "id,id2"},
		{"/users/:id/orders/7", "/users/{id}/orders/{id2}", "id,id2"},
		{"/users/123e4567-e89b-12d3-a456-426614174000", "/users/{id}", "id"},
		{"/users/123E4567-E89B-12D3-A456-426614174000/x", "/users/{id}/x", "id"},
		{"/v1/users", "/v1/users", ""},
		{"/users/42a", "/users/42a", ""},
		{"/users/me/v2", "/users/me/v2", ""},
		{"/:id2/42", "/{id2}/{id}", "id2,id"},
		{"/oauth2/authorize/api-docs/v1.2.3/README.md", "/oauth2/authorize/api-docs/v1.2.3/README.md", ""},
	} {
		path, names, code := template(c.in)
		if code != "" || path != c.path || strings.Join(names, ",") != c.names {
			t.Errorf("template(%q) = %q %v %q, want %q %q", c.in, path, names, code, c.path, c.names)
		}
	}
	r := parse(t, collection(`[{"request":{"method":"GET","url":"{{baseUrl}}/users/1"}},{"request":{"method":"GET","url":"{{baseUrl}}/users/2"}}]`), testOrigin, testPolicy())
	if len(r.Operations) != 1 || r.Operations[0].Path != "/users/{id}" || len(r.Operations[0].Parameters) != 1 ||
		r.Operations[0].Parameters[0].Location != "path" || r.Operations[0].Parameters[0].Name != "id" {
		t.Fatalf("want one /users/{id} operation with a path parameter: %+v", r.Operations)
	}
}
