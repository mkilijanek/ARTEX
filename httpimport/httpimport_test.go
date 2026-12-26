package httpimport

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"go/parser"
	"go/token"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/iotest"
)

var update = flag.Bool("update", false, "rewrite the golden files")

// sentinel stands for every credential of the fixtures.
const sentinel = "S3NTINEL"

type parseFunc func(io.Reader, Options) (*Result, error)

func TestGolden(t *testing.T) {
	for _, tc := range []struct {
		in    string
		parse parseFunc
	}{{"browser.har", ParseHAR}, {"burp.xml", ParseBurp}} {
		t.Run(tc.in, func(t *testing.T) {
			in, err := os.ReadFile(filepath.Join("testdata", tc.in))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Contains(in, []byte(sentinel)) {
				t.Fatal("fixture holds no sentinel")
			}
			res, err := tc.parse(bytes.NewReader(in), Options{})
			if err != nil {
				t.Fatal(err)
			}
			got, err := json.MarshalIndent(res, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			got = append(got, '\n')
			if bytes.Contains(got, []byte(sentinel)) {
				t.Errorf("a credential survived:\n%s", got)
			}
			golden := filepath.Join("testdata", tc.in+".golden.json")
			if *update {
				if err := os.WriteFile(golden, got, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(golden)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) {
				t.Errorf("output differs from %s:\n%s", golden, got)
			}
		})
	}
}

func har(entries ...string) string {
	return `{"log":{"version":"1.2","entries":[` + strings.Join(entries, ",") + `]}}`
}

func harReq(method, u, headers string) string {
	return fmt.Sprintf(`{"request":{"method":%s,"url":%s,"headers":[%s]}}`, quote(method), quote(u), headers)
}

func quote(s string) string { b, _ := json.Marshal(s); return string(b) }

func harHeader(n, v string) string { return fmt.Sprintf(`{"name":%s,"value":%s}`, quote(n), quote(v)) }

func burp(items ...string) string { return "<items>" + strings.Join(items, "") + "</items>" }

func burpItemXML(u, req, resp string) string {
	e := base64.StdEncoding.EncodeToString
	return fmt.Sprintf(`<item><url><![CDATA[%s]]></url><request base64="true">%s</request><response base64="true">%s</response></item>`,
		u, e([]byte(req)), e([]byte(resp)))
}

var manyBurpFields = func() (s string) {
	for i := range maxBurpFields - 2 { // with url, request and response one too many
		s += fmt.Sprintf("<f%d/>", i)
	}
	return s
}()

const (
	okURL = "https://a.test/"
	okReq = "GET / HTTP/1.1\r\nHost: a.test\r\n\r\n"
)

func TestRejects(t *testing.T) {
	okHAR := harReq("GET", okURL, "")
	okItem := burpItemXML(okURL, okReq, "")
	manyHeaders := strings.TrimSuffix(strings.Repeat(harHeader("a", "b")+",", MaxHeaders+1), ",")
	cases := []struct {
		name  string
		parse parseFunc
		in    string
		opts  Options
		want  error
	}{
		{"har empty", ParseHAR, "", Options{}, ErrMalformed},
		{"har not json", ParseHAR, "S3NTINEL", Options{}, ErrMalformed},
		{"har array", ParseHAR, "[]", Options{}, ErrMalformed},
		{"har no log", ParseHAR, "{}", Options{}, ErrMalformed},
		{"har no entries", ParseHAR, `{"log":{"version":"1.2"}}`, Options{}, ErrMalformed},
		{"har null entries", ParseHAR, `{"log":{"entries":null}}`, Options{}, ErrMalformed},
		{"har two logs", ParseHAR, `{"log":{"entries":[]},"log":{"entries":[]}}`, Options{}, ErrMalformed},
		{"har two entries", ParseHAR, `{"log":{"entries":[],"entries":[]}}`, Options{}, ErrMalformed},
		{"har cut off", ParseHAR, strings.TrimSuffix(har(okHAR), "}"), Options{}, ErrMalformed},
		{"har trailing data", ParseHAR, har(okHAR) + "{}", Options{}, ErrMalformed},
		{"har version", ParseHAR, `{"log":{"version":"2.0","entries":[]}}`, Options{}, ErrUnsupportedFormat},
		{"har wrong type", ParseHAR, har(`{"request":{"method":1}}`), Options{}, ErrMalformed},
		{"har no request", ParseHAR, har(`{}`), Options{}, ErrMalformed},
		{"har entry limit", ParseHAR, har(okHAR, okHAR), Options{MaxEntries: 1}, ErrTooManyEntries},
		{"har skipped entries count", ParseHAR, har(harReq("GET", "ws://a/", ""), okHAR), Options{MaxEntries: 1}, ErrTooManyEntries},
		{"har size limit", ParseHAR, har(okHAR), Options{MaxInputBytes: 10}, ErrTooLarge},
		{"har header count", ParseHAR, har(harReq("GET", okURL, manyHeaders)), Options{}, ErrHeaderLimit},
		{"har header bytes", ParseHAR, har(harReq("GET", okURL, harHeader("a", strings.Repeat("b", MaxHeaderBytes)))), Options{}, ErrHeaderLimit},
		{"har header injection", ParseHAR, har(harReq("GET", okURL, harHeader("X-A", "1\nCookie: S3NTINEL"))), Options{}, ErrBadHeader},
		{"har header CR", ParseHAR, har(harReq("GET", okURL, harHeader("X-A", "1\rCookie: S3NTINEL"))), Options{}, ErrBadHeader},
		{"har header name", ParseHAR, har(harReq("GET", okURL, harHeader("X: 1\nCookie", "S3NTINEL"))), Options{}, ErrBadHeader},
		{"har padded header name", ParseHAR, har(harReq("GET", okURL, harHeader("Cookie ", "S3NTINEL"))), Options{}, ErrBadHeader},
		{"har method", ParseHAR, har(harReq("GET / S3NTINEL", okURL, "")), Options{}, ErrMalformed},
		{"har relative url", ParseHAR, har(harReq("GET", "/S3NTINEL", "")), Options{}, ErrBadURL},
		{"har no host", ParseHAR, har(harReq("GET", "https://:443/S3NTINEL", "")), Options{}, ErrBadURL},
		{"har bad url", ParseHAR, har(harReq("GET", "https://a.test/%zzS3NTINEL", "")), Options{}, ErrBadURL},
		{"har long url", ParseHAR, har(harReq("GET", okURL+strings.Repeat("a", MaxURLBytes), "")), Options{}, ErrBadURL},
		{"har status", ParseHAR, har(`{"request":{"method":"GET","url":"https://a.test/"},"response":{"status":7}}`), Options{}, ErrMalformed},
		{"har base64", ParseHAR, har(`{"request":{"method":"GET","url":"https://a.test/"},"response":{"status":200,"content":{"text":"S3NTINEL!","encoding":"base64"}}}`), Options{}, ErrBadBase64},
		{"har encoding", ParseHAR, har(`{"request":{"method":"GET","url":"https://a.test/"},"response":{"status":200,"content":{"text":"x","encoding":"rot13"}}}`), Options{}, ErrMalformed},

		{"burp empty", ParseBurp, "", Options{}, ErrMalformed},
		{"burp other xml", ParseBurp, "<html/>", Options{}, ErrUnsupportedFormat},
		{"burp cut off", ParseBurp, "<items><item>", Options{}, ErrMalformed},
		{"burp two roots", ParseBurp, "<items/><items/>", Options{}, ErrUnsupportedFormat},
		{"burp stray element", ParseBurp, "<items><S3NTINEL/></items>", Options{}, ErrMalformed},
		{"burp nested element", ParseBurp, "<items><item><request><b/></request></item></items>", Options{}, ErrMalformed},
		{"burp duplicate field", ParseBurp, "<items><item><url>a</url><url>b</url></item></items>", Options{}, ErrMalformed},
		{"burp duplicate unknown field", ParseBurp, burp(strings.Replace(burpItemXML(okURL, okReq, ""), "<item>", "<item><a/><a/>", 1)), Options{}, ErrMalformed},
		{"burp too many fields", ParseBurp, burp(strings.Replace(burpItemXML(okURL, okReq, ""), "<item>", "<item>"+manyBurpFields, 1)), Options{}, ErrMalformed},
		{"burp stylesheet", ParseBurp, `<?xml-stylesheet href="x"?><items/>`, Options{}, ErrMalformed},
		{"burp charset", ParseBurp, `<?xml version="1.0" encoding="utf-7"?><items/>`, Options{}, ErrMalformed},
		{"burp external entity", ParseBurp, `<!DOCTYPE items [<!ENTITY x SYSTEM "file:///etc/passwd">]><items><item><url>&x;</url></item></items>`, Options{}, ErrXMLEntity},
		{"burp external dtd", ParseBurp, `<!DOCTYPE items SYSTEM "http://192.0.2.1/x.dtd"><items/>`, Options{}, ErrXMLEntity},
		{"burp public dtd", ParseBurp, `<!DOCTYPE items PUBLIC "x" "http://192.0.2.1/x.dtd"><items/>`, Options{}, ErrXMLEntity},
		{"burp entity bomb", ParseBurp, `<!DOCTYPE items [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;">]><items/>`, Options{}, ErrXMLEntity},
		{"burp undeclared entity", ParseBurp, `<items><item><url>&x;</url></item></items>`, Options{}, ErrMalformed},
		{"burp entry limit", ParseBurp, burp(okItem, okItem), Options{MaxEntries: 1}, ErrTooManyEntries},
		{"burp size limit", ParseBurp, burp(okItem), Options{MaxInputBytes: 10}, ErrTooLarge},
		{"burp base64", ParseBurp, `<items><item><url>https://a.test/</url><request base64="true">S3NTINEL!</request></item></items>`, Options{}, ErrBadBase64},
		{"burp no request", ParseBurp, "<items><item><url>https://a.test/</url></item></items>", Options{}, ErrMalformed},
		{"burp no head end", ParseBurp, burp(burpItemXML(okURL, "GET / HTTP/1.1\r\nHost: a.test\r\n", "")), Options{}, ErrMalformed},
		{"burp line without colon", ParseBurp, burp(burpItemXML(okURL, "GET / HTTP/1.1\r\nS3NTINEL\r\n\r\n", "")), Options{}, ErrBadHeader},
		{"burp fold first", ParseBurp, burp(burpItemXML(okURL, "GET / HTTP/1.1\r\n S3NTINEL\r\n\r\n", "")), Options{}, ErrBadHeader},
		{"burp bare CR", ParseBurp, burp(burpItemXML(okURL, "GET / HTTP/1.1\r\nX-A: 1\rCookie: S3NTINEL\r\n\r\n", "")), Options{}, ErrBadHeader},
		{"burp padded name", ParseBurp, burp(burpItemXML(okURL, "GET / HTTP/1.1\r\nCookie : S3NTINEL\r\n\r\n", "")), Options{}, ErrBadHeader},
		{"burp header count", ParseBurp, burp(burpItemXML(okURL, "GET / HTTP/1.1\r\n"+strings.Repeat("a: b\r\n", MaxHeaders+1)+"\r\n", "")), Options{}, ErrHeaderLimit},
		{"burp header bytes", ParseBurp, burp(burpItemXML(okURL, "GET / HTTP/1.1\r\na: "+strings.Repeat("b", MaxHeaderBytes)+"\r\n\r\n", "")), Options{}, ErrHeaderLimit},
		{"burp status line", ParseBurp, burp(burpItemXML(okURL, okReq, "S3NTINEL 200\r\n\r\n")), Options{}, ErrMalformed},
		{"burp method mismatch", ParseBurp, burp(strings.Replace(okItem, "<item>", "<item><method>POST</method>", 1)), Options{}, ErrMalformed},
		{"burp status mismatch", ParseBurp, burp(strings.Replace(burpItemXML(okURL, okReq, "HTTP/1.1 200 OK\r\n\r\n"), "<item>", "<item><status>404</status>", 1)), Options{}, ErrMalformed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := tc.parse(strings.NewReader(tc.in), tc.opts)
			var typed *Error
			if !errors.Is(err, tc.want) || !errors.As(err, &typed) || res != nil {
				t.Fatalf("got %v, %v; want %v", res, err, tc.want)
			}
			if strings.Contains(err.Error(), sentinel) {
				t.Errorf("the error quotes the input: %v", err)
			}
		})
	}
}

func TestReaderErrorIsWrapped(t *testing.T) {
	for _, parse := range []parseFunc{ParseHAR, ParseBurp} {
		_, err := parse(iotest.ErrReader(io.ErrClosedPipe), Options{})
		if !errors.Is(err, ErrRead) || !errors.Is(err, io.ErrClosedPipe) {
			t.Errorf("got %v", err)
		}
	}
}

func TestLimitsCanOnlyBeLowered(t *testing.T) {
	hard := Options{MaxInputBytes: MaxInputBytes, MaxEntries: MaxEntries, MaxBodyBytes: MaxBodyBytes}
	for _, o := range []Options{{}, {MaxInputBytes: -1, MaxEntries: -1, MaxBodyBytes: -1},
		{MaxInputBytes: MaxInputBytes + 1, MaxEntries: MaxEntries + 1, MaxBodyBytes: MaxBodyBytes + 1}} {
		if got := o.normalized(); got != hard {
			t.Errorf("%+v became %+v", o, got)
		}
	}
	if got := (Options{MaxEntries: 5}).normalized().MaxEntries; got != 5 {
		t.Errorf("a lower limit became %d", got)
	}
}

func TestBodies(t *testing.T) {
	raw := "\x00\xff0123456789"
	b64 := base64.StdEncoding.EncodeToString([]byte(raw))
	inputs := []struct {
		parse parseFunc
		in    string
	}{
		{ParseHAR, har(`{"request":{"method":"GET","url":"https://a.test/"},"response":{"status":200,"content":{"text":"` + b64 + `","encoding":"base64"}}}`)},
		{ParseBurp, burp(burpItemXML(okURL, okReq, "HTTP/1.1 200 OK\r\n\r\n"+raw))},
	}
	for i, in := range inputs {
		get := func(o Options) Body {
			res, err := in.parse(strings.NewReader(in.in), o)
			if err != nil {
				t.Fatal(err)
			}
			return res.Exchanges[0].ResponseBody
		}
		sum := hexSHA256([]byte(raw))
		if b := get(Options{}); b.Data != nil || !b.Omitted || b.Length != len(raw) || b.SHA256 != sum {
			t.Errorf("%d default: %+v", i, b)
		}
		if b := get(Options{IncludeBodies: true}); string(b.Data) != raw || b.Truncated || b.Omitted {
			t.Errorf("%d included: %+v", i, b)
		}
		if b := get(Options{IncludeBodies: true, MaxBodyBytes: 4}); string(b.Data) != raw[:4] || !b.Truncated || b.Length != len(raw) || b.SHA256 != sum {
			t.Errorf("%d cut: %+v", i, b)
		}
	}
}

func TestMissingStatusStaysUnknown(t *testing.T) {
	item := strings.Replace(burpItemXML(okURL, okReq, ""), "<item>", "<item><status>200</status>", 1)
	for _, in := range []struct {
		parse parseFunc
		doc   string
	}{{ParseHAR, har(harReq("GET", okURL, ""))}, {ParseBurp, burp(item)}} {
		res, err := in.parse(strings.NewReader(in.doc), Options{})
		if err != nil {
			t.Fatal(err)
		}
		if e := res.Exchanges[0]; e.StatusKnown || e.Status != 0 {
			t.Errorf("status %d known=%v", e.Status, e.StatusKnown)
		}
	}
}

func TestRedactURL(t *testing.T) {
	for in, want := range map[string]string{
		"HTTPS://a.test/p/?q=1&page=2":                         "https://a.test/p/?q=1&page=2",
		"https://a.test?":                                      "https://a.test?",
		"https://[2001:db8::1]:8443/x":                         "https://[2001:db8::1]:8443/x",
		"https://u:p@a.test/#token=x":                          "https://a.test/",
		"https://a.test/?to%6ben=x&a=1":                        "https://a.test/?to%6ben=[redacted]&a=1",
		"https://a.test/?user[password]=x":                     "https://a.test/?user[password]=[redacted]",
		"https://a.test/?a=1;token=x":                          "https://a.test/?a=[redacted]",
		"https://a.test/?u=http%3A%2F%2Fb%2F":                  "https://a.test/?u=http%3A%2F%2Fb%2F",
		"https://a.test/?u=b%253Ftoken%253Dx":                  "https://a.test/?u=[redacted]",
		"https://a.test/?eyJhbGciOi.eyJzdWIi.c2lnbmF0dXJl":     "https://a.test/?[redacted]",
		"https://a.test/r/eyJhbGciOi.eyJzdWIi.c2lnbmF0dXJl/ok": "https://a.test/r/[redacted]/ok",
		"https://a.test/?a=basic%20abcdefgh":                   "https://a.test/?a=[redacted]",
		"https://a.test/a;jsessionid=x/b;v=1":                  "https://a.test/a;jsessionid=[redacted]/b;v=1",
	} {
		u, err := url.Parse(in)
		if err != nil {
			t.Fatal(err)
		}
		var e Exchange
		if got := e.redactURL(u); got != want {
			t.Errorf("%s\n got %s\nwant %s", in, got, want)
		}
	}
}

func TestRedactHeader(t *testing.T) {
	for _, tc := range []struct{ name, in, want string }{
		{"AUTHORIZATION", "Basic x", Redacted},
		{"proxy-authorization", "x", Redacted},
		{"Proxy-Authentication-Info", "nextnonce=x", Redacted},
		{"cookie", "a=b", Redacted},
		{"Set-Cookie", "a=b", Redacted},
		{"X-Amz-Security-Token", "x", Redacted},
		{"X_Api_Key", "x", Redacted},
		{"Proxy-Authenticate", `Digest realm="x"`, `Digest realm="x"`},
		{"Content-Type", "text/html; charset=utf-8", "text/html; charset=utf-8"},
		{"X-Debug", "sent Bearer abcdefgh1234", "sent " + Redacted},
		{"Refresh", "0;url=https://u:p@a.test/?token=x", "0;url=" + Redacted},
		{"Referer", "https://a.test/p;jsessionid=&x?a=1#&x", "https://a.test/p;jsessionid=[redacted]?a=1"},
		{"Location", "/next?token=x&p=2", "/next?token=[redacted]&p=2"},
		{"Location", "//b.test/HOME?p=2", "//b.test/HOME?p=2"},
		{"Location", "app:token-x", Redacted},
		{"Location", "https://a.test/%zz", Redacted},
		{"Link", "<https://a.test/?token=x&p=2>; rel=next", "<https://a.test/?token=[redacted]&p=2>; rel=next"},
	} {
		if got, masked := redactHeader(tc.name, tc.in); got != tc.want || masked != (tc.in != tc.want) {
			t.Errorf("%s: %q masked=%v, want %q", tc.name, got, masked, tc.want)
		}
	}
}

// The package must stay unable to reach a network, a file, a process or a store.
func TestImportsStayPure(t *testing.T) {
	allowed := []string{"bytes", "crypto/sha256", "encoding/base64", "encoding/hex", "encoding/json", "encoding/xml",
		"errors", "fmt", "io", "net/url", "regexp", "strconv", "strings", "time"}
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatal(files, err)
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		p, err := parser.ParseFile(token.NewFileSet(), f, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, im := range p.Imports {
			if path, _ := strconv.Unquote(im.Path.Value); !slices.Contains(allowed, path) {
				t.Errorf("%s imports %s", f, path)
			}
		}
	}
}

// Credential names, in every slot of both formats: request and response
// headers, and parameters of the request URL, Referer and Location.
func TestCredentialNames(t *testing.T) {
	headers := []string{
		"Ocp-Apim-Subscription-Key", "X-Functions-Key", "X-Key", "X-Api-Key", "Api-Key", "X-Client-Secret",
		"X-Auth-Token", "X-Csrf-Token", "X-Signature", "X-Hub-Signature-256", "X-Request-Sig", "X-Goog-Api-Key",
	}
	params := []string{
		"subscription-key", "subscription_key", "x-functions-key", "key", "apikey", "api_key", "code",
		"client_secret", "access_token", "id_token", "sig", "signature", "X-Amz-Signature", "hmac_sig",
	}
	for _, n := range headers {
		if got, _ := redactHeader(n, sentinel); got != Redacted {
			t.Errorf("header %s kept %q", n, got)
		}
	}
	for _, p := range params {
		q := "?a=1&" + p + "=" + sentinel
		u := "https://a.test/p" + q
		hreq := harHeader("Referer", u)
		hresp := harHeader("Location", "/next"+q) + "," + harHeader("Content-Location", u)
		var raw string
		for _, n := range headers {
			hreq += "," + harHeader(n, sentinel)
			hresp += "," + harHeader(n, sentinel)
			raw += n + ": " + sentinel + "\r\n"
		}
		harDoc := har(fmt.Sprintf(`{"request":{"method":"GET","url":%s,"headers":[%s]},"response":{"status":302,"headers":[%s]}}`,
			quote(u), hreq, hresp))
		req := "GET /p" + q + " HTTP/1.1\r\nHost: a.test\r\nReferer: " + u + "\r\n" + raw + "\r\n"
		resp := "HTTP/1.1 302 Found\r\nLocation: /next" + q + "\r\nContent-Location: " + u + "\r\n" + raw + "\r\n"
		for _, in := range []struct {
			parse parseFunc
			doc   string
		}{{ParseHAR, harDoc}, {ParseBurp, burp(burpItemXML(u, req, resp))}} {
			res, err := in.parse(strings.NewReader(in.doc), Options{})
			if err != nil {
				t.Fatalf("%s: %v", p, err)
			}
			if len(res.Exchanges) != 1 || res.Exchanges[0].Status != 302 {
				t.Fatalf("%s: %+v", p, res)
			}
			out, _ := json.Marshal(res)
			if strings.Contains(string(out), sentinel) {
				t.Errorf("%s: credential survived: %s", p, out)
			}
		}
	}
	// Names that hold no credential stay readable.
	for _, n := range []string{"Content-Type", "Accept", "Host", "X-Request-Id", "Cache-Control"} {
		if got, _ := redactHeader(n, "v"); got != "v" {
			t.Errorf("%s masked", n)
		}
	}
	if got, _ := redactHeader("Location", "/next?page=2&sort=asc"); got != "/next?page=2&sort=asc" {
		t.Errorf("plain query masked: %q", got)
	}
}

// Past maxParams, a query, matrix list or header value is masked whole.
func TestParamLimit(t *testing.T) {
	many := strings.Repeat("a=b&", maxParams) + "z=1"
	u, err := url.Parse("https://a.test/p?" + many)
	if err != nil {
		t.Fatal(err)
	}
	var e Exchange
	if got := e.redactURL(u); got != "https://a.test/p?"+Redacted {
		t.Errorf("got %q", got)
	}
	if got, _ := redactHeader("Link", "<https://a.test/?"+many+">"); got != Redacted {
		t.Errorf("header got %q", got)
	}
	few := strings.Repeat("a=b&", maxParams-2) + "z=1"
	if got, _ := redactHeader("Location", "/p?"+few); got != "/p?"+few {
		t.Errorf("under the limit got %q", got)
	}
}
