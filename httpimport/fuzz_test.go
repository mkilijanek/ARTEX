package httpimport

import (
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// checkResult asserts what holds for every input.
func checkResult(t *testing.T, res *Result, err error, o Options) {
	t.Helper()
	if err != nil {
		var typed *Error
		if !errors.As(err, &typed) || res != nil {
			t.Fatalf("untyped error or partial result: %v", err)
		}
		return
	}
	if len(res.Exchanges)+len(res.Skipped) > o.MaxEntries {
		t.Fatal("entry limit exceeded")
	}
	if _, err := json.Marshal(res); err != nil {
		t.Fatal(err)
	}
	for _, e := range res.Exchanges {
		u, err := url.Parse(e.URL)
		if err != nil || u.User != nil || u.Fragment != "" || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
			t.Fatalf("bad URL %q: %v", e.URL, err)
		}
		if !isToken(e.Method) || e.StatusKnown != (e.Status != 0) {
			t.Fatalf("bad method or status: %+v", e)
		}
		for _, hs := range [][]Header{e.RequestHeaders, e.ResponseHeaders} {
			if len(hs) > MaxHeaders {
				t.Fatal("header limit exceeded")
			}
			for _, h := range hs {
				if !isToken(h.Name) || hasControl(h.Value) {
					t.Fatalf("header %q: %q can inject a line", h.Name, h.Value)
				}
				switch strings.ToLower(h.Name) {
				case "authorization", "proxy-authorization", "cookie", "set-cookie":
					if h.Value != "" && h.Value != Redacted {
						t.Fatalf("%s kept %q", h.Name, h.Value)
					}
				}
			}
		}
		for _, b := range []Body{e.RequestBody, e.ResponseBody} {
			if len(b.Data) > o.MaxBodyBytes || b.Truncated != (len(b.Data) < b.Length) {
				t.Fatalf("body limit: %d of %d", len(b.Data), b.Length)
			}
		}
	}
}

func fuzzParse(f *testing.F, parse parseFunc, fixture string, seeds ...string) {
	in, err := os.ReadFile(filepath.Join("testdata", fixture))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(string(in))
	for _, s := range seeds {
		f.Add(s)
	}
	o := Options{MaxEntries: 8, MaxBodyBytes: 16, IncludeBodies: true}
	f.Fuzz(func(t *testing.T, in string) {
		res, err := parse(strings.NewReader(in), o)
		checkResult(t, res, err, o)
	})
}

func FuzzParseHAR(f *testing.F) {
	fuzzParse(f, ParseHAR, "browser.har", har(harReq("GET", okURL, harHeader("Cookie", "a=b"))))
}

func FuzzParseBurp(f *testing.F) {
	fuzzParse(f, ParseBurp, "burp.xml", burp(burpItemXML(okURL, okReq, "HTTP/1.1 200 OK\r\n\r\nx")),
		`<!DOCTYPE items [<!ENTITY x SYSTEM "file:///etc/passwd">]><items/>`)
}

// FuzzRedaction puts a credential into every slot of both formats, surrounded
// by arbitrary text, and requires that it never comes out.
func FuzzRedaction(f *testing.F) {
	f.Add("a=", "; Path=/")
	f.Add("x\r\n y", "\r\n\tz")
	f.Add("%", "&b=1")
	f.Add("%2526", "#x")
	f.Fuzz(func(t *testing.T, before, after string) {
		secret := before + sentinel + after
		q := url.QueryEscape(secret)
		u := "https://" + url.UserPassword("u", secret).String() + "@a.test/p;jsessionid=" + url.PathEscape(secret) +
			"?token=" + q + "&subscription-key=" + q + "&next=" + url.QueryEscape("/cb?code="+q) + "#" + url.PathEscape(secret)
		var hs []string
		names := []string{"Authorization", "Proxy-Authorization", "Cookie", "Set-Cookie", "X-Api-Key", "Ocp-Apim-Subscription-Key", "X-Functions-Key"}
		req := "GET / HTTP/1.1\r\n"
		for _, n := range names {
			hs = append(hs, harHeader(n, secret))
			// A raw head cannot hold a line break inside a value except as a fold.
			req += n + ": " + strings.NewReplacer("\r", "", "\n", "\r\n ").Replace(secret) + "\r\n"
		}
		hs = append(hs, harHeader("Referer", u))
		req += "Referer: " + u + "\r\n\r\n" + secret
		for _, in := range []struct {
			parse parseFunc
			doc   string
		}{{ParseHAR, har(harReq("GET", u, strings.Join(hs, ",")))}, {ParseBurp, burp(burpItemXML(u, req, ""))}} {
			res, err := in.parse(strings.NewReader(in.doc), Options{})
			if err != nil {
				if strings.Contains(err.Error(), sentinel) {
					t.Fatalf("error quotes the credential: %v", err)
				}
				continue
			}
			out, err := json.Marshal(res)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(out), sentinel) {
				t.Fatalf("credential survived: %s", out)
			}
		}
	})
}
