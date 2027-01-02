package traffic

import (
	"net/url"
	"strings"
	"testing"
)

// #915 (GHSA-8rf2-rphq-f7j4): password-like fields in an ingested exchange are redacted
// before storage and indexing; a body that cannot be redacted safely is not stored.

func TestRedactExternalBodiesAndURL(t *testing.T) {
	const sec = "hunter2-hunter2"
	form := "application/x-www-form-urlencoded"
	cases := []struct {
		name     string
		in       ExternalExchange
		wantReq  string // "" = must equal notStored
		wantResp string
		wantURL  string
		notReq   bool
		notResp  bool
	}{
		{
			name: "form as the extension sends it (CDP header casing)",
			in: ExternalExchange{Method: "POST", URL: "https://a.example/login?next=/home&access_token=" + sec,
				RequestHeaders: map[string]string{"Content-Type": form}, RequestBody: "user=bob&password=" + sec + "&remember=1",
				ResponseHeaders: map[string]string{"content-type": "text/html"}, ResponseBody: "<html>welcome " + sec + "</html>"},
			wantReq:  "user=bob&password=" + url.QueryEscape(RedactedValue) + "&remember=1",
			wantResp: "<html>welcome " + sec + "</html>", // not a form or JSON document: stored as captured
			wantURL:  "https://a.example/login?next=/home&access_token=" + url.QueryEscape(RedactedValue),
		},
		{
			name: "json request and response",
			in: ExternalExchange{Method: "POST", URL: "https://u:" + sec + "@a.example/api",
				RequestHeaders: map[string]string{"content-type": "application/json; charset=UTF-8"}, RequestBody: `{"user":"bob","passwd":"` + sec + `"}`,
				ResponseHeaders: map[string]string{"Content-Type": "application/json"}, ResponseBody: `{"ok":true,"session":{"token":"` + sec + `"}}`},
			wantReq:  `{"user":"bob","passwd":"` + RedactedValue + `"}`,
			wantResp: `{"ok":true,"session":{"token":"` + RedactedValue + `"}}`,
			wantURL:  "https://REDACTED@a.example/api",
		},
		{
			name: "no content type",
			in: ExternalExchange{Method: "POST", URL: "https://a.example/x", RequestBody: "password=" + sec,
				ResponseBody: "ok"},
			notReq: true, wantResp: "ok", wantURL: "https://a.example/x",
		},
		{
			name: "text/plain and xml",
			in: ExternalExchange{Method: "POST", URL: "https://a.example/x", RequestHeaders: map[string]string{"Content-Type": "text/xml"},
				RequestBody: "<password>" + sec + "</password>", ResponseBody: "ok"},
			notReq: true, wantResp: "ok", wantURL: "https://a.example/x",
		},
		{
			name: "multipart",
			in: ExternalExchange{Method: "POST", URL: "https://a.example/x", RequestHeaders: map[string]string{"content-type": "multipart/form-data; boundary=b"},
				RequestBody: "--b\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\n" + sec + "\r\n--b--"},
			notReq: true, wantURL: "https://a.example/x",
		},
		{
			name: "cut short by the extension",
			in: ExternalExchange{Method: "POST", URL: "https://a.example/x", RequestHeaders: map[string]string{"content-type": form},
				RequestBody:     "a=1&password=" + sec + "\n... [truncated by extension]",
				ResponseHeaders: map[string]string{"content-type": "application/json"}, ResponseBody: `{"token":"` + sec + `"` + "\n... [truncated by extension]"},
			notReq: true, notResp: true, wantURL: "https://a.example/x",
		},
		{
			name: "ambiguous: semicolon, repeated key, invalid json response",
			in: ExternalExchange{Method: "POST", URL: "https://a.example/x?a=1;password=" + sec, RequestHeaders: map[string]string{"content-type": form},
				RequestBody:     "a=1;password=" + sec,
				ResponseHeaders: map[string]string{"content-type": "application/json"}, ResponseBody: `{"token":"` + sec + `","Token":"x"}`},
			notReq: true, notResp: true, wantURL: "https://a.example/x",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := RedactExternal(c.in)
			if c.notReq {
				if got.RequestBody != bodyNotStored {
					t.Errorf("request body = %q, want the not-stored marker", got.RequestBody)
				}
			} else if got.RequestBody != c.wantReq {
				t.Errorf("request body = %q, want %q", got.RequestBody, c.wantReq)
			}
			if c.notResp {
				if got.ResponseBody != bodyNotStored {
					t.Errorf("response body = %q, want the not-stored marker", got.ResponseBody)
				}
			} else if got.ResponseBody != c.wantResp {
				t.Errorf("response body = %q, want %q", got.ResponseBody, c.wantResp)
			}
			if got.URL != c.wantURL {
				t.Errorf("url = %q, want %q", got.URL, c.wantURL)
			}
			for where, text := range map[string]string{"url": got.URL, "request": got.RequestBody} {
				if strings.Contains(text, sec) {
					t.Errorf("%s holds the secret", where)
				}
			}
			if c.in.RequestBody != "" && got.reqLen != len(c.in.RequestBody) {
				t.Errorf("captured request size %d, want %d", got.reqLen, len(c.in.RequestBody))
			}
		})
	}
}

// Stored: the url column, the heads, the bodies and the full-text index hold none of it, and
// the real sizes survive a replaced body.
func TestRecordExternalStoresNoPasswordLikeField(t *testing.T) {
	tr, dir := openTraffic(t)
	const sec = "hunter2-hunter2"
	for i, e := range []ExternalExchange{
		{Method: "POST", URL: "https://s.example/a?api_key=" + sec, RequestHeaders: map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
			RequestBody: "password=" + sec, Status: 200, ResponseHeaders: map[string]string{"content-type": "application/json"}, ResponseBody: `{"access_token":"` + sec + `"}`},
		{Method: "POST", URL: "https://s.example/b", RequestBody: "pw=" + sec, Status: 200},
	} {
		if err := tr.RecordExternalForTask(RedactExternal(e), int64(i+1)); err != nil {
			t.Fatal(err)
		}
	}
	all := storedEverywhere(t, tr, dir)
	assertAbsent(t, "stored data", all, sec, url.QueryEscape(sec))
	// "pw=<secret>" (18 bytes) was replaced by the marker and keeps its real size.
	if n := tr.mustCount(t, `SELECT count(*) FROM exchanges WHERE req_len=18`); n != 1 {
		t.Errorf("the replaced body lost its real size")
	}
	for _, want := range []string{"s.example", "/a", "/b", bodyNotStored} {
		if !strings.Contains(all, want) {
			t.Errorf("safe metadata %q missing", want)
		}
	}
}

// A header named like a credential is redacted, whatever browser-captured name it has (#915).
func TestRedactExternalCredentialNamedHeaders(t *testing.T) {
	got := RedactExternal(ExternalExchange{Method: "GET", URL: "https://a.example/",
		RequestHeaders:  map[string]string{"X-Api-Key": "k-1", "X-CSRF-Token": "c-2", "x-auth-token": "a-3", "Cookie": "s=4", "Accept": "text/html", "X-Requested-With": "XMLHttpRequest"},
		ResponseHeaders: map[string]string{"Set-Cookie": "s=5", "X-Session-Token": "t-6", "content-type": "text/html", "Server": "nginx"}})
	for _, h := range []map[string]string{got.RequestHeaders, got.ResponseHeaders} {
		for name, v := range h {
			secretNamed := map[string]bool{"X-Api-Key": true, "X-CSRF-Token": true, "x-auth-token": true, "Cookie": true, "Set-Cookie": true, "X-Session-Token": true}[name]
			if secretNamed && v != RedactedIngest {
				t.Errorf("%s = %q, want the marker", name, v)
			}
			if !secretNamed && v == RedactedIngest {
				t.Errorf("%s was redacted", name)
			}
		}
	}
}

// A stored credential shorter than 8 characters cannot be replaced in text without
// destroying it: a query or request body that contains one is not stored.
func TestRedactExternalShortSecrets(t *testing.T) {
	got := RedactExternal(ExternalExchange{Method: "POST", URL: "https://a.example/p?q=admin&z=1",
		RequestHeaders: map[string]string{"content-type": "application/json"}, RequestBody: `{"note":"the admin account"}`,
		ResponseBody: "ok"}, "admin")
	if strings.Contains(got.URL, "admin") || strings.Contains(got.URL, "z=1") || got.RequestBody != bodyNotStored {
		t.Errorf("short secret stored: url %q body %q", got.URL, got.RequestBody)
	}
	ok := RedactExternal(ExternalExchange{Method: "POST", URL: "https://a.example/p?q=1",
		RequestHeaders: map[string]string{"content-type": "application/json"}, RequestBody: `{"note":"fine"}`}, "admin")
	if ok.URL != "https://a.example/p?q=1" || ok.RequestBody != `{"note":"fine"}` {
		t.Errorf("an exchange without the secret changed: %q %q", ok.URL, ok.RequestBody)
	}
}
