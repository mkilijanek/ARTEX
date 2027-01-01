package server

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// #915: the ingest endpoint stores no password-like form field, query value or JSON key,
// with the body shapes the browser extension really sends: the raw postData string of a
// form, and request headers as the browser names them ("Content-Type").
func TestTrafficIngestRedactsPasswordLikeFieldsBeforeStorage(t *testing.T) {
	s, _ := ingestServer(t)
	withIngestScope(t, s)
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	const sec = "s3cret-ingest-value-42"
	form := map[string]string{"Content-Type": "application/x-www-form-urlencoded", "User-Agent": "x"}
	ex := []map[string]any{
		exchangeJSON("POST", "https://api.example.com/login?next=%2Fhome&api_key="+sec, form, map[string]string{"content-type": "text/html"},
			"username=bob&password="+sec+"&csrf=abc", "<html>ok</html>"),
		exchangeJSON("POST", "https://api.example.com/json", map[string]string{"content-type": "application/json"}, map[string]string{"content-type": "application/json"},
			`{"username":"bob","user":{"password":"`+sec+`"}}`, `{"session_token":"`+sec+`","ok":true}`),
		exchangeJSON("POST", "https://api.example.com/upload", map[string]string{"content-type": "multipart/form-data; boundary=zz"}, nil,
			"--zz\r\nContent-Disposition: form-data; name=\"pass\"\r\n\r\n"+sec+"\r\n--zz--", "done"),
		exchangeJSON("POST", "https://api.example.com/plain", nil, nil, "password="+sec, "done"),
	}
	c := ingestResult(t, ingestAs(t, s, token, ingestBody(t, 7, ex...)))
	if c.Ingested != len(ex) || c.Failed != 0 {
		t.Fatalf("counts = %+v", c)
	}
	all := storedTraffic(t, s.m.Traffic())
	filepath.WalkDir(filepath.Join(s.m.dir, "traffic"), func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.Contains(p, "_blobs") {
			b, _ := os.ReadFile(p)
			all += string(b)
		}
		return nil
	})
	if strings.Contains(all, sec) {
		t.Fatalf("the secret was stored or indexed")
	}
	for _, want := range []string{"username=bob", `"username":"bob"`, "csrf=abc", "<html>ok</html>", `"ok":true`, "/login", "next=%2Fhome"} {
		if !strings.Contains(all, want) {
			t.Errorf("safe content %q was lost", want)
		}
	}
	if !strings.Contains(all, "[body not stored by ARTEX") {
		t.Errorf("an unredactable body must leave the not-stored marker")
	}
}
