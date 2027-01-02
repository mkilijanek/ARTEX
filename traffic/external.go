package traffic

import (
	"errors"
	"fmt"
	"log"
	"mime"
	"net/url"
	"strings"
	"time"

	"github.com/mkilijanek/artex/chatbridge"
	"github.com/mkilijanek/artex/db"
)

// ExternalExchange is one captured request/response pair handed in from
// outside the MITM proxy (currently the browser-extension ingest endpoint).
// Header maps are lowercased-name oriented on the extension side but any
// casing is accepted; bodies are raw text (binary capture is skipped by the
// extension, not handled here).
type ExternalExchange struct {
	Method          string            `json:"method"`
	URL             string            `json:"url"`
	Status          int               `json:"status"`
	RequestHeaders  map[string]string `json:"requestHeaders"`
	RequestBody     string            `json:"requestBody"`
	ResponseHeaders map[string]string `json:"responseHeaders"`
	ResponseBody    string            `json:"responseBody"`

	// reqLen and respLen are the sizes of the bodies as captured, set by RedactExternal when it
	// replaces a body: the stored exchange keeps its real sizes (metadata) whatever is stored.
	reqLen, respLen int
}

// RecordExternalForTask is RecordExternal attributed to taskID, so the
// exchange is visible to that task's agents (task_scope.go).
func (t *Traffic) RecordExternalForTask(e ExternalExchange, taskID int64) error {
	return t.recordExternal(e, taskID)
}

// ingestCredentialHeaders are the headers whose values an ingested exchange
// never keeps (GHSA-8rf2-rphq-f7j4): a browser tab sends the operator's own
// sessions and third-party credentials with them.
var ingestCredentialHeaders = map[string]bool{
	"authorization": true, "proxy-authorization": true, "cookie": true, "set-cookie": true,
}

// RedactExternal returns e with the values of credential headers replaced by
// RedactedIngest, the URLs inside headers redacted, and every occurrence of each secret
// (the caller's own ARTEX token, the task's stored credentials) replaced in the URL,
// header values and bodies. An exchange that cannot be made safe that way (a secret too
// short to replace, or still readable after replacement: redact.go, leaks) keeps only safe
// metadata.
func RedactExternal(e ExternalExchange, secrets ...string) ExternalExchange {
	p := newProtection(RedactedIngest, secrets)
	headers := func(in map[string]string) map[string]string {
		if in == nil {
			return nil
		}
		out := make(map[string]string, len(in))
		for k, v := range in {
			if p.leaks(k) {
				continue
			}
			if ingestCredentialHeaders[strings.ToLower(strings.TrimSpace(k))] || chatbridge.IsSecretName(k) {
				out[k] = RedactedIngest
				continue
			}
			if v = p.scrub(redactHeaderURLs(k, v)); p.leaks(v) {
				v = RedactedIngest
			}
			out[k] = v
		}
		return out
	}
	inURL := *p
	inURL.marker = "ARTEX-REDACTED" // stays a parseable URL
	e.URL = redactExternalURL(inURL.scrub(e.URL))
	safe := true
	u, err := url.Parse(e.URL)
	if err == nil && (p.leaks(u.EscapedPath()) || p.leaks(u.RawQuery)) {
		safe = false
		u.RawQuery = ""
		if p.leaks(u.EscapedPath()) {
			u.Path, u.RawPath = "/", ""
		}
		e.URL = u.String()
	}
	e.RequestHeaders = headers(e.RequestHeaders)
	e.ResponseHeaders = headers(e.ResponseHeaders)

	// Bodies (#915): a browser tab submits the operator's own logins and third parties'. The
	// request body keeps its password-like form fields and JSON keys out of the store and the
	// index; one that cannot be redacted with certainty (another content type, multipart,
	// binary, cut by the extension, invalid or ambiguous JSON) is not stored, only its
	// metadata is. A response body is redacted the same way when it is a form or JSON
	// document; any other response (HTML, scripts, plain text) is stored as captured.
	body := func(in, contentType string, request bool) string {
		if in == "" {
			return ""
		}
		out := p.scrub(redactExternalBody(in, contentType, request))
		if p.leaks(out) {
			safe = false
		}
		// A body in which nothing was redacted is stored as captured.
		if out != bodyNotStored && !redacted([]byte(out)) && !p.leaks(in) {
			return in
		}
		return out
	}
	e.reqLen, e.respLen = len(e.RequestBody), len(e.ResponseBody)
	// Searching a body costs memory several times its size: ingests share the recorder's
	// slots (redact.go). One that gets none keeps only its metadata.
	release, ok := redactionSlot()
	defer release()
	if ok {
		e.RequestBody = body(e.RequestBody, headerValue(e.RequestHeaders, "content-type"), true)
		e.ResponseBody = body(e.ResponseBody, headerValue(e.ResponseHeaders, "content-type"), false)
	} else {
		safe = false
	}
	if safe {
		return e
	}
	typeOnly := func(h map[string]string) map[string]string {
		if v := headerValue(h, "content-type"); v != "" && v != RedactedIngest {
			return map[string]string{"Content-Type": v}
		}
		return nil
	}
	e.RequestHeaders, e.ResponseHeaders = typeOnly(e.RequestHeaders), typeOnly(e.ResponseHeaders)
	if e.RequestBody != "" {
		e.RequestBody = bodyNotStored
	}
	if e.ResponseBody != "" {
		e.ResponseBody = bodyNotStored
	}
	if u, err := url.Parse(e.URL); err == nil && u.RawQuery != "" {
		u.RawQuery = ""
		e.URL = u.String()
	}
	return e
}

// extensionTruncated marks a body the extension or the ingest cut short.
var extensionTruncated = []string{"[truncated by extension]", "[truncated by ingest]"}

func bodyTruncated(body string) bool {
	for _, m := range extensionTruncated {
		if strings.HasSuffix(strings.TrimSpace(body), m) {
			return true
		}
	}
	return false
}

// headerValue is the value of a header whatever the case of its name.
func headerValue(h map[string]string, name string) string {
	for k, v := range h {
		if strings.EqualFold(strings.TrimSpace(k), name) {
			return v
		}
	}
	return ""
}

// redactExternalURL removes userinfo and credential-named query values from a captured URL. A
// query that cannot be read with certainty is dropped.
func redactExternalURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw // recordExternal refuses an unparseable URL
	}
	if u.User != nil {
		u.User = url.User("REDACTED")
	}
	u.Fragment, u.RawFragment = "", ""
	if u.RawQuery != "" {
		q, ok := RedactForm(u.RawQuery)
		if !ok {
			q = ""
		}
		u.RawQuery = q
	}
	return u.String()
}

// redactExternalBody returns the body to store. request bodies that are not a form or JSON
// document are never stored; response bodies that are not are kept.
func redactExternalBody(body, contentType string, request bool) string {
	if !bodyTruncated(body) {
		if out, ok := RedactBody([]byte(body), contentType); ok {
			return string(out)
		}
	}
	if !request {
		mt, _, err := mime.ParseMediaType(contentType)
		structured := err == nil && (mt == "application/json" || strings.HasSuffix(mt, "+json") || mt == "application/x-www-form-urlencoded")
		if !structured && !bodyTruncated(body) {
			return body
		}
	}
	return bodyNotStored
}

// sizeOr is the captured size of a body RedactExternal replaced, else its length.
func sizeOr(captured int, body string) int {
	if captured > 0 {
		return captured
	}
	return len(body)
}

// RecordExternal stores an externally captured exchange through the same
// spill/blob/index path as proxy traffic, so ingested entries are
// indistinguishable from proxy-captured ones on the Traffic page and in
// full-text search.
func (t *Traffic) RecordExternal(e ExternalExchange) error {
	return t.recordExternal(e, 0)
}

// recordExternal is RecordExternal attributed to taskID (0 = none).
func (t *Traffic) recordExternal(e ExternalExchange, taskID int64) error {
	u, err := url.Parse(e.URL)
	if err != nil || u.Host == "" {
		return fmt.Errorf("invalid url %q", e.URL)
	}
	method := strings.ToUpper(strings.TrimSpace(e.Method))
	if method == "" {
		return fmt.Errorf("empty method for %q", e.URL)
	}
	status := e.Status
	if status == 0 {
		status = 200
	}

	host := u.Hostname()
	reqHead := sanitizeRequestHead(fmt.Sprintf("%s %s %s\n%s", method, u.RequestURI(), "HTTP/1.1", headerLines(toHeaderMap(singleLineHeaders(e.RequestHeaders)))))
	respHead := sanitizeResponseHead(fmt.Sprintf("HTTP %d\n%s", status, headerLines(toHeaderMap(e.ResponseHeaders))))
	respCT := headerValue(e.ResponseHeaders, "content-type")

	if t.dropForMaintenance() {
		return errors.New("traffic store maintenance in progress: this exchange was not recorded")
	}
	t.wmu.Lock()
	defer t.wmu.Unlock()

	// Bodies are spilled before the transaction opens, matching record().
	reqB := t.spill([]byte(e.RequestBody), headerValue(e.RequestHeaders, "content-type"))
	respB := t.spill([]byte(e.ResponseBody), respCT)

	now := exchangeClock()

	if err := t.insertExchange(now, taskID, host, method, db.TemplatePath(u.EscapedPath()), u.String(), status, respCT, sizeOr(e.reqLen, e.RequestBody), sizeOr(e.respLen, e.ResponseBody), reqHead, reqB, respHead, respB); err != nil {
		log.Printf("[traffic] failed to ingest %s: %v", u.String(), err)
		return err
	}
	return nil
}

// insertExchange writes the index row, the body row, blob references and the
// FTS entry inside one transaction. record() and RecordExternal share it so
// both capture paths stay byte-identical in storage layout.
func (t *Traffic) insertExchange(now time.Time, taskID int64, host, method, urlTemplate, rawURL string, status int, contentType string, reqLen, respLen int, reqHead string, reqB storedBody, respHead string, respB storedBody) error {
	tx, err := t.db.Begin()
	if err != nil {
		return fmt.Errorf("beginning transaction: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // no-op once committed

	// Never replaces a stored exchange (GHSA-j734, newExchangeID).
	id, err := t.newExchangeID(tx, now)
	if err != nil {
		return fmt.Errorf("choosing an id: %w", err)
	}
	res, err := tx.Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path,task_id)
VALUES(?,?,?,?,?,?,?,?,?,?,'',?)`,
		id, now.Unix(), host, method, urlTemplate, rawURL, status, contentType, reqLen, respLen, taskID)
	if err != nil {
		return fmt.Errorf("writing index: %w", err)
	}
	rowid, err := res.LastInsertId()
	if err != nil {
		return fmt.Errorf("fetching rowid: %w", err)
	}

	if _, err := tx.Exec(`INSERT OR REPLACE INTO exchange_bodies(id,req_head,req_body,req_blob,resp_head,resp_body,resp_blob)
VALUES(?,?,?,?,?,?,?)`,
		id, reqHead, reqB.inline, nullIfEmpty(reqB.hash), respHead, respB.inline, nullIfEmpty(respB.hash)); err != nil {
		return fmt.Errorf("writing body: %w", err)
	}

	for _, h := range []string{reqB.hash, respB.hash} {
		if h == "" {
			continue
		}
		if _, err := tx.Exec(`INSERT OR IGNORE INTO blob_refs(hash,exchange_id) VALUES(?,?)`, h, id); err != nil {
			return fmt.Errorf("registering blob reference: %w", err)
		}
	}

	if t.fts {
		idx := indexContent(rawURL, reqHead, reqB.index, respHead, respB.index)
		if _, err := tx.Exec(`INSERT INTO ex_fts(rowid,content) VALUES(?,?)`, rowid, idx); err != nil {
			return fmt.Errorf("writing full-text index: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("committing: %w", err)
	}
	return nil
}

// singleLineHeaders drops ingested request headers whose name or value holds a
// CR or LF. Browsers never send one, and a line break would let a value end the
// stored head early: sanitizeRequestHead keeps whatever follows the first blank
// line as a legacy body, so a proxy credential behind it would be stored and
// indexed (#656).
func singleLineHeaders(flat map[string]string) map[string]string {
	out := make(map[string]string, len(flat))
	for k, v := range flat {
		if strings.ContainsAny(k, "\r\n") || strings.ContainsAny(v, "\r\n") {
			continue
		}
		out[k] = v
	}
	return out
}

func toHeaderMap(flat map[string]string) map[string][]string {
	m := make(map[string][]string, len(flat))
	for k, v := range flat {
		m[k] = []string{v}
	}
	return m
}
