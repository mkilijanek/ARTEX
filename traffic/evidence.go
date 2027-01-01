package traffic

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// EvidenceExchange exposes complete captured bodies only during the callback.
// Readers are closed before releasing the writer lock, so host deletion cannot
// remove a blob between its index lookup and its evidence copy.
type EvidenceExchange struct {
	ID, URL, Method, ContentType string
	TS                           int64
	Status                       int
	ReqHead, RespHead            string
	ReqLen, RespLen              int64
	ReqHash, RespHash            string
	Request, Response            io.Reader
}

func (t *Traffic) ReadEvidence(ctx context.Context, ids []string, consume func(EvidenceExchange) error) error {
	if t == nil {
		return errors.New("traffic recording store unavailable")
	}
	t.wmu.Lock()
	defer t.wmu.Unlock()
	// A call acting for tasks may copy only their exchanges into a finding
	// (GHSA-g4mw-cg56-22h8): binding is otherwise a way around the scoped
	// traffic tools. A scoped call with no task copies none; the panel and
	// operator conversations are unscoped and read any.
	tasks, scoped := t.readTasks(ctx)
	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return err
		}
		if scoped {
			if err := t.exchangeInTask(id, tasks); err != nil {
				return fmt.Errorf("traffic %s: %w", id, err)
			}
		}
		if err := t.readEvidence(id, consume); err != nil {
			return fmt.Errorf("traffic %s: %w", id, err)
		}
	}
	return nil
}

func (t *Traffic) readEvidence(id string, consume func(EvidenceExchange) error) error {
	e := EvidenceExchange{ID: id}
	var legacy string
	if err := t.db.QueryRow(`SELECT ts,url,method,status,content_type,req_len,resp_len,path FROM exchanges WHERE id=?`, id).
		Scan(&e.TS, &e.URL, &e.Method, &e.Status, &e.ContentType, &e.ReqLen, &e.RespLen, &legacy); err != nil {
		return err
	}
	var req, resp []byte
	var reqBlob, respBlob sql.NullString
	err := t.db.QueryRow(`SELECT req_head,req_body,req_blob,resp_head,resp_body,resp_blob FROM exchange_bodies WHERE id=?`, id).
		Scan(&e.ReqHead, &req, &reqBlob, &e.RespHead, &resp, &respBlob)
	if errors.Is(err, sql.ErrNoRows) && legacy != "" {
		if !filepath.IsLocal(legacy) {
			return errors.New("invalid legacy traffic path")
		}
		r, err := os.Open(filepath.Join(t.dir, legacy, "request.http"))
		if err != nil {
			return err
		}
		defer r.Close()
		p, err := os.Open(filepath.Join(t.dir, legacy, "response.http"))
		if err != nil {
			return err
		}
		defer p.Close()
		e.ReqHead, e.Request, err = splitLegacyEvidence(r)
		if err != nil {
			return err
		}
		e.RespHead, e.Response, err = splitLegacyEvidence(p)
		if err != nil {
			return err
		}
		e.ReqHead, e.RespHead = sanitizeRequestHead(e.ReqHead), sanitizeResponseHead(e.RespHead)
		return consume(e)
	}
	if err != nil {
		return err
	}
	// Rows recorded before #656 may still hold a proxy credential.
	e.ReqHead, e.RespHead = sanitizeStoredHead(e.ReqHead), sanitizeResponseHead(e.RespHead)
	e.Request = bytes.NewReader(req)
	e.Response = bytes.NewReader(resp)
	for _, b := range []struct {
		inline  []byte
		spilled bool
	}{{req, reqBlob.String != ""}, {resp, respBlob.String != ""}} {
		if !b.spilled && bytes.HasSuffix(b.inline, []byte(bodyIncomplete)) {
			return errors.New("incomplete body: the recorder could not store it")
		}
	}
	// The index keeps the sizes seen on the wire; a redacted body is complete at its own.
	e.ReqLen = storedLen(e.ReqLen, req, reqBlob.Valid && reqBlob.String != "")
	e.RespLen = storedLen(e.RespLen, resp, respBlob.Valid && respBlob.String != "")
	if reqBlob.Valid && reqBlob.String != "" {
		f, size, err := t.Blob(reqBlob.String)
		if err != nil {
			return err
		}
		defer f.Close()
		e.Request = f
		e.ReqHash = reqBlob.String
		e.ReqLen = size // complete when its hash matches, which evidence verifies
	}
	if respBlob.Valid && respBlob.String != "" {
		f, size, err := t.Blob(respBlob.String)
		if err != nil {
			return err
		}
		defer f.Close()
		e.Response = f
		e.RespHash = respBlob.String
		e.RespLen = size
	}
	return consume(e)
}

// storedLen is the length an inline body must have to be complete evidence: the recorded
// one, or its own when redaction rewrote it. A preview of a body that failed to spill
// keeps the recorded length, so it is still refused.
func storedLen(recorded int64, inline []byte, spilled bool) int64 {
	preview := recorded > maxInlineBody && len(inline) <= blobPreview
	if !spilled && (string(inline) == bodyNotStored || rewritten(inline) && !preview) {
		return int64(len(inline))
	}
	return recorded
}

func rewritten(b []byte) bool {
	return redacted(b) || bytes.HasSuffix(b, []byte("[truncated by ingest]"))
}

func splitLegacyEvidence(r io.Reader) (string, io.Reader, error) {
	b := bufio.NewReader(r)
	var head strings.Builder
	for {
		line, err := b.ReadString('\n')
		if line == "\n" || line == "\r\n" {
			return head.String(), b, nil
		}
		head.WriteString(line)
		if head.Len() > 1<<20 {
			return "", nil, errors.New("legacy traffic header too large")
		}
		if errors.Is(err, io.EOF) {
			return head.String(), b, nil
		}
		if err != nil {
			return "", nil, err
		}
	}
}
