package httpimport

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"time"
)

// headerList stops at MaxHeaders while decoding, so a huge array of tiny
// objects is refused before it is materialised.
type headerList []Header

func (l *headerList) UnmarshalJSON(b []byte) error {
	*l = nil
	if bytes.Equal(b, []byte("null")) {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	if err := expectDelim(dec, '['); err != nil {
		return err
	}
	for dec.More() {
		if len(*l) == MaxHeaders {
			return ErrHeaderLimit
		}
		var h struct{ Name, Value string }
		if err := dec.Decode(&h); err != nil {
			return ErrMalformed
		}
		*l = append(*l, Header(h))
	}
	return nil
}

// harEntry names only what is imported. cookies, queryString and postData.params
// repeat credentials in other places and are deliberately not read (params only
// for its presence).
type harEntry struct {
	StartedDateTime string `json:"startedDateTime"`
	Request         *struct {
		Method   string     `json:"method"`
		URL      string     `json:"url"`
		Headers  headerList `json:"headers"`
		BodySize int64      `json:"bodySize"`
		PostData *struct {
			Text     string          `json:"text"`
			Encoding string          `json:"encoding"`
			Params   json.RawMessage `json:"params"`
		} `json:"postData"`
	} `json:"request"`
	Response *struct {
		Status  int        `json:"status"`
		Headers headerList `json:"headers"`
		Content struct {
			Size     int64  `json:"size"`
			Text     string `json:"text"`
			Encoding string `json:"encoding"`
		} `json:"content"`
	} `json:"response"`
}

// ParseHAR parses a HAR 1.x document.
func ParseHAR(r io.Reader, opts Options) (*Result, error) {
	o := opts.normalized()
	data, res, err := readInput(r, o, FormatHAR)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	seenLog, seenEntries, version := false, false, ""
	err = eachKey(dec, func(key string) error {
		if key != "log" {
			return skipValue(dec)
		}
		if seenLog {
			return docErr(ErrMalformed, "duplicate log")
		}
		seenLog = true
		return eachKey(dec, func(key string) error {
			switch key {
			case "version":
				if dec.Decode(&version) != nil {
					return docErr(ErrMalformed, "version")
				}
				return nil
			case "entries":
				if seenEntries {
					return docErr(ErrMalformed, "duplicate entries")
				}
				seenEntries = true
				return parseHAREntries(dec, o, res)
			}
			return skipValue(dec)
		})
	})
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, docErr(ErrMalformed, "data after the document")
	}
	if !seenLog || !seenEntries {
		return nil, docErr(ErrMalformed, "no log.entries")
	}
	if version != "" && !strings.HasPrefix(version, "1.") {
		return nil, docErr(ErrUnsupportedFormat, "HAR version")
	}
	return res, nil
}

func parseHAREntries(dec *json.Decoder, o Options, res *Result) error {
	if err := expectDelim(dec, '['); err != nil {
		return err
	}
	for i := 0; dec.More(); i++ {
		if i == o.MaxEntries {
			return docErr(ErrTooManyEntries, "")
		}
		var h harEntry
		if err := dec.Decode(&h); err != nil {
			kind := ErrMalformed
			if errors.Is(err, ErrHeaderLimit) {
				kind = ErrHeaderLimit
			}
			return &Error{Kind: kind, Entry: i}
		}
		if h.Request == nil {
			return &Error{Kind: ErrMalformed, Entry: i, Detail: "no request"}
		}
		if unsupportedScheme(h.Request.URL) {
			res.Skipped = append(res.Skipped, Skipped{Index: i, Reason: SkipUnsupportedScheme})
			continue
		}
		e, err := h.exchange(i, o)
		if err != nil {
			return err
		}
		res.Exchanges = append(res.Exchanges, *e)
	}
	return expectDelim(dec, ']')
}

func (h *harEntry) exchange(i int, o Options) (*Exchange, error) {
	e := &Exchange{Index: i, ResponseHeaders: []Header{}}
	if t, err := time.Parse(time.RFC3339, h.StartedDateTime); err == nil && t.Year() >= 1970 && t.Year() <= 9999 {
		t = t.UTC()
		e.CapturedAt = &t
	}
	if err := e.setRequest(h.Request.Method, h.Request.URL, h.Request.Headers); err != nil {
		return nil, err
	}
	var err error
	if p := h.Request.PostData; p != nil {
		if e.RequestBody, err = harBody(p.Text, p.Encoding, i, o); err != nil {
			return nil, err
		}
		params := string(bytes.TrimSpace(p.Params))
		e.RequestBody.Unavailable = p.Text == "" && (h.Request.BodySize > 0 || (params != "" && params != "null" && params != "[]"))
	} else {
		e.RequestBody.Unavailable = h.Request.BodySize > 0
	}
	// Browsers write status 0 for a request that got no response.
	if h.Response == nil || h.Response.Status == 0 {
		return e, nil
	}
	if err := e.setResponse(h.Response.Status, h.Response.Headers); err != nil {
		return nil, err
	}
	c := h.Response.Content
	if e.ResponseBody, err = harBody(c.Text, c.Encoding, i, o); err != nil {
		return nil, err
	}
	e.ResponseBody.Unavailable = c.Text == "" && c.Size > 0
	return e, nil
}

func harBody(text, encoding string, i int, o Options) (Body, error) {
	switch strings.ToLower(encoding) {
	case "":
		return newBody([]byte(text), o), nil
	case "base64":
		b, err := decodeBase64(text)
		if err != nil {
			return Body{}, &Error{Kind: err, Entry: i}
		}
		return newBody(b, o), nil
	}
	return Body{}, &Error{Kind: ErrMalformed, Entry: i, Detail: "body encoding"}
}

// eachKey walks one JSON object; fn must consume the value of the key.
func eachKey(dec *json.Decoder, fn func(key string) error) error {
	if err := expectDelim(dec, '{'); err != nil {
		return err
	}
	for dec.More() {
		t, err := dec.Token()
		key, ok := t.(string)
		if err != nil || !ok {
			return docErr(ErrMalformed, "JSON")
		}
		if err := fn(key); err != nil {
			return err
		}
	}
	return expectDelim(dec, '}')
}

func expectDelim(dec *json.Decoder, want json.Delim) error {
	if t, err := dec.Token(); err != nil || t != want {
		return docErr(ErrMalformed, "JSON")
	}
	return nil
}

func skipValue(dec *json.Decoder) error {
	var v json.RawMessage
	if dec.Decode(&v) != nil {
		return docErr(ErrMalformed, "JSON")
	}
	return nil
}
