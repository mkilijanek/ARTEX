package httpimport

import (
	"bytes"
	"encoding/xml"
	"io"
	"strconv"
	"strings"
)

// burpItem collects the fields of one <item> that are imported. The rest
// (host, ip, comment, time, ...) is ignored; Burp's <time> names a zone
// abbreviation, which is no reliable instant, so CapturedAt stays unset.
type burpItem struct {
	fields map[string]string
	base64 map[string]bool
	seen   map[string]bool // every child element, imported or not
}

// maxBurpFields caps the child elements of one <item>.
const maxBurpFields = 32

var burpFields = map[string]bool{"url": true, "method": true, "status": true, "request": true, "response": true}

// ParseBurp parses the XML that Burp Suite writes with "Save items", with or
// without base64-encoded messages.
func ParseBurp(r io.Reader, opts Options) (*Result, error) {
	o := opts.normalized()
	data, res, err := readInput(r, o, FormatBurp)
	if err != nil {
		return nil, err
	}
	// No Entity map and no CharsetReader: only the five predefined entities and
	// UTF-8 are accepted, and nothing external is ever resolved.
	dec := xml.NewDecoder(bytes.NewReader(data))
	var (
		depth, index      int
		seenRoot, seenDTD bool
		item              *burpItem
		field             string
		text              strings.Builder
	)
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, docErr(ErrMalformed, "XML")
		}
		switch t := tok.(type) {
		case xml.Directive:
			// Burp writes an inline DOCTYPE with element declarations only.
			d := strings.ToUpper(string(t))
			if strings.Contains(d, "ENTITY") || strings.Contains(d, "SYSTEM") || strings.Contains(d, "PUBLIC") ||
				strings.Contains(d, "%") {
				return nil, docErr(ErrXMLEntity, "")
			}
			if seenRoot || seenDTD || !strings.HasPrefix(d, "DOCTYPE") {
				return nil, docErr(ErrMalformed, "XML directive")
			}
			seenDTD = true
		case xml.ProcInst:
			if t.Target != "xml" {
				return nil, docErr(ErrMalformed, "XML processing instruction")
			}
		case xml.StartElement:
			depth++
			switch depth {
			case 1:
				if seenRoot || t.Name.Local != "items" {
					return nil, docErr(ErrUnsupportedFormat, "not a Burp items document")
				}
				seenRoot = true
			case 2:
				if t.Name.Local != "item" {
					return nil, docErr(ErrMalformed, "unexpected element")
				}
				if index == o.MaxEntries {
					return nil, docErr(ErrTooManyEntries, "")
				}
				item = &burpItem{fields: map[string]string{}, base64: map[string]bool{}, seen: map[string]bool{}}
			case 3:
				field = t.Name.Local
				text.Reset()
				// Burp writes about 14 fields, each once; the cap bounds the
				// tokens one item can make the decoder produce.
				if len(item.seen) == maxBurpFields || item.seen[field] {
					return nil, &Error{Kind: ErrMalformed, Entry: index, Detail: "duplicate or too many fields"}
				}
				item.seen[field] = true
				if !burpFields[field] {
					break
				}
				for _, a := range t.Attr {
					if a.Name.Local == "base64" {
						item.base64[field] = strings.EqualFold(a.Value, "true")
					}
				}
			default:
				return nil, &Error{Kind: ErrMalformed, Entry: index, Detail: "unexpected element"}
			}
		case xml.CharData:
			if depth == 3 && burpFields[field] {
				text.Write(t)
			} else if depth < 3 && len(bytes.TrimSpace(t)) > 0 {
				return nil, docErr(ErrMalformed, "unexpected text")
			}
		case xml.EndElement:
			switch depth {
			case 3:
				if burpFields[field] {
					item.fields[field] = text.String()
				}
			case 2:
				if err := item.addTo(res, index, o); err != nil {
					return nil, err
				}
				index++
			}
			depth--
		}
	}
	if !seenRoot {
		return nil, docErr(ErrMalformed, "no items element")
	}
	return res, nil
}

func (b *burpItem) message(field string, i int) ([]byte, error) {
	s := b.fields[field]
	if !b.base64[field] {
		return []byte(s), nil
	}
	raw, err := decodeBase64(s)
	if err != nil {
		return nil, &Error{Kind: err, Entry: i, Detail: field}
	}
	return raw, nil
}

func (b *burpItem) addTo(res *Result, i int, o Options) error {
	rawURL := strings.TrimSpace(b.fields["url"])
	if unsupportedScheme(rawURL) {
		res.Skipped = append(res.Skipped, Skipped{Index: i, Reason: SkipUnsupportedScheme})
		return nil
	}
	e := Exchange{Index: i, ResponseHeaders: []Header{}}
	raw, err := b.message("request", i)
	if err != nil {
		return err
	}
	line, headers, body, err := splitMessage(raw, i, "request")
	if err != nil {
		return err
	}
	// The recorded message is the evidence; Burp's summary element must agree.
	method, _, ok := strings.Cut(line, " ")
	if m := strings.TrimSpace(b.fields["method"]); !ok || (m != "" && m != method) {
		return &Error{Kind: ErrMalformed, Entry: i, Detail: "request line"}
	}
	if err := e.setRequest(method, rawURL, headers); err != nil {
		return err
	}
	e.RequestBody = newBody(body, o)

	if raw, err = b.message("response", i); err != nil {
		return err
	}
	// Without a recorded response the status stays unknown, whatever <status> says.
	if len(raw) > 0 {
		if line, headers, body, err = splitMessage(raw, i, "response"); err != nil {
			return err
		}
		proto, rest, _ := strings.Cut(line, " ")
		code, _, _ := strings.Cut(rest, " ")
		status, convErr := strconv.Atoi(code)
		if s := strings.TrimSpace(b.fields["status"]); convErr != nil || len(code) != 3 ||
			!strings.HasPrefix(proto, "HTTP/") || (s != "" && s != code) {
			return &Error{Kind: ErrMalformed, Entry: i, Detail: "status line"}
		}
		if err := e.setResponse(status, headers); err != nil {
			return err
		}
		e.ResponseBody = newBody(body, o)
	}
	res.Exchanges = append(res.Exchanges, e)
	return nil
}

// splitMessage splits a raw HTTP message into start line, headers and body.
// Lines end in CRLF or LF. A folded line is joined to its header, so it is
// redacted with it.
func splitMessage(raw []byte, i int, side string) (line string, headers []Header, body []byte, err error) {
	fail := func(kind error) (string, []Header, []byte, error) {
		return "", nil, nil, &Error{Kind: kind, Entry: i, Detail: side + " head"}
	}
	var last strings.Builder // value of the last header
	flush := func() {
		if n := len(headers); n > 0 {
			headers[n-1].Value = strings.Trim(last.String(), " \t")
		}
		last.Reset()
	}
	for pos, first := 0, true; ; first = false {
		n := bytes.IndexByte(raw[pos:], '\n')
		if n < 0 {
			return fail(ErrMalformed) // no blank line ends the head
		}
		if pos+n > MaxHeaderBytes {
			return fail(ErrHeaderLimit)
		}
		l := strings.TrimSuffix(string(raw[pos:pos+n]), "\r")
		pos += n + 1
		switch {
		case first:
			line = l
		case l == "":
			flush()
			return line, headers, raw[pos:], nil
		case l[0] == ' ' || l[0] == '\t':
			if len(headers) == 0 {
				return fail(ErrBadHeader)
			}
			last.WriteString(" " + strings.Trim(l, " \t"))
		default:
			name, value, ok := strings.Cut(l, ":")
			if !ok {
				return fail(ErrBadHeader)
			}
			if len(headers) == MaxHeaders {
				return fail(ErrHeaderLimit)
			}
			flush()
			headers = append(headers, Header{Name: name})
			last.WriteString(value)
		}
	}
}
