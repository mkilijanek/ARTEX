package asm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"sort"
	"unicode/utf8"
)

const (
	apiShapeMaxBytes     = 2 << 20
	apiShapeMaxDepth     = 64
	apiShapeMaxNodes     = 50000
	apiShapeMaxFields    = 20000
	apiShapeMaxPathBytes = 4096
)

// APIObservedField contains only the structural types seen in a JSON sample.
// It never records values, requiredness, format, enum or schema completeness.
type APIObservedField struct {
	Path  []APIPathSegment `json:"path"`
	Types []string         `json:"observed_types"`
}

type APIObservedShape struct {
	Fields   []APIObservedField `json:"fields"`
	Redacted bool               `json:"redacted"`
	// Always partial: even a successfully parsed sample is not a full API schema.
	Partial bool `json:"partial"`
}

// APIFieldPolicy must be supplied by trusted server code. It may approve a
// safe field name in context, never a value. A false result suppresses the
// entire subtree. The parser cannot determine whether arbitrary names are PII.
type APIFieldPolicy func(parent []APIPathSegment, name string) bool

type apiShapeParser struct {
	ctx      context.Context
	dec      *json.Decoder
	allow    APIFieldPolicy
	nodes    int
	redacted bool
	fields   map[string]*APIObservedField
}

func apiShapeError() error { return errors.New("invalid or oversized API JSON observation") }

// ExtractAPIObservedJSONShape processes an already authorized, bounded response
// sample offline. The caller owns evidence attribution and data access. No
// values, raw parser errors, request generation or network I/O leave this function.
// Invalid/truncated input returns no usable shape; the caller records partial/failed coverage.
func ExtractAPIObservedJSONShape(ctx context.Context, data []byte, allow APIFieldPolicy) (APIObservedShape, error) {
	if ctx == nil || allow == nil || len(data) == 0 || len(data) > apiShapeMaxBytes || !utf8.Valid(data) {
		return APIObservedShape{}, apiShapeError()
	}
	p := &apiShapeParser{ctx: ctx, dec: json.NewDecoder(bytes.NewReader(data)), allow: allow,
		fields: make(map[string]*APIObservedField)}
	p.dec.UseNumber()
	if err := p.value([]APIPathSegment{}, 0, true); err != nil {
		return APIObservedShape{}, err
	}
	if _, err := p.dec.Token(); err != io.EOF {
		return APIObservedShape{}, apiShapeError()
	}
	keys := make([]string, 0, len(p.fields))
	for k := range p.fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := APIObservedShape{Fields: make([]APIObservedField, 0, len(keys)), Redacted: p.redacted, Partial: true}
	for _, k := range keys {
		f := p.fields[k]
		sort.Strings(f.Types)
		out.Fields = append(out.Fields, *f)
	}
	return out, nil
}

func apiShapePath(parent []APIPathSegment, segment APIPathSegment) []APIPathSegment {
	p := make([]APIPathSegment, len(parent)+1)
	copy(p, parent)
	p[len(parent)] = segment
	return p
}

func (p *apiShapeParser) record(path []APIPathSegment, kind string) error {
	enc, err := json.Marshal(path)
	if err != nil || len(enc) > apiShapeMaxPathBytes {
		return apiShapeError()
	}
	key := string(enc)
	f := p.fields[key]
	if f == nil {
		if len(p.fields) >= apiShapeMaxFields {
			return apiShapeError()
		}
		f = &APIObservedField{Path: append([]APIPathSegment{}, path...)}
		p.fields[key] = f
	}
	for _, t := range f.Types {
		if t == kind {
			return nil
		}
	}
	f.Types = append(f.Types, kind)
	return nil
}

func (p *apiShapeParser) value(path []APIPathSegment, depth int, keep bool) error {
	if err := p.ctx.Err(); err != nil {
		return err
	}
	p.nodes++
	if depth > apiShapeMaxDepth || p.nodes > apiShapeMaxNodes {
		return apiShapeError()
	}
	tok, err := p.dec.Token()
	if err != nil {
		return apiShapeError()
	}
	kind := ""
	switch t := tok.(type) {
	case nil:
		kind = "null"
	case bool:
		kind = "boolean"
	case json.Number:
		kind = "number"
	case string:
		kind = "string"
	case json.Delim:
		switch t {
		case '{':
			kind = "object"
		case '[':
			kind = "array"
		default:
			return apiShapeError()
		}
	default:
		return apiShapeError()
	}
	if keep {
		if err := p.record(path, kind); err != nil {
			return err
		}
	}
	switch kind {
	case "object":
		seen := make(map[string]struct{})
		for p.dec.More() {
			if err := p.ctx.Err(); err != nil {
				return err
			}
			token, err := p.dec.Token()
			name, ok := token.(string)
			if err != nil || !ok {
				return apiShapeError()
			}
			if _, duplicate := seen[name]; duplicate {
				return apiShapeError()
			}
			seen[name] = struct{}{}
			// A policy sees an isolated copy of the safe parent, never raw values.
			approved := keep && apiSafeText(name, 256) && p.allow(append([]APIPathSegment{}, path...), name)
			child := path
			if approved {
				child = apiShapePath(path, APIPathSegment{Kind: "property", Name: name})
			} else if keep {
				p.redacted = true
			}
			if err := p.value(child, depth+1, approved); err != nil {
				return err
			}
		}
		end, err := p.dec.Token()
		if err != nil || end != json.Delim('}') {
			return apiShapeError()
		}
	case "array":
		child := path
		if keep {
			child = apiShapePath(path, APIPathSegment{Kind: "array_item"})
		}
		for p.dec.More() {
			if err := p.value(child, depth+1, keep); err != nil {
				return err
			}
		}
		end, err := p.dec.Token()
		if err != nil || end != json.Delim(']') {
			return apiShapeError()
		}
	}
	return nil
}
