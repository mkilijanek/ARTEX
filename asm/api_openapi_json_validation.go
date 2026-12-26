package asm

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"unicode/utf8"
)

// OfflineAPIJSONLimits bounds structural parsing independently of network
// admission. The decoded document is untrusted and must not be persisted or
// exported directly: a separate normalization step must select safe metadata.
type OfflineAPIJSONLimits struct {
	MaxBytes int
	MaxDepth int
	MaxNodes int
}

// DecodeOfflineAPIJSON is the strict bounded decoder for the other offline
// format parsers (asm/postman, #578), so that duplicate keys, trailing data and
// the size, depth and node limits are decided in one place.
func DecodeOfflineAPIJSON(data []byte, limits OfflineAPIJSONLimits) (map[string]any, error) {
	return decodeOfflineAPIJSON(data, limits)
}

// decodeOfflineAPIJSON rejects duplicate object keys before they can be
// overwritten by encoding/json. Errors deliberately omit untrusted values.
func decodeOfflineAPIJSON(data []byte, limits OfflineAPIJSONLimits) (map[string]any, error) {
	if limits.MaxBytes <= 0 || limits.MaxBytes > 16<<20 ||
		limits.MaxDepth <= 0 || limits.MaxDepth > 128 ||
		limits.MaxNodes <= 0 || limits.MaxNodes > 1000000 {
		return nil, errors.New("invalid offline API JSON limits")
	}
	if len(data) > limits.MaxBytes || !utf8.Valid(data) {
		return nil, errors.New("invalid or oversized offline API JSON")
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	nodes := 0
	var read func(int) (any, error)
	read = func(depth int) (any, error) {
		nodes++
		if depth > limits.MaxDepth || nodes > limits.MaxNodes {
			return nil, errors.New("offline API JSON structure exceeds limits")
		}
		t, err := d.Token()
		if err != nil {
			return nil, errors.New("invalid offline API JSON token")
		}
		switch t {
		case json.Delim('{'):
			m := make(map[string]any)
			for d.More() {
				k, err := d.Token()
				key, ok := k.(string)
				if err != nil || !ok {
					return nil, errors.New("invalid offline API JSON object key")
				}
				if _, exists := m[key]; exists {
					return nil, errors.New("duplicate offline API JSON object key")
				}
				value, err := read(depth + 1)
				if err != nil {
					return nil, err
				}
				m[key] = value
			}
			end, err := d.Token()
			if err != nil || end != json.Delim('}') {
				return nil, errors.New("invalid offline API JSON object")
			}
			return m, nil
		case json.Delim('['):
			a := make([]any, 0)
			for d.More() {
				value, err := read(depth + 1)
				if err != nil {
					return nil, err
				}
				a = append(a, value)
			}
			end, err := d.Token()
			if err != nil || end != json.Delim(']') {
				return nil, errors.New("invalid offline API JSON array")
			}
			return a, nil
		case json.Delim('}'), json.Delim(']'):
			return nil, errors.New("unexpected offline API JSON delimiter")
		default:
			return t, nil
		}
	}
	root, err := read(1)
	if err != nil {
		return nil, err
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, errors.New("trailing offline API JSON data")
	}
	doc, ok := root.(map[string]any)
	if !ok {
		return nil, errors.New("offline API JSON root must be an object")
	}
	return doc, nil
}
