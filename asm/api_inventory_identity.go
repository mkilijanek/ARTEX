package asm

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"mime"
	"strings"
	"unicode"
	"unicode/utf8"
)

// APIInventoryKeyVersion is separate from finding fingerprints. Changing it
// requires an explicit migration/alias policy; existing finding IDs are untouched.
const APIInventoryKeyVersion = "api-inventory/v1"

const (
	APIDeclaredTemplate = "declared_template"
	APIObservedSafePath = "observed_safe_path"
	APIUnknownMethod    = "unknown"
)

// APIOperationIdentity is already reviewed, sanitized metadata, not a raw URI
// or an authorization decision. The caller must bind the opaque service ID to
// the authenticated schedule and validate source/evidence and redaction before
// calling this package. Unresolved or sensitive concrete paths are not keyed.
type APIOperationIdentity struct {
	ScheduleID int64
	ServiceID  string
	Method     string
	Kind       string
	SafePath   string
}

// APIPathSegment preserves JSON member names separately from array item
// schema paths: a real property named "*" or "0" is not a wildcard.
type APIPathSegment struct {
	Kind string // property or array_item
	Name string // empty for array_item; an empty property name is valid
}

type APIParameterIdentity struct {
	ScheduleID  int64
	OperationID string
	Direction   string // request or response
	Location    string // path, query, header, cookie or body
	Name        string // non-body parameter name
	MediaType   string // body only
	BodyPath    []APIPathSegment
}

func apiSafeText(s string, max int) bool {
	if len(s) > max || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029' {
			return false
		}
	}
	return true
}

func apiToken(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
			c >= '0' && c <= '9' || strings.ContainsRune("!#$%&'*+-.^_`|~", c)) {
			return false
		}
	}
	return true
}

func apiOpaqueID(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
			c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func apiHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

// apiSafePath validates representation only; it cannot detect all secrets.
// Never call it on unreviewed traffic. Preserve case, slash and percent spelling.
func apiSafePath(s string) bool {
	if !apiSafeText(s, 2048) || !strings.HasPrefix(s, "/") ||
		strings.HasPrefix(s, "//") || strings.ContainsAny(s, "?#\\ \t") {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] == '%' {
			if i+2 >= len(s) || !apiHex(s[i+1]) || !apiHex(s[i+2]) {
				return false
			}
			i += 2
		}
	}
	return true
}

func apiKey(parts ...any) (string, error) {
	data, err := json.Marshal(parts)
	if err != nil {
		return "", errors.New("invalid API identity")
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

// APIOperationKey hashes only pre-sanitized metadata and a trusted scope ID.
// It does not normalize away case, trailing slash or reserved encodings.
func APIOperationKey(v APIOperationIdentity) (string, error) {
	if v.ScheduleID <= 0 || !apiOpaqueID(v.ServiceID) || !apiSafePath(v.SafePath) {
		return "", errors.New("invalid API operation identity")
	}
	if v.Kind != APIDeclaredTemplate && v.Kind != APIObservedSafePath {
		return "", errors.New("unresolved or unsupported API identity kind")
	}
	method := strings.ToUpper(v.Method)
	if v.Method == APIUnknownMethod {
		method = APIUnknownMethod
	} else if len(method) > 32 || !apiToken(v.Method) || v.Method != method {
		// HTTP methods are case-sensitive. Require canonical known method input;
		// never silently merge noncanonical observed methods into a known method.
		return "", errors.New("invalid API method")
	}
	return apiKey(APIInventoryKeyVersion, "operation", v.ScheduleID, v.ServiceID, method, v.Kind, v.SafePath)
}

// APIParameterKey separates direction/location/media type and typed body path.
// Authorization and the operation-to-schedule relationship must be verified
// by the caller; a digest by itself is not evidence or access authority.
func APIParameterKey(v APIParameterIdentity) (string, error) {
	if v.ScheduleID <= 0 || len(v.OperationID) != 64 {
		return "", errors.New("invalid API parameter parent")
	}
	if b, err := hex.DecodeString(v.OperationID); err != nil || len(b) != sha256.Size ||
		v.OperationID != strings.ToLower(v.OperationID) {
		return "", errors.New("invalid API parameter parent")
	}
	if v.Direction != "request" && v.Direction != "response" {
		return "", errors.New("invalid API parameter direction")
	}
	name, media := v.Name, ""
	path := []APIPathSegment{}
	switch v.Location {
	case "path", "query", "header", "cookie":
		if name == "" || !apiSafeText(name, 256) || v.MediaType != "" || len(v.BodyPath) != 0 {
			return "", errors.New("invalid API parameter name or location")
		}
		if v.Location == "header" {
			if !apiToken(name) {
				return "", errors.New("invalid API header name")
			}
			name = strings.ToLower(name)
		}
	case "body":
		if name != "" || !apiSafeText(v.MediaType, 256) || len(v.BodyPath) > 64 {
			return "", errors.New("invalid API body identity")
		}
		mt, params, err := mime.ParseMediaType(v.MediaType)
		if err != nil || len(params) != 0 || strings.Count(mt, "/") != 1 || strings.Contains(mt, "*") {
			return "", errors.New("invalid API body media type")
		}
		media = mt
		for _, seg := range v.BodyPath {
			if !apiSafeText(seg.Name, 256) ||
				(seg.Kind != "property" && seg.Kind != "array_item") ||
				(seg.Kind == "array_item" && seg.Name != "") {
				return "", errors.New("invalid API body path")
			}
			path = append(path, seg)
		}
		encoded, err := json.Marshal(path)
		if err != nil || len(encoded) > 4096 {
			return "", errors.New("API body path exceeds limit")
		}
	default:
		return "", errors.New("invalid API parameter location")
	}
	return apiKey(APIInventoryKeyVersion, "parameter", v.ScheduleID, v.OperationID,
		v.Direction, v.Location, name, media, path)
}
