package asm

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"mime"
	"net"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// APIInventoryKeyVersion is separate from finding fingerprints. Changing it
// requires an explicit migration/alias policy; existing finding IDs are untouched.
const APIInventoryKeyVersion = "api-inventory/v2"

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

// APIOriginIdentity describes an approved, already-sanitized logical origin.
// IP observations and evidence provenance belong to separate records. This
// constructor does not authorize requests or infer ownership.
type APIOriginIdentity struct {
	ScheduleID int64
	Scheme     string
	Host       string
	Port       int    // zero means scheme default
	BasePath   string // explicitly known application context, empty means root
	VHost      string // optional separately established virtual host
}

type APIOrigin struct {
	ID         string `json:"id"`
	ScheduleID int64  `json:"schedule_id"`
	Scheme     string `json:"scheme"`
	Host       string `json:"host"`
	Port       int    `json:"port"`
	BasePath   string `json:"base_path"`
	VHost      string `json:"vhost,omitempty"`
	URL        string `json:"url"`
}

func NewAPIOrigin(v APIOriginIdentity) (APIOrigin, error) {
	if v.ScheduleID <= 0 || (v.Scheme != "https" && v.Scheme != "http") {
		return APIOrigin{}, errors.New("invalid API origin")
	}
	host, _, ok := NormalizeHost(v.Host)
	if !ok {
		return APIOrigin{}, errors.New("invalid API origin host")
	}
	port := v.Port
	defaultPort := 443
	if v.Scheme == "http" {
		defaultPort = 80
	}
	if port == 0 {
		port = defaultPort
	}
	if port < 1 || port > 65535 {
		return APIOrigin{}, errors.New("invalid API origin port")
	}
	path := v.BasePath
	if path == "" {
		path = "/"
	}
	if !apiSafePath(path) || strings.ContainsAny(path, "{}") {
		return APIOrigin{}, errors.New("invalid API origin base path")
	}
	vhost := ""
	if v.VHost != "" {
		vhost, _, ok = NormalizeHost(v.VHost)
		if !ok {
			return APIOrigin{}, errors.New("invalid API virtual host")
		}
	}
	id, err := apiKey(APIInventoryKeyVersion, "origin", v.ScheduleID, v.Scheme, host, port, path, vhost)
	if err != nil {
		return APIOrigin{}, err
	}
	authority := host
	if port != defaultPort {
		authority = net.JoinHostPort(host, strconv.Itoa(port))
	} else if strings.Contains(host, ":") {
		authority = "[" + host + "]"
	}
	return APIOrigin{ID: id, ScheduleID: v.ScheduleID, Scheme: v.Scheme, Host: host,
		Port: port, BasePath: path, VHost: vhost, URL: v.Scheme + "://" + authority + path}, nil
}

type APIParameterIdentity struct {
	ScheduleID       int64
	OperationID      string
	Direction        string // request or response
	ResponseSelector string // response only: 100..599, 1XX..5XX, default or unknown
	Location         string // path, query, header, cookie or body
	Name             string // non-body parameter name
	MediaType        string // body only
	BodyPath         []APIPathSegment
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
	selector := v.ResponseSelector
	if v.Direction == "request" {
		if selector != "" {
			return "", errors.New("request parameter cannot have response selector")
		}
	} else {
		if selector == "" {
			selector = "unknown"
		}
		valid := selector == "unknown" || selector == "default"
		if len(selector) == 3 && selector[0] >= '1' && selector[0] <= '5' {
			valid = valid || selector[1:] == "XX" ||
				(selector[1] >= '0' && selector[1] <= '9' && selector[2] >= '0' && selector[2] <= '9')
		}
		if !valid {
			return "", errors.New("invalid API response selector")
		}
		if v.Location != "header" && v.Location != "body" {
			return "", errors.New("invalid API response parameter location")
		}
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
		v.Direction, selector, v.Location, name, media, path)
}

// APIRevisionContentKey is the opaque, deterministic key of one scanner revision: the label names the kind of key, and the
// members are the opaque keys of the operation and parameters (APIOperationKey, APIParameterKey) and short fixed
// tokens. It hashes identity keys only, never an observed value: every member must be a lowercase 64-digit key or a short
// token of [a-z0-9_], anything else is refused. Members are sorted by the caller where order is not meaningful.
func APIRevisionContentKey(label string, members ...string) (string, error) {
	if !apiRevisionMemberRE.MatchString(label) {
		return "", errors.New("invalid API revision key label")
	}
	for _, m := range members {
		if !apiRevisionMemberRE.MatchString(m) {
			return "", errors.New("invalid API revision key member")
		}
	}
	return apiKey(APIInventoryKeyVersion, "revision-content", label, members)
}

var apiRevisionMemberRE = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)

// APIScopeRevision is the opaque revision id of a parsed, validated scope (operator configuration: the authorized
// targets, never an observation). It keys a typed canonical form, not the stored document: only the typed fields of
// Scope (domains, prefixes, ASNs, exclusions, ports, wordlist, sensitive paths) are included, each list sorted, so YAML
// comments, formatting and key order neither reach the key nor change it. A nil scope has no revision.
//
// The approved declared-metadata paths (api_doc_paths, #462) take part as the ordered effective list, but only when it
// differs from DefaultAPIDocPaths: a scope without the key, or with the default list, keeps the revision it had before
// the key existed, so an upgrade does not make every stored revision and work item stale. Any other list, including
// the empty one (disabled) and a reordering of the default, changes the revision.
//
// The seed addresses (seed_ips) take part, sorted, only when there are any, for the same reason.
func APIScopeRevision(sc *Scope) (string, error) {
	if sc == nil {
		return "", errors.New("no scope")
	}
	prefixes := func(in []netip.Prefix) []string {
		out := make([]string, 0, len(in))
		for _, p := range in {
			out = append(out, p.String())
		}
		sort.Strings(out)
		return out
	}
	sorted := func(in []string) []string {
		out := append([]string(nil), in...)
		sort.Strings(out)
		return out
	}
	ips := make([]string, 0, len(sc.Exclusions.IPs))
	for _, a := range sc.Exclusions.IPs {
		ips = append(ips, a.String())
	}
	sort.Strings(ips)
	asns := append([]uint32(nil), sc.OwnedASNs...)
	sort.Slice(asns, func(i, j int) bool { return asns[i] < asns[j] })
	ports := append([]int(nil), sc.CustomPorts...)
	sort.Ints(ports)
	parts := []any{APIInventoryKeyVersion, "scope", sorted(sc.SeedDomains), prefixes(sc.OwnedCIDRs), asns,
		sorted(sc.Exclusions.Domains), prefixes(sc.Exclusions.CIDRs), ips, ports, sorted(sc.Wordlist),
		sorted(sc.SensitivePaths)}
	if !sc.apiDocPathsAreDefault() {
		parts = append(parts, "api_doc_paths", sc.EffectiveAPIDocPaths())
	}
	if len(sc.SeedIPs) > 0 {
		seeds := make([]string, 0, len(sc.SeedIPs))
		for _, a := range sc.SeedIPs {
			seeds = append(seeds, a.String())
		}
		parts = append(parts, "seed_ips", sorted(seeds))
	}
	return apiKey(parts...)
}
