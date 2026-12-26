// Package postman projects an explicitly imported Postman collection (v2.0 or
// v2.1 JSON) onto declared structural metadata (#578): methods, path templates,
// folders and parameter names.
//
// The input is untrusted JSON; the caller has already approved the origin
// mapping. The package performs no I/O, resolves no reference or variable and
// executes nothing. Values are never copied to the result and never part of an
// error: scripts, auth blocks, variables, header, query and form values,
// request bodies, examples, descriptions, request names, credentials in a URL
// and the declared URL itself. Whole parts that were left out (scripts, auth,
// variables, examples, bodies, unusable URLs and names) are counted by fixed
// codes; values and descriptions next to a kept name are simply not read.
//
// Rules:
//   - a declared URL is never an origin or authorized scope. The origin is the
//     caller's mapping; a request is attributed to it only when its literal
//     scheme, host and port are the mapped ones, or when its host is exactly the
//     variable the caller named (Policy.BaseVariable). Any other request is
//     omitted, never attributed to the mapped origin;
//   - paths are relative to the mapped base path, as in the OpenAPI import. A
//     whole ":name" segment becomes "{name}", so an operation has the same
//     identity as the one an OpenAPI document declares. A path with a "{{...}}"
//     expression is omitted: its shape is not known;
//   - a numeric or UUID segment ("/users/42") becomes "{id}" ("{id2}", ...),
//     so requests for different records share one operation. A segment shaped
//     like a credential (a JWT, a vendor key such as "sk-..." or "ghp_...", a
//     long hex digest or a long mixed-case base64url run) is a value: the
//     request is omitted as path_value, whatever the path policy approves;
//   - parameter names are declared facts without a type or requiredness, which a
//     collection does not state. A parameter disabled in Postman is still a
//     declared one;
//   - a limit rejects the document atomically (#314); it never truncates;
//   - coverage is always partial: a collection cannot prove that anything it
//     does not mention is absent.
//
// The name, path and folder policies are best-effort filters: a collection is
// written from concrete requests, so any other value typed into a literal path
// segment ("/users/alice") is only withheld when the policy recognizes it.
package postman

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/mkilijanek/artex/asm"
)

const (
	// Source names the source family for comparable-source reconciliation.
	Source = "offline_postman"
	// ParserVersion must change whenever output semantics change.
	ParserVersion = "offline-postman/1"

	basis = "declared"

	mediaURLEncoded = "application/x-www-form-urlencoded"
	mediaFormData   = "multipart/form-data"
)

// Errors of Parse. Together with those of the JSON decoder and of the origin
// constructor they are fixed texts: none carries document content.
var (
	ErrPolicy  = errors.New("invalid offline Postman policy")
	ErrVersion = errors.New("unsupported Postman collection version")
	ErrItems   = errors.New("missing or invalid Postman collection items")
	ErrLimit   = errors.New("offline Postman collection exceeds limits")
)

// schemas is the closed set of supported info.schema values. They are compared,
// never fetched.
var schemas = map[string]string{
	"https://schema.getpostman.com/json/collection/v2.0.0/collection.json": "2.0",
	"https://schema.getpostman.com/json/collection/v2.1.0/collection.json": "2.1",
	"https://schema.postman.com/json/collection/v2.0.0/collection.json":    "2.0",
	"https://schema.postman.com/json/collection/v2.1.0/collection.json":    "2.1",
}

// Limits bounds one import. A value above the ceiling of DefaultLimits is
// rejected rather than clamped.
type Limits struct {
	JSON           asm.OfflineAPIJSONLimits
	MaxItems       int // folders and requests examined
	MaxFolderDepth int
	MaxOperations  int // distinct operations
	MaxParameters  int // parameters of all operations
}

// DefaultLimits returns the hard ceilings; the JSON, operation and parameter
// ones are those of the OpenAPI import (#314).
func DefaultLimits() Limits {
	return Limits{JSON: asm.DefaultOfflineOpenAPILimits().JSON,
		MaxItems: 5000, MaxFolderDepth: 16, MaxOperations: 2000, MaxParameters: 20000}
}

func (l Limits) valid() bool {
	in := func(v, max int) bool { return v > 0 && v <= max }
	d := DefaultLimits()
	return in(l.JSON.MaxBytes, d.JSON.MaxBytes) && in(l.JSON.MaxDepth, d.JSON.MaxDepth) && in(l.JSON.MaxNodes, d.JSON.MaxNodes) &&
		in(l.MaxItems, d.MaxItems) && in(l.MaxFolderDepth, d.MaxFolderDepth) &&
		in(l.MaxOperations, d.MaxOperations) && in(l.MaxParameters, d.MaxParameters)
}

// Policy is trusted server code. ApprovePath receives a syntactically safe path
// template and ApproveName the parent schema path (nil unless it is a body
// field) and a parameter name, as in asm.OfflineOpenAPIPolicy.
type Policy struct {
	ApprovePath func(path string) bool
	ApproveName func(parent []asm.APIPathSegment, name string) bool
	// ApproveFolder approves a folder name, which is free text. Nil withholds
	// every folder name; the folder structure is kept.
	ApproveFolder func(name string) bool
	// BaseVariable is the name of the one variable ("baseUrl" for
	// "{{baseUrl}}/users") that the caller maps to the origin. Empty omits every
	// request whose host is a variable.
	BaseVariable string
}

// Folder is one folder of the collection. IDs number the folders from 1 in
// document order; 0 is the collection root.
type Folder struct {
	ID     int `json:"id"`
	Parent int `json:"parent"`
	// Name is empty when it was withheld.
	Name     string `json:"name,omitempty"`
	Withheld bool   `json:"withheld,omitempty"`
}

// Parameter is a declared request parameter name.
type Parameter struct {
	ID        string `json:"id"`       // asm.APIParameterKey
	Location  string `json:"location"` // path, query, header or body
	Name      string `json:"name"`     // header names are lower-case; a body name is a form field
	MediaType string `json:"media_type,omitempty"`
}

// Operation is one declared method and path. Requests with the same method and
// path are merged: the parameters and folders are their union.
type Operation struct {
	ID     string `json:"id"`     // asm.APIOperationKey
	Method string `json:"method"` // asm.APIUnknownMethod when the request states none
	Path   string `json:"path"`
	// Status is "complete" when nothing of the requests was left out, else
	// "partial" with the sorted omission codes in Reasons.
	Status     string      `json:"status"`
	Reasons    []string    `json:"reasons"`
	Folders    []int       `json:"folders"`
	Parameters []Parameter `json:"parameters"`
}

// Omission counts what one fixed code left out.
type Omission struct {
	Code  string `json:"code"`
	Count int    `json:"count"`
}

// Coverage states what the result does not contain.
type Coverage struct {
	Partial         bool       `json:"partial"`          // always true
	Redacted        bool       `json:"redacted"`         // the policy withheld a path or a name
	RequestsOmitted int        `json:"requests_omitted"` // requests without an operation
	Omissions       []Omission `json:"omissions"`
}

// Result holds declared facts only.
type Result struct {
	Basis         string        `json:"basis"`
	Source        string        `json:"source"`
	ParserVersion string        `json:"parser_version"`
	Version       string        `json:"version"` // 2.0 or 2.1
	Origin        asm.APIOrigin `json:"origin"`
	Folders       []Folder      `json:"folders"`
	Operations    []Operation   `json:"operations"` // sorted by path and method
	Coverage      Coverage      `json:"coverage"`
}

// CanonicalJSON is deterministic: every collection is ordered at construction.
func (r Result) CanonicalJSON() ([]byte, error) { return json.Marshal(r) }

var (
	variableRE  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]{0,63}$`)
	pathParamRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]{0,63}$`)

	methods = map[string]bool{"DELETE": true, "GET": true, "HEAD": true, "OPTIONS": true,
		"PATCH": true, "POST": true, "PUT": true, "TRACE": true}

	// ignoredHeaders carry credentials or are stated by the body, never parameters.
	ignoredHeaders = map[string]bool{"accept": true, "authorization": true, "content-type": true,
		"cookie": true, "proxy-authorization": true}
)

type operation struct {
	Operation
	params  map[string]Parameter
	folders map[int]bool
	reasons map[string]bool
}

type parser struct {
	ctx       context.Context
	lim       Limits
	pol       Policy
	origin    asm.APIOrigin
	folders   []Folder
	ops       map[string]*operation
	items     int
	params    int
	omitted   int
	redacted  bool
	omissions map[string]int
	reasons   map[string]bool // codes of the request being read, nil outside one
}

func (p *parser) omit(code string) {
	p.omissions[code]++
	if p.reasons != nil {
		p.reasons[code] = true
	}
}

// inert counts the members of m that are never read. An absent or empty one
// (exports write "response": []) is no loss.
func (p *parser) inert(m map[string]any, codes map[string]string) {
	for k, code := range codes {
		switch v := m[k].(type) {
		case nil:
		case []any:
			if len(v) > 0 {
				p.omit(code)
			}
		default:
			p.omit(code)
		}
	}
}

var (
	containerInert = map[string]string{"auth": "auth_ignored", "event": "scripts_ignored", "variable": "variables_ignored"}
	itemInert      = map[string]string{"event": "scripts_ignored", "variable": "variables_ignored", "response": "examples_ignored"}
	requestInert   = map[string]string{"auth": "auth_ignored", "proxy": "proxy_ignored", "certificate": "certificate_ignored"}
)

// Parse projects a collection onto its structural metadata. An unsupported,
// malformed or oversized document is rejected whole, with an error that carries
// no document content.
func Parse(ctx context.Context, data []byte, limits Limits, origin asm.APIOriginIdentity, policy Policy) (Result, error) {
	if ctx == nil || !limits.valid() || policy.ApprovePath == nil || policy.ApproveName == nil ||
		(policy.BaseVariable != "" && !variableRE.MatchString(policy.BaseVariable)) {
		return Result{}, ErrPolicy
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	o, err := asm.NewAPIOrigin(origin)
	if err != nil {
		return Result{}, err
	}
	doc, err := asm.DecodeOfflineAPIJSON(data, limits.JSON)
	if err != nil {
		return Result{}, err
	}
	info, _ := doc["info"].(map[string]any)
	schema, _ := info["schema"].(string)
	version, ok := schemas[strings.TrimSuffix(schema, "#")]
	if !ok {
		return Result{}, ErrVersion
	}
	items, ok := doc["item"].([]any)
	if !ok {
		return Result{}, ErrItems
	}
	p := &parser{ctx: ctx, lim: limits, pol: policy, origin: o, folders: []Folder{},
		ops: map[string]*operation{}, omissions: map[string]int{}}
	p.inert(doc, containerInert)
	if err := p.walk(items, 0, 0); err != nil {
		return Result{}, err
	}
	return Result{Basis: basis, Source: Source, ParserVersion: ParserVersion, Version: version, Origin: o,
		Folders: p.folders, Operations: p.operations(), Coverage: p.coverage()}, nil
}

func (p *parser) walk(items []any, parent, depth int) error {
	for _, raw := range items {
		if err := p.ctx.Err(); err != nil {
			return err
		}
		if p.items++; p.items > p.lim.MaxItems {
			return ErrLimit
		}
		m, ok := raw.(map[string]any)
		if !ok {
			p.omit("item_invalid")
			continue
		}
		sub, isFolder := m["item"]
		req, isRequest := m["request"]
		children, isList := sub.([]any)
		if isFolder == isRequest || (isFolder && !isList) {
			p.omit("item_invalid")
			continue
		}
		if isFolder {
			if depth >= p.lim.MaxFolderDepth {
				return ErrLimit
			}
			p.inert(m, containerInert)
			id := len(p.folders) + 1
			f := Folder{ID: id, Parent: parent}
			f.Name = p.folderName(m["name"])
			f.Withheld = f.Name == ""
			p.folders = append(p.folders, f)
			if err := p.walk(children, id, depth+1); err != nil {
				return err
			}
			continue
		}
		p.reasons = map[string]bool{}
		p.inert(m, itemInert)
		done, err := p.request(req, parent)
		p.reasons = nil
		if err != nil {
			return err
		}
		if !done {
			p.omitted++
		}
	}
	return nil
}

// folderName returns the retained folder name, or "" when it is withheld. The
// text checks (length, control and format characters, markup) are those of a
// declared description.
func (p *parser) folderName(v any) string {
	s, _ := v.(string)
	s = strings.Join(strings.Fields(s), " ")
	switch {
	case p.pol.ApproveFolder == nil:
		p.omit("folder_name_source_policy")
	case len(s) > 256 || strings.Contains(s, "{{") || asm.APIDescriptionVerdict(s, nil) != asm.OfflineOpenAPIDescriptionRetained:
		p.omit("folder_name_invalid")
	case !p.pol.ApproveFolder(s):
		p.redacted = true
		p.omit("folder_name_unapproved")
	default:
		return s
	}
	return ""
}

// request reads one request. It reports false, with the reason counted, when
// the request gives no operation.
func (p *parser) request(raw any, folder int) (bool, error) {
	var rawURL any
	method := asm.APIUnknownMethod
	m, ok := raw.(map[string]any)
	if s, isURL := raw.(string); isURL {
		rawURL = s
		p.omit("method_missing")
	} else if !ok {
		p.omit("request_invalid")
		return false, nil
	} else {
		p.inert(m, requestInert)
		rawURL = m["url"]
		if v, has := m["method"]; !has {
			p.omit("method_missing")
		} else if s, _ := v.(string); methods[s] {
			method = s
		} else {
			p.omit("method_unsupported")
			return false, nil
		}
	}
	u, code := readURL(rawURL)
	if code == "" {
		code = p.attribute(&u)
	}
	if code != "" {
		p.omit(code)
		return false, nil
	}
	path, names, code := template(u.path)
	if code != "" {
		p.omit(code)
		return false, nil
	}
	id, err := asm.APIOperationKey(asm.APIOperationIdentity{ScheduleID: p.origin.ScheduleID, ServiceID: p.origin.ID,
		Method: method, Kind: asm.APIDeclaredTemplate, SafePath: path})
	if err != nil {
		p.omit("path_invalid")
		return false, nil
	}
	if !p.pol.ApprovePath(path) {
		p.redacted = true
		p.omit("path_unapproved")
		return false, nil
	}
	op := p.ops[id]
	if op == nil {
		if len(p.ops) >= p.lim.MaxOperations {
			return false, ErrLimit
		}
		op = &operation{Operation: Operation{ID: id, Method: method, Path: path},
			params: map[string]Parameter{}, folders: map[int]bool{}, reasons: map[string]bool{}}
		p.ops[id] = op
	}
	op.folders[folder] = true
	for _, n := range names {
		p.parameter(op, "path", "", n)
	}
	for _, n := range u.query {
		p.parameter(op, "query", "", n)
	}
	if u.queryInvalid {
		p.omit("query_invalid")
	}
	if h, has := m["header"]; has && h != nil {
		names, valid := keys(h)
		if !valid {
			p.omit("header_invalid")
		}
		for _, n := range names {
			n = strings.ToLower(n)
			if ignoredHeaders[n] {
				p.omit("header_ignored")
				continue
			}
			p.parameter(op, "header", "", n)
		}
	}
	p.body(op, m["body"])
	if p.params > p.lim.MaxParameters {
		return false, ErrLimit
	}
	for code := range p.reasons {
		op.reasons[code] = true
	}
	return true, nil
}

// body keeps the field names of a form body; any other body is content.
func (p *parser) body(op *operation, raw any) {
	if raw == nil {
		return
	}
	m, _ := raw.(map[string]any)
	mode, _ := m["mode"].(string)
	media := map[string]string{"urlencoded": mediaURLEncoded, "formdata": mediaFormData}[mode]
	if media == "" {
		p.omit("body_ignored")
		return
	}
	if disabled, _ := m["disabled"].(bool); disabled {
		p.omit("body_disabled")
		return
	}
	names, valid := keys(m[mode])
	if !valid {
		p.omit("body_invalid")
	}
	for _, n := range names {
		p.parameter(op, "body", media, n)
	}
}

func (p *parser) parameter(op *operation, location, media, name string) {
	if strings.Contains(name, "{{") {
		p.omit("parameter_dynamic")
		return
	}
	ident := asm.APIParameterIdentity{ScheduleID: p.origin.ScheduleID, OperationID: op.ID, Direction: "request", Location: location}
	var parent []asm.APIPathSegment
	if location == "body" {
		ident.MediaType = media
		ident.BodyPath = []asm.APIPathSegment{{Kind: "property", Name: name}}
		parent = []asm.APIPathSegment{}
	} else {
		ident.Name = name
	}
	id, err := asm.APIParameterKey(ident)
	if err != nil || name == "" {
		p.omit("parameter_invalid")
		return
	}
	if !p.pol.ApproveName(parent, name) {
		p.redacted = true
		p.omit("name_unapproved")
		return
	}
	if _, dup := op.params[id]; !dup {
		p.params++
		op.params[id] = Parameter{ID: id, Location: location, Name: name, MediaType: media}
	}
}

// keys returns the "key" members of a Postman key/value list. valid is false
// when the list or an entry of it is malformed (the string form of a header
// list, which mixes names and values, included).
func keys(v any) (names []string, valid bool) {
	list, ok := v.([]any)
	if !ok {
		return nil, false
	}
	valid = true
	for _, e := range list {
		m, _ := e.(map[string]any)
		if k, ok := m["key"].(string); ok {
			names = append(names, k)
		} else {
			valid = false
		}
	}
	return names, valid
}

func (p *parser) operations() []Operation {
	out := make([]Operation, 0, len(p.ops))
	for _, op := range p.ops {
		o := op.Operation
		o.Status, o.Reasons = asm.OfflineOpenAPIComplete, make([]string, 0, len(op.reasons))
		for code := range op.reasons {
			o.Status = asm.OfflineOpenAPIPartial
			o.Reasons = append(o.Reasons, code)
		}
		sort.Strings(o.Reasons)
		o.Folders = make([]int, 0, len(op.folders))
		for f := range op.folders {
			o.Folders = append(o.Folders, f)
		}
		sort.Ints(o.Folders)
		o.Parameters = make([]Parameter, 0, len(op.params))
		for _, q := range op.params {
			o.Parameters = append(o.Parameters, q)
		}
		sort.Slice(o.Parameters, func(i, j int) bool {
			a, b := o.Parameters[i], o.Parameters[j]
			if a.Location != b.Location {
				return a.Location < b.Location
			}
			if a.Name != b.Name {
				return a.Name < b.Name
			}
			return a.MediaType < b.MediaType
		})
		out = append(out, o)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Path != out[j].Path {
			return out[i].Path < out[j].Path
		}
		return out[i].Method < out[j].Method
	})
	return out
}

func (p *parser) coverage() Coverage {
	c := Coverage{Partial: true, Redacted: p.redacted, RequestsOmitted: p.omitted, Omissions: []Omission{}}
	for code, n := range p.omissions {
		c.Omissions = append(c.Omissions, Omission{Code: code, Count: n})
	}
	sort.Slice(c.Omissions, func(i, j int) bool { return c.Omissions[i].Code < c.Omissions[j].Code })
	return c
}

// requestURL is a declared URL cut into its parts. Only the path template and
// the query names can reach the result.
type requestURL struct {
	scheme, host, port, path string
	query                    []string
	queryInvalid             bool
}

// readURL reads the object or the string form of a request URL. It returns an
// omission code when the URL cannot be read. The "raw" member of the object form
// is used only when the object has no parts.
func readURL(v any) (requestURL, string) {
	if s, ok := v.(string); ok {
		return cutURL(s)
	}
	m, ok := v.(map[string]any)
	if !ok {
		return requestURL{}, "url_invalid"
	}
	if m["host"] == nil && m["path"] == nil {
		if s, ok := m["raw"].(string); ok {
			return cutURL(s)
		}
		return requestURL{}, "url_invalid"
	}
	var u requestURL
	var okScheme, okHost, okPort, okPath bool
	u.scheme, okScheme = joined(m["protocol"], "")
	u.scheme = strings.TrimSuffix(u.scheme, "://")
	u.host, okHost = joined(m["host"], ".")
	u.port, okPort = joined(m["port"], "")
	u.path, okPath = joined(m["path"], "/")
	if !okScheme || !okHost || !okPort || !okPath {
		return requestURL{}, "url_invalid"
	}
	if u.path != "" && !strings.HasPrefix(u.path, "/") {
		u.path = "/" + u.path
	}
	if q := m["query"]; q != nil {
		names, valid := keys(q)
		u.query, u.queryInvalid = names, !valid
	}
	return u, ""
}

// joined reads a string or, when sep is not empty, a list of strings or of
// {"value": string} objects.
func joined(v any, sep string) (string, bool) {
	switch t := v.(type) {
	case nil:
		return "", true
	case string:
		return t, true
	case []any:
		if sep == "" {
			return "", false
		}
		parts := make([]string, 0, len(t))
		for _, e := range t {
			if m, ok := e.(map[string]any); ok {
				e = m["value"]
			}
			s, ok := e.(string)
			if !ok {
				return "", false
			}
			parts = append(parts, s)
		}
		return strings.Join(parts, sep), true
	}
	return "", false
}

func cutURL(s string) (requestURL, string) {
	var u requestURL
	s, _, _ = strings.Cut(s, "#")
	s, query, _ := strings.Cut(s, "?")
	if scheme, rest, ok := strings.Cut(s, "://"); ok {
		u.scheme, s = scheme, rest
	}
	authority := s
	if i := strings.IndexByte(s, '/'); i >= 0 {
		authority, u.path = s[:i], s[i:]
	}
	if strings.Contains(authority, "@") {
		return requestURL{}, "url_credentials"
	}
	u.host = authority
	if i := strings.LastIndexByte(authority, ':'); i > strings.LastIndexByte(authority, ']') {
		u.host, u.port = authority[:i], authority[i+1:]
	}
	for _, pair := range strings.Split(query, "&") {
		if pair == "" {
			continue
		}
		// A pair without "=" may as well be a bare value.
		name, _, named := strings.Cut(pair, "=")
		name, err := url.QueryUnescape(name)
		if !named || err != nil {
			u.queryInvalid = true
			continue
		}
		u.query = append(u.query, name)
	}
	return u, ""
}

// attribute decides whether u is a request to the mapped origin and makes its
// path relative to the mapped base path. It returns an omission code when u is
// not, or cannot be known to be, a request to that origin.
func (p *parser) attribute(u *requestURL) string {
	relative := false
	switch {
	case u.host == "":
		return "host_missing"
	case strings.Contains(u.scheme+u.host+u.port, "{{"):
		if p.pol.BaseVariable == "" || u.host != "{{"+p.pol.BaseVariable+"}}" || strings.Contains(u.scheme+u.port, "{{") {
			return "host_dynamic"
		}
		// Alone, the variable stands for the whole mapped base URL; with a
		// scheme, for the host only.
		relative = u.scheme == "" && u.port == ""
		u.host = p.origin.Host
	}
	if !relative {
		if u.scheme == "" {
			return "scheme_missing"
		}
		host, _, ok := asm.NormalizeHost(u.host)
		if !ok {
			return "host_invalid"
		}
		scheme, port := strings.ToLower(u.scheme), u.port
		if port == "" {
			port = map[string]string{"http": "80", "https": "443"}[scheme]
		}
		if scheme != p.origin.Scheme || (host != p.origin.Host && host != p.origin.VHost) || port != strconv.Itoa(p.origin.Port) {
			return "origin_mismatch"
		}
	}
	base := strings.TrimSuffix(p.origin.BasePath, "/")
	if !relative && base != "" {
		rest, ok := strings.CutPrefix(u.path, base)
		if !ok || !strings.HasPrefix(rest, "/") {
			return "base_path_mismatch"
		}
		u.path = rest
	}
	if u.path == "" {
		if base != "" {
			// The base path itself has no relative path.
			return "base_path_mismatch"
		}
		u.path = "/"
	}
	return ""
}

// template converts a declared path to a path template and returns the names of
// its path parameters, or an omission code.
func template(path string) (string, []string, string) {
	if strings.Contains(path, "{{") {
		return "", nil, "path_dynamic"
	}
	segs := strings.Split(path, "/")
	var names []string
	seen := map[string]bool{}
	var ids []int // concrete identifiers, named after the declared parameters
	for i, s := range segs {
		if name, ok := strings.CutPrefix(s, ":"); ok {
			if !pathParamRE.MatchString(name) || seen[name] {
				return "", nil, "path_parameter_invalid"
			}
			seen[name] = true
			names = append(names, name)
			segs[i] = "{" + name + "}"
			continue
		}
		plain, err := url.PathUnescape(s)
		if err != nil || plain == "." || plain == ".." || strings.ContainsAny(plain, "{}") {
			return "", nil, "path_invalid"
		}
		if numericIDRE.MatchString(plain) || uuidRE.MatchString(plain) {
			ids = append(ids, i)
			continue
		}
		if strings.ContainsAny(plain, ";=@&") || credentialSegment(plain) {
			// Matrix parameters, key=value pairs, addresses and credentials are data.
			return "", nil, "path_value"
		}
	}
	for _, i := range ids {
		name := "id"
		for k := 2; seen[name]; k++ {
			name = "id" + strconv.Itoa(k)
		}
		seen[name] = true
		names = append(names, name)
		segs[i] = "{" + name + "}"
	}
	return strings.Join(segs, "/"), names, ""
}

var (
	numericIDRE = regexp.MustCompile(`^[0-9]+$`)
	uuidRE      = regexp.MustCompile(`^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$`)
	// jwtRE is a JSON Web Token: a base64url JSON header, then a dot.
	jwtRE = regexp.MustCompile(`(?:^|[^A-Za-z0-9_-])eyJ[A-Za-z0-9_-]*\.`)
	// keyRE is a vendor key: a known prefix and a token body; the body must
	// also hold a digit, which hyphenated words such as sk-customer-settings lack.
	keyRE = regexp.MustCompile(`^(?:(?:sk|pk|rk)[-_](?:live_|test_|proj-)?|gh[poursa]_|github_pat_|xox[abprse]-|glpat-|AKIA|ASIA|AIza)[A-Za-z0-9_-]{16,}$`)
	hexRE = regexp.MustCompile(`^[0-9A-Fa-f]{32,}$`)
	b64RE = regexp.MustCompile(`^[A-Za-z0-9_-]{20,}$`)
)

// credentialSegment reports a segment holding a secret: a JWT, or a
// base64url run that is a vendor key, a long hex digest, or a long run that
// mixes letter cases with digits the way random tokens do and identifiers do
// not. Runs are checked one by one, so punctuation around a token hides
// nothing. A token split by '.', '-' or '_' into pieces of at least 8
// characters each (aB3dE5gH9j.kL2mN4pQ6r) is checked again as one run; shorter
// pieces are acronyms, versions or extensions (AWS.EC2.DescribeInstances,
// IMG_20240101_123456.jpg) and are not glued together.
func credentialSegment(s string) bool {
	if jwtRE.MatchString(s) {
		return true
	}
	for _, run := range strings.FieldsFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-')
	}) {
		if credentialRun(run) {
			return true
		}
	}
	pieces := strings.FieldsFunc(s, func(r rune) bool { return r == '.' || r == '-' || r == '_' })
	if len(pieces) < 2 {
		return false
	}
	for _, p := range pieces {
		if len(p) < 8 {
			return false
		}
	}
	for _, run := range strings.FieldsFunc(strings.Join(pieces, ""), func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9')
	}) {
		if credentialRun(run) {
			return true
		}
	}
	return false
}

func credentialRun(s string) bool {
	if hexRE.MatchString(s) ||
		keyRE.MatchString(s) && strings.ContainsAny(s, "0123456789") {
		return true
	}
	if !b64RE.MatchString(s) {
		return false
	}
	var lower, upper, digit int
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z':
			lower++
		case r >= 'A' && r <= 'Z':
			upper++
		case r >= '0' && r <= '9':
			digit++
		}
	}
	// A token mixes at least two of the classes. camelCase words carry an
	// upper-case letter every few characters; a random token has about one
	// upper-case letter or digit in two. Fails closed: an upper-case constant
	// with digits (ERROR_CODE_404_NOT_FOUND) is withheld too.
	classes := 0
	for _, n := range []int{lower, upper, digit} {
		if n > 0 {
			classes++
		}
	}
	return classes >= 2 && (upper+digit)*10 >= len(s)*3
}
