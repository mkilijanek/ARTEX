package server

import (
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/mkilijanek/artex/sandbox"
	"github.com/mkilijanek/artex/traffic"
)

// Ingest caps: a browser tab can produce a burst of entries, but the ingest
// path is meant for deliberate operator captures, not bulk sync. Bodies are
// truncated server-side as a second line of defense behind the extension's
// own caps.
const (
	maxIngestBatch    = 50
	maxIngestBodySize = 256 << 10 // 256 KiB per body
)

// ingestTaskScope loads the authorised scope of a task (the same rows its
// sandbox egress policy reads). Tests replace it.
var ingestTaskScope = func(s *Server, taskID int64) (domains, cidrs []string, err error) {
	info := taskSandboxRunInfo(s.m.pg, "", strconv.FormatInt(taskID, 10))
	return info.ScopeDomains, info.ScopeCIDRs, info.ScopeErr
}

// ingestTraffic accepts exchanges captured outside the MITM proxy (currently
// the browser extension) into the traffic store, attributed to one task, so
// operator-driven authenticated browsing becomes evidence of that task the
// same way its proxy traffic is.
//
// GHSA-8rf2-rphq-f7j4: a captured tab sends everything it loads. The ingest
// therefore stores nothing while traffic capture is off, requires the task the
// capture is for, keeps only exchanges whose host is in that task's scope,
// never keeps ARTEX's own requests, and redacts credential headers and the
// caller's own token before anything is stored or indexed.
func (s *Server) ingestTraffic(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 503, "traffic store is not available")
		return
	}
	if !s.m.TrafficEnabled() {
		writeErr(w, 409, "traffic capture is off: captured exchanges are not stored")
		return
	}
	var req struct {
		TaskID    int64                      `json:"task_id"`
		Exchanges []traffic.ExternalExchange `json:"exchanges"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<20)).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if req.TaskID <= 0 {
		writeErr(w, 400, "task_id is required: captured traffic is stored for one task and only for hosts in its scope")
		return
	}
	if len(req.Exchanges) == 0 {
		writeErr(w, 400, "empty exchanges")
		return
	}
	if len(req.Exchanges) > maxIngestBatch {
		writeErr(w, 400, "too many exchanges in one batch")
		return
	}
	domains, cidrs, err := ingestTaskScope(s, req.TaskID)
	if err != nil {
		writeErr(w, 409, "the task's scope cannot be read; nothing was stored")
		return
	}
	scope, err := sandbox.NewEgressPolicy(strconv.FormatInt(req.TaskID, 10), domains, cidrs, nil)
	if err != nil {
		writeErr(w, 409, "the task's scope is invalid; nothing was stored")
		return
	}
	var secrets []string
	if scheme, tok, ok := strings.Cut(r.Header.Get("Authorization"), " "); ok && strings.EqualFold(scheme, "Bearer") {
		secrets = append(secrets, strings.TrimSpace(tok))
	}
	// The task's stored credentials are secret values too (#915).
	stored, err := s.m.storedTaskSecrets(req.TaskID)
	if err != nil {
		writeErr(w, 503, "the task's stored credentials cannot be read; nothing was stored")
		return
	}
	secrets = append(secrets, stored...)
	selfHost, selfPort := requestHostPort(r.Host)

	ingested, failed, rejected := 0, 0, 0
	for _, e := range req.Exchanges {
		u, err := url.Parse(e.URL)
		if err != nil || u.Hostname() == "" {
			failed++
			continue
		}
		host := strings.ToLower(u.Hostname())
		if isOwnOrigin(u, selfHost, selfPort) || !scope.HostInScope(host) {
			rejected++
			continue
		}
		e = traffic.RedactExternal(e, secrets...)
		e.RequestBody = truncateBody(e.RequestBody)
		e.ResponseBody = truncateBody(e.ResponseBody)
		if err := tr.RecordExternalForTask(e, req.TaskID); err != nil {
			failed++
			continue
		}
		ingested++
	}
	writeJSON(w, 200, map[string]any{"ingested": ingested, "failed": failed, "rejected": rejected})
}

// requestHostPort splits the Host header ARTEX was reached by into its
// lowercased name and port ("" when the header names none).
func requestHostPort(hostport string) (host, port string) {
	hostport = strings.TrimSpace(hostport)
	if h, p, err := net.SplitHostPort(hostport); err == nil {
		return strings.ToLower(strings.Trim(h, "[]")), p
	}
	return strings.ToLower(strings.Trim(hostport, "[]")), ""
}

// isOwnOrigin reports whether u is addressed to ARTEX itself: same host name
// and, when ARTEX was reached on an explicit port, the same port.
func isOwnOrigin(u *url.URL, selfHost, selfPort string) bool {
	if selfHost == "" || strings.ToLower(u.Hostname()) != selfHost {
		return false
	}
	if selfPort == "" {
		return true
	}
	port := u.Port()
	if port == "" {
		switch strings.ToLower(u.Scheme) {
		case "https", "wss":
			port = "443"
		default:
			port = "80"
		}
	}
	return port == selfPort
}

func truncateBody(s string) string {
	if len(s) <= maxIngestBodySize {
		return s
	}
	return s[:maxIngestBodySize] + "\n... [truncated by ingest]"
}
