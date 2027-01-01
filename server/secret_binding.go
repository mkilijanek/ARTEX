package server

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"reflect"
	"sort"
	"strings"

	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/db"
)

// A stored secret (MCP header or process env value, ScopeSentry X-API-Key, LLM API key) is bound
// to the destination it was stored for. A save that changes the destination keeps no stored
// secret: the caller re-enters it, or (keyless LLM formats) the stored key is dropped.
// GHSA-7m4q, GHSA-vcmh (#842).

// sameSecretOrigin reports whether two http(s) URLs name the same scheme, host and port. Default ports
// are made explicit and scheme and host compare case-insensitively. An empty, unparsable,
// non-http(s) or user-info carrying URL is never the same origin as a different URL (fail closed).
func sameSecretOrigin(a, b string) bool {
	if strings.TrimSpace(a) == strings.TrimSpace(b) {
		return true // unchanged: nothing moves to a new destination
	}
	oa, okA := urlOrigin(a)
	ob, okB := urlOrigin(b)
	return okA && okB && oa == ob
}

func urlOrigin(raw string) (string, bool) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.User != nil || u.Opaque != "" || u.Host == "" {
		return "", false
	}
	scheme := strings.ToLower(u.Scheme)
	port := u.Port()
	switch scheme {
	case "http":
		if port == "" {
			port = "80"
		}
	case "https":
		if port == "" {
			port = "443"
		}
	default:
		return "", false
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return "", false
	}
	return scheme + "://" + net.JoinHostPort(host, port), true
}

// sameMCPDestination: transport, and for http/sse the URL origin, for stdio the command and args.
func sameMCPDestination(a, b *db.MCPServer) bool {
	ta, tb := strings.TrimSpace(a.Transport), strings.TrimSpace(b.Transport)
	if ta != tb {
		return false
	}
	if ta == "stdio" {
		return strings.TrimSpace(a.Command) == strings.TrimSpace(b.Command) && sameMCPArgs(a.Args, b.Args)
	}
	return sameSecretOrigin(a.URL, b.URL)
}

func sameMCPArgs(a, b json.RawMessage) bool {
	var la, lb []string
	if t := strings.TrimSpace(string(a)); t != "" && t != "null" {
		if json.Unmarshal(a, &la) != nil {
			return false
		}
	}
	if t := strings.TrimSpace(string(b)); t != "" && t != "null" {
		if json.Unmarshal(b, &lb) != nil {
			return false
		}
	}
	if len(la) == 0 && len(lb) == 0 {
		return true
	}
	return reflect.DeepEqual(la, lb)
}

// keptMCPSecrets lists the keys whose non-empty stored value the save request keeps: every stored
// key for an omitted or null env, else the keys sent as null. Names only, never values.
func keptMCPSecrets(requested json.RawMessage, stored *db.MCPServer) []string {
	if stored == nil {
		return nil
	}
	old := jsonStrMap(stored.Env)
	var keep []string
	if t := strings.TrimSpace(string(requested)); t == "" || t == "null" {
		for k := range old {
			keep = append(keep, k)
		}
	} else {
		var req map[string]json.RawMessage
		_ = json.Unmarshal(requested, &req)
		for k, v := range req {
			if strings.TrimSpace(string(v)) == "null" {
				keep = append(keep, k)
			}
		}
	}
	out := keep[:0]
	for _, k := range keep {
		if strings.TrimSpace(old[k]) != "" {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// checkMCPSecretDestination refuses a save that keeps a stored secret while changing the
// destination of the row.
func checkMCPSecretDestination(requested json.RawMessage, stored, next *db.MCPServer) error {
	if stored == nil || sameMCPDestination(stored, next) {
		return nil
	}
	if keys := keptMCPSecrets(requested, stored); len(keys) > 0 {
		return fmt.Errorf("env %s: a stored value is only sent to the destination it was saved for; enter it again when changing the transport, URL host or command", strings.Join(keys, ", "))
	}
	return nil
}

// bindStoredLLMKey resolves an update of an LLM profile that carries no API key against the
// stored row read before the save: on the same endpoint the stored key is written back
// explicitly (so a concurrent change of the row can never pair its key with this endpoint), on a
// different endpoint the stored key is cleared.
func bindStoredLLMKey(next, prev *db.LLMProfile) {
	if prev == nil || strings.TrimSpace(next.APIKey) != "" {
		return
	}
	before := agent.ConfigFromEndpoint(prev.Format, prev.Model, prev.BaseURL, "", prev.Proxy, prev.EndpointMode)
	after := agent.ConfigFromEndpoint(next.Format, next.Model, next.BaseURL, "", next.Proxy, next.EndpointMode)
	if prev.APIKey != "" && agent.SameEndpoint(before, after) {
		next.APIKey = prev.APIKey
		return
	}
	next.APIKey = ""
	next.ClearAPIKey = true
}
