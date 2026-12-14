package asm

import (
	"net"
	"slices"
	"strconv"
)

// Deterministic per-endpoint probe plan (issue #390, #246 step 6, ADR 0022 decision 6): the ordered fingerprint steps
// for one endpoint, computed from the endpoint, the port scan result, the scope's sensitive paths and the limits, so
// that what is probed does not depend on the choices of a model. Pure: no network access, no clock, no randomness.
// Execution is not here (F2): every step names an existing ASM tool and its arguments, and runs through that tool's
// gate (scope guard, limiter, breaker, window and token budget).

// Probe step kinds. Each kind except ProbeBudgetExhausted is one call of an existing ASM tool:
// asm_port_scan, asm_service_probe, asm_tls_inspect, asm_http_fingerprint and asm_path_check.
const (
	ProbePortScan = "port_scan" // asm_port_scan; args: host
	ProbeService  = "service"   // asm_service_probe; args: host, port
	ProbeTLS      = "tls"       // asm_tls_inspect; args: host, port
	ProbeHTTP     = "http"      // asm_http_fingerprint; args: host, scheme, port
	ProbePath     = "path"      // asm_path_check; args: host, scheme, port, index (into the scope's sensitive paths)
	// ProbeBudgetExhausted is the marker step that ends a plan cut by the budget. It is not a tool call and has no
	// args. Its value is the ADR 0022 coverage outcome of the same name.
	ProbeBudgetExhausted = "budget_exhausted"
)

// ProbeStep is one step of a probe plan. Endpoint is the canonical "ip:port" of the endpoint (net.JoinHostPort, the
// IP unmapped as in EndpointKey); for a port_scan step, which covers an asset and not one endpoint, it is the asset key.
// Args are the tool's arguments, with the fixed keys listed at the kind constants, encoded as strings.
type ProbeStep struct {
	Kind     string
	Endpoint string
	Args     map[string]string
}

// probeTarget returns the host argument and the canonical "ip:port" of ep, or false when ep is not a valid TCP
// endpoint: an invalid or zoned IP, a port outside 1..65535, a transport other than "tcp", a scheme other than "",
// "http" or "https", or an invalid VHost. Every ASM probe tool is TCP only. The host argument is the endpoint's VHost
// (normalized) when set, else its IP (unmapped).
func probeTarget(ep EndpointIdentity) (host, endpoint string, ok bool) {
	if !ep.IP.IsValid() || ep.IP.Zone() != "" || ep.Port < 1 || ep.Port > 65535 || ep.Transport != "tcp" {
		return "", "", false
	}
	if ep.Scheme != "" && ep.Scheme != "http" && ep.Scheme != "https" {
		return "", "", false
	}
	ip := ep.IP.Unmap()
	host = ip.String()
	if ep.VHost != "" {
		if host, ok = identityHost(ep.VHost); !ok {
			return "", "", false
		}
	}
	return host, net.JoinHostPort(ip.String(), strconv.Itoa(ep.Port)), true
}

// probeBudget cuts steps to lim.RunMaxToolCalls (unset, <= 0, takes the DefaultLimits value; never above
// MaxToolCalls): each step is one tool call, and when the next step would exceed the budget the plan is cut there and
// ends with one ProbeBudgetExhausted marker step (no args), which is not counted. The marker's Endpoint is that of the
// first step cut.
func probeBudget(steps []ProbeStep, lim Limits) []ProbeStep {
	budget := lim.RunMaxToolCalls
	if budget <= 0 {
		budget = DefaultLimits("").RunMaxToolCalls
	}
	budget = min(budget, MaxToolCalls)
	if len(steps) > budget {
		steps = append(steps[:budget], ProbeStep{Kind: ProbeBudgetExhausted, Endpoint: steps[budget].Endpoint})
	}
	return steps
}

// PlanHostScans returns the port_scan steps of a set of endpoints: at most one per distinct AssetKey, however many
// endpoints the asset has (a port scan covers the whole host, so planning it per endpoint would rescan the host once
// per endpoint), sorted by asset key. Endpoint is the asset key. The host argument is, of the valid TCP endpoints of
// the asset (see PlanProbes), the smallest host argument in string order, so the input order never changes it. An
// endpoint that is not a valid TCP endpoint, or whose AssetKey is not a key from AssetKey, is skipped. The plan is
// bounded by lim.RunMaxToolCalls with the same cut and budget_exhausted marker as PlanProbes. endpoints is not
// modified.
func PlanHostScans(endpoints []EndpointIdentity, lim Limits) []ProbeStep {
	hosts := map[string]string{}
	for _, ep := range endpoints {
		host, _, ok := probeTarget(ep)
		if !ok || !isIdentityDigest(ep.AssetKey) {
			continue
		}
		if cur, seen := hosts[ep.AssetKey]; !seen || host < cur {
			hosts[ep.AssetKey] = host
		}
	}
	keys := make([]string, 0, len(hosts))
	for k := range hosts {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	steps := make([]ProbeStep, 0, len(keys))
	for _, k := range keys {
		steps = append(steps, ProbeStep{Kind: ProbePortScan, Endpoint: k, Args: map[string]string{"host": hosts[k]}})
	}
	return probeBudget(steps, lim)
}

// PlanProbes returns the deterministic probe plan of the endpoint ep after the port scan of its host (PlanHostScans,
// once per asset: PlanProbes never plans a port_scan, as the endpoint's port is already known), in this order:
//
//  1. if ep.Port is in openPorts: service on ep.Port;
//  2. if ep.Port is open and ep.Scheme is "https": tls on ep.Port;
//  3. if ep.Port is open and ep.Scheme is "http" or "https": http on ep.Port with that scheme;
//  4. then one path step per entry of sensitivePaths, by index in list order, for the same scheme and port.
//
// The per-port choice is the endpoint's own port only: other open ports are other endpoints with plans of their own.
// The scheme is never guessed from the port number: an endpoint with an empty Scheme gets service only, and no tls,
// http or path step. The host argument is the endpoint's VHost (normalized) when set, else its IP. openPorts is the
// port scan result; its order and duplicates do not matter, values outside 1..65535 are ignored and the slice is not
// modified.
//
// Deviation from the issue's signature: sensitivePaths is an extra trailing parameter. The issue requires path checks
// for "only the scope's SensitivePaths", which PlanProbes(ep, openPorts, lim) cannot see; the caller passes
// Scope.SensitivePaths. Only its length is used (asm_path_check takes an index into the scope's list, never a path).
//
// The plan is bounded by lim.RunMaxToolCalls (see probeBudget): a plan cut by the budget ends with one
// ProbeBudgetExhausted marker step. An endpoint that is not a valid TCP endpoint (invalid or zoned IP, port outside
// 1..65535, transport other than "tcp", scheme other than "", "http" or "https", or an invalid VHost) has an empty
// plan: every ASM probe tool is TCP only.
func PlanProbes(ep EndpointIdentity, openPorts []int, lim Limits, sensitivePaths []string) []ProbeStep {
	host, endpoint, ok := probeTarget(ep)
	if !ok || !slices.Contains(openPorts, ep.Port) {
		return nil
	}
	port := strconv.Itoa(ep.Port)
	steps := []ProbeStep{{Kind: ProbeService, Endpoint: endpoint, Args: map[string]string{"host": host, "port": port}}}
	if ep.Scheme == "https" {
		steps = append(steps, ProbeStep{Kind: ProbeTLS, Endpoint: endpoint, Args: map[string]string{"host": host, "port": port}})
	}
	if ep.Scheme != "" {
		steps = append(steps, ProbeStep{Kind: ProbeHTTP, Endpoint: endpoint, Args: map[string]string{"host": host, "scheme": ep.Scheme, "port": port}})
		for i := range sensitivePaths {
			steps = append(steps, ProbeStep{Kind: ProbePath, Endpoint: endpoint, Args: map[string]string{
				"host": host, "scheme": ep.Scheme, "port": port, "index": strconv.Itoa(i),
			}})
		}
	}
	return probeBudget(steps, lim)
}
