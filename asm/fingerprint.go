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
// IP unmapped as in EndpointKey). Args are the tool's arguments, with the fixed keys listed at the kind constants,
// encoded as strings.
type ProbeStep struct {
	Kind     string
	Endpoint string
	Args     map[string]string
}

// PlanProbes returns the deterministic probe plan of the endpoint ep, in this order:
//
//  1. port_scan of the endpoint's host;
//  2. if ep.Port is in openPorts: service on ep.Port;
//  3. if ep.Port is open and ep.Scheme is "https": tls on ep.Port;
//  4. if ep.Port is open and ep.Scheme is "http" or "https": http on ep.Port with that scheme;
//  5. then one path step per entry of sensitivePaths, by index in list order, for the same scheme and port.
//
// The per-port choice is the endpoint's own port only: other open ports are other endpoints with plans of their own.
// The scheme is never guessed from the port number: an endpoint with an empty Scheme gets port_scan and service only,
// and no tls, http or path step. The host argument is the endpoint's VHost (normalized) when set, else its IP.
// openPorts is the port scan result; its order and duplicates do not matter, values outside 1..65535 are ignored and
// the slice is not modified.
//
// Deviation from the issue's signature: sensitivePaths is an extra trailing parameter. The issue requires path checks
// for "only the scope's SensitivePaths", which PlanProbes(ep, openPorts, lim) cannot see; the caller passes
// Scope.SensitivePaths. Only its length is used (asm_path_check takes an index into the scope's list, never a path).
//
// The plan is bounded by lim.RunMaxToolCalls (unset, <= 0, takes the DefaultLimits value; never above MaxToolCalls):
// each step is one tool call, and when the next step would exceed the budget the plan is cut there and ends with one
// ProbeBudgetExhausted marker step, which is not counted. An endpoint that is not a valid TCP endpoint (invalid or
// zoned IP, port outside 1..65535, transport other than "tcp", scheme other than "", "http" or "https", or an invalid
// VHost) has an empty plan: every ASM probe tool is TCP only.
func PlanProbes(ep EndpointIdentity, openPorts []int, lim Limits, sensitivePaths []string) []ProbeStep {
	if !ep.IP.IsValid() || ep.IP.Zone() != "" || ep.Port < 1 || ep.Port > 65535 || ep.Transport != "tcp" {
		return nil
	}
	if ep.Scheme != "" && ep.Scheme != "http" && ep.Scheme != "https" {
		return nil
	}
	ip := ep.IP.Unmap()
	host := ip.String()
	if ep.VHost != "" {
		h, ok := identityHost(ep.VHost)
		if !ok {
			return nil
		}
		host = h
	}
	port := strconv.Itoa(ep.Port)
	endpoint := net.JoinHostPort(ip.String(), port)

	steps := []ProbeStep{{Kind: ProbePortScan, Args: map[string]string{"host": host}}}
	if slices.Contains(openPorts, ep.Port) {
		steps = append(steps, ProbeStep{Kind: ProbeService, Args: map[string]string{"host": host, "port": port}})
		if ep.Scheme == "https" {
			steps = append(steps, ProbeStep{Kind: ProbeTLS, Args: map[string]string{"host": host, "port": port}})
		}
		if ep.Scheme != "" {
			steps = append(steps, ProbeStep{Kind: ProbeHTTP, Args: map[string]string{"host": host, "scheme": ep.Scheme, "port": port}})
			for i := range sensitivePaths {
				steps = append(steps, ProbeStep{Kind: ProbePath, Args: map[string]string{
					"host": host, "scheme": ep.Scheme, "port": port, "index": strconv.Itoa(i),
				}})
			}
		}
	}

	budget := lim.RunMaxToolCalls
	if budget <= 0 {
		budget = DefaultLimits("").RunMaxToolCalls
	}
	budget = min(budget, MaxToolCalls)
	if len(steps) > budget {
		steps = append(steps[:budget], ProbeStep{Kind: ProbeBudgetExhausted})
	}
	for i := range steps {
		steps[i].Endpoint = endpoint
	}
	return steps
}
