// Package telemetry exports a few operational metrics to an OpenTelemetry collector the
// operator runs. It is off unless ARTEX_OTLP_ENDPOINT names that collector: there is no default
// endpoint, and nothing is created or dialled without one.
//
// Only fixed metric names, fixed attribute keys and attribute values from closed lists leave the
// process (see llm.go). The llm_usage table and the budget ledger stay the authoritative record
// of usage; these counters are a lossy copy for dashboards.
package telemetry

import (
	"errors"
	"net/netip"
	"net/url"
	"strings"
)

// EnvEndpoint names the collector's base URL, for example http://127.0.0.1:4318. The standard
// OTEL_* variables are deliberately not a way to turn the export on, or to redirect it.
const EnvEndpoint = "ARTEX_OTLP_ENDPOINT"

const metricsPath = "/v1/metrics"

// Config is the validated configuration. The zero value means off.
type Config struct {
	metricsURL string
}

// Enabled reports whether the operator named a collector.
func (c Config) Enabled() bool { return c.metricsURL != "" }

// ConfigFromEnv reads EnvEndpoint. No value means off and no error. The errors never repeat the
// value: a malformed one may hold a credential.
func ConfigFromEnv(getenv func(string) string) (Config, error) {
	raw := strings.TrimSpace(getenv(EnvEndpoint))
	if raw == "" {
		return Config{}, nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return Config{}, errors.New(EnvEndpoint + " is not a valid URL")
	}
	switch {
	case u.Scheme != "http" && u.Scheme != "https":
		return Config{}, errors.New(EnvEndpoint + " must be an http or https URL")
	case u.Hostname() == "":
		return Config{}, errors.New(EnvEndpoint + " names no host")
	case u.User != nil:
		return Config{}, errors.New(EnvEndpoint + " must not contain credentials")
	case u.RawQuery != "" || u.ForceQuery || u.Fragment != "":
		return Config{}, errors.New(EnvEndpoint + " must not contain a query or a fragment")
	}
	// A name is checked when it is dialled, on the address it resolves to.
	if ip, err := netip.ParseAddr(u.Hostname()); err == nil && !selfHosted(ip) {
		return Config{}, errNotSelfHosted
	}
	base := strings.TrimSuffix(u.Scheme+"://"+u.Host+u.EscapedPath(), "/")
	return Config{metricsURL: strings.TrimSuffix(base, metricsPath) + metricsPath}, nil
}

var errNotSelfHosted = errors.New(EnvEndpoint + " must be a loopback or private address")

// selfHosted accepts loopback, RFC 1918 and IPv6 unique local addresses. Public addresses are
// refused so the export cannot reach a hosted service, and link-local ones because cloud
// metadata services live there.
func selfHosted(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsLoopback() || ip.IsPrivate()
}
