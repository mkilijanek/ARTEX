package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"

	"github.com/mkilijanek/artex/agent"
)

// What /api/llm/test and /api/llm/models tell the caller about a failed request: a fixed
// summary, never the body of whatever answered (GHSA-7w8h, GHSA-39w9). The full detail stays in
// the server log of the connection test.

const (
	maxModelIDs   = 2000
	maxModelIDLen = 200
)

var llmStatusRe = regexp.MustCompile(`\bstatus (\d{3})\b`)

func llmStatusSummary(code int) string {
	class := "unexpected status"
	switch {
	case code == 400 || code == 422:
		class = "request rejected: check the model name and parameters"
	case code == 401 || code == 403:
		class = "authentication failed: check the API key"
	case code == 404:
		class = "not found: check the base URL, endpoint mode and model"
	case code == 408 || code == 504:
		class = "the endpoint timed out"
	case code == 429:
		class = "rate limited or out of quota"
	case code >= 500 && code <= 599:
		class = "server error at the endpoint"
	case code >= 300 && code <= 399:
		class = "redirect refused: enter the final endpoint URL"
	}
	return fmt.Sprintf("the endpoint answered HTTP %d (%s)", code, class)
}

// safeLLMError maps a provider, transport or policy error to a fixed summary.
func safeLLMError(err error) string {
	if err == nil {
		return ""
	}
	var te *agent.TargetError
	if errors.As(err, &te) {
		return te.Code + ": " + te.Reason
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "the endpoint did not answer in time"
	}
	if errors.Is(err, context.Canceled) {
		return "the request was cancelled"
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return "the endpoint name does not resolve"
	}
	var certErr *tls.CertificateVerificationError
	var unknownAuth x509.UnknownAuthorityError
	var hostErr x509.HostnameError
	var recErr tls.RecordHeaderError
	if errors.As(err, &certErr) || errors.As(err, &unknownAuth) || errors.As(err, &hostErr) || errors.As(err, &recErr) {
		return "TLS handshake with the endpoint failed"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "the endpoint did not answer in time"
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		return "could not connect to the endpoint"
	}
	msg := err.Error()
	if m := llmStatusRe.FindStringSubmatch(msg); m != nil {
		if code, cerr := strconv.Atoi(m[1]); cerr == nil {
			return llmStatusSummary(code)
		}
	}
	if strings.HasPrefix(msg, "the model returned no content") {
		return msg // a fixed text of agent.TestConnection
	}
	if strings.HasPrefix(msg, "llm: ") && strings.Contains(msg, "proxy") {
		return "invalid proxy: use an http://, https:// or socks5:// URL"
	}
	return "the request to the endpoint failed (details in the server log)"
}
