package asm

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// Hard ceilings enforced in code (ADR 0018 section 4.5: "hard ceilings in code
// that config cannot exceed"). The ADR names the mechanism but gives no
// numbers; these values are this package's own choice, picked as a small
// multiple of the ADR's example config. Raising one is a code change.
const (
	MaxRPSPerHost     = 10.0
	MaxRPSGlobal      = 100.0
	MaxConnsPerHost   = 4
	MaxWordlist       = 1000
	MaxTopPorts       = 1000 // the issue's template uses the top 1000
	MaxToolCalls      = 20000
	MaxTokens         = 10_000_000
	MaxConsecutive5xx = 10
	MinLatencyFactor  = 2.0
	MaxLatencyFactor  = 20.0
	MaxWAFBlockCount  = 10
	MaxUserAgentLen   = 256
	maxWAFStatuses    = 16
)

// StopConditions are the per-host circuit breaker settings (ADR 4.5).
type StopConditions struct {
	Consecutive5xx   int     `json:"consecutive_5xx"`
	LatencyFactor    float64 `json:"latency_factor"`
	WAFBlockStatuses []int   `json:"waf_block_statuses"`
	WAFBlockCount    int     `json:"waf_block_count"`
}

// Limits is asm_schedules.limits (ADR 4.5). Zero numeric fields take the ADR's
// example value; UserAgent has no default and is required.
type Limits struct {
	RPSPerHost      float64        `json:"rps_per_host"`
	RPSGlobal       float64        `json:"rps_global"`
	MaxConnsPerHost int            `json:"max_conns_per_host"`
	UserAgent       string         `json:"user_agent"`
	WordlistMax     int            `json:"wordlist_max"`
	TopPorts        int            `json:"top_ports"`
	RunMaxToolCalls int            `json:"run_max_tool_calls"`
	RunMaxTokens    int            `json:"run_max_tokens"`
	Stop            StopConditions `json:"stop"`
}

// DefaultLimits returns the ADR's example configuration with the given user
// agent (which the caller must still supply and which is validated).
func DefaultLimits(userAgent string) Limits {
	return Limits{
		RPSPerHost:      2,
		RPSGlobal:       20,
		MaxConnsPerHost: 2,
		UserAgent:       userAgent,
		WordlistMax:     200,
		TopPorts:        1000,
		RunMaxToolCalls: 3000,
		RunMaxTokens:    2_000_000,
		Stop: StopConditions{
			Consecutive5xx:   3,
			LatencyFactor:    5,
			WAFBlockStatuses: []int{403, 429},
			WAFBlockCount:    3,
		},
	}
}

// ParseLimits decodes limits JSON strictly (unknown fields are an error),
// fills omitted numeric fields with the defaults, and validates against the
// hard ceilings.
func ParseLimits(data []byte) (Limits, error) {
	var in Limits
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return Limits{}, fmt.Errorf("limits: %w", err)
	}
	if dec.More() {
		return Limits{}, errors.New("limits: trailing data after JSON object")
	}
	out := in.withDefaults()
	if err := out.Validate(); err != nil {
		return Limits{}, err
	}
	return out, nil
}

func (l Limits) withDefaults() Limits {
	d := DefaultLimits(l.UserAgent)
	if l.RPSPerHost == 0 {
		l.RPSPerHost = d.RPSPerHost
	}
	if l.RPSGlobal == 0 {
		l.RPSGlobal = d.RPSGlobal
	}
	if l.MaxConnsPerHost == 0 {
		l.MaxConnsPerHost = d.MaxConnsPerHost
	}
	if l.WordlistMax == 0 {
		l.WordlistMax = d.WordlistMax
	}
	if l.TopPorts == 0 {
		l.TopPorts = d.TopPorts
	}
	if l.RunMaxToolCalls == 0 {
		l.RunMaxToolCalls = d.RunMaxToolCalls
	}
	if l.RunMaxTokens == 0 {
		l.RunMaxTokens = d.RunMaxTokens
	}
	if l.Stop.Consecutive5xx == 0 {
		l.Stop.Consecutive5xx = d.Stop.Consecutive5xx
	}
	if l.Stop.LatencyFactor == 0 {
		l.Stop.LatencyFactor = d.Stop.LatencyFactor
	}
	if len(l.Stop.WAFBlockStatuses) == 0 {
		l.Stop.WAFBlockStatuses = d.Stop.WAFBlockStatuses
	}
	if l.Stop.WAFBlockCount == 0 {
		l.Stop.WAFBlockCount = d.Stop.WAFBlockCount
	}
	return l
}

// Validate checks every field against the hard ceilings and returns all
// problems joined. A zero value is invalid here (defaults are applied by
// ParseLimits, not by Validate).
func (l Limits) Validate() error {
	var errs []error
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf("limits: "+format, a...)) }

	if !(l.RPSPerHost > 0 && l.RPSPerHost <= MaxRPSPerHost) {
		add("rps_per_host %v must be in (0, %v]", l.RPSPerHost, MaxRPSPerHost)
	}
	if !(l.RPSGlobal > 0 && l.RPSGlobal <= MaxRPSGlobal) {
		add("rps_global %v must be in (0, %v]", l.RPSGlobal, MaxRPSGlobal)
	}
	if l.RPSPerHost > l.RPSGlobal {
		add("rps_per_host %v exceeds rps_global %v", l.RPSPerHost, l.RPSGlobal)
	}
	if l.MaxConnsPerHost < 1 || l.MaxConnsPerHost > MaxConnsPerHost {
		add("max_conns_per_host %d must be in [1, %d]", l.MaxConnsPerHost, MaxConnsPerHost)
	}
	if l.WordlistMax < 0 || l.WordlistMax > MaxWordlist {
		add("wordlist_max %d must be in [0, %d]", l.WordlistMax, MaxWordlist)
	}
	if l.TopPorts < 1 || l.TopPorts > MaxTopPorts {
		add("top_ports %d must be in [1, %d]", l.TopPorts, MaxTopPorts)
	}
	if l.RunMaxToolCalls < 1 || l.RunMaxToolCalls > MaxToolCalls {
		add("run_max_tool_calls %d must be in [1, %d]", l.RunMaxToolCalls, MaxToolCalls)
	}
	if l.RunMaxTokens < 1 || l.RunMaxTokens > MaxTokens {
		add("run_max_tokens %d must be in [1, %d]", l.RunMaxTokens, MaxTokens)
	}
	if err := ValidateUserAgent(l.UserAgent); err != nil {
		errs = append(errs, err)
	}
	if err := l.Stop.Validate(); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// Validate checks the stop conditions against the ceilings.
func (s StopConditions) Validate() error {
	var errs []error
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf("limits.stop: "+format, a...)) }
	if s.Consecutive5xx < 1 || s.Consecutive5xx > MaxConsecutive5xx {
		add("consecutive_5xx %d must be in [1, %d]", s.Consecutive5xx, MaxConsecutive5xx)
	}
	if !(s.LatencyFactor >= MinLatencyFactor && s.LatencyFactor <= MaxLatencyFactor) {
		add("latency_factor %v must be in [%v, %v]", s.LatencyFactor, MinLatencyFactor, MaxLatencyFactor)
	}
	if s.WAFBlockCount < 1 || s.WAFBlockCount > MaxWAFBlockCount {
		add("waf_block_count %d must be in [1, %d]", s.WAFBlockCount, MaxWAFBlockCount)
	}
	if len(s.WAFBlockStatuses) == 0 || len(s.WAFBlockStatuses) > maxWAFStatuses {
		add("waf_block_statuses must have 1..%d entries", maxWAFStatuses)
	}
	for _, c := range s.WAFBlockStatuses {
		if c < 100 || c > 599 {
			add("waf_block_statuses entry %d is not an HTTP status", c)
		}
	}
	return errors.Join(errs...)
}

// ValidateUserAgent enforces the ADR rule "non-empty and contains a contact".
// The ADR does not define "contact"; this implementation accepts a user agent
// that contains an "@" or an http(s):// URL, is printable ASCII only (no
// CR/LF, so it cannot split a header) and is at most MaxUserAgentLen bytes.
func ValidateUserAgent(ua string) error {
	if strings.TrimSpace(ua) == "" {
		return errors.New("limits: user_agent is required")
	}
	if len(ua) > MaxUserAgentLen {
		return fmt.Errorf("limits: user_agent longer than %d bytes", MaxUserAgentLen)
	}
	for i := 0; i < len(ua); i++ {
		if ua[i] < 0x20 || ua[i] > 0x7e {
			return errors.New("limits: user_agent must be printable ASCII")
		}
	}
	lower := strings.ToLower(ua)
	if !strings.Contains(ua, "@") && !strings.Contains(lower, "http://") && !strings.Contains(lower, "https://") {
		return errors.New("limits: user_agent must contain a contact (an e-mail address or an http(s) URL)")
	}
	return nil
}
