package telemetry

import (
	"context"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/mkilijanek/artex/db"
)

// The whole vocabulary of the export: metric names, attribute keys, and the values each key may
// take. A value outside its list is sent as "other", so free text (a hostname, a URL, a key) in
// any field of a usage row cannot leave, and the number of series is bounded.
const (
	metricCalls    = "artex.llm.calls"
	metricTokens   = "artex.llm.tokens"
	metricFailures = "artex.telemetry.export_failures"

	other = "other"
)

var allowed = map[attribute.Key][]string{
	"provider": {"anthropic", "openai", "openai-responses", "ollama"},
	"purpose": {"agent", "transcript_summary", "graph_summary", "side_answer", "side_summary",
		"judge", "detection", "unclassified"},
	"status": {"ok", "error"},
	"reason": {"completed", "error", "cancelled", "consumer_stopped"},
	"usage":  {"reported", "unknown"},
	"type":   {"input", "output", "cache_read", "cache_write"},
}

// attr is the only way this package builds an attribute.
func attr(key attribute.Key, value string) attribute.KeyValue {
	for _, v := range allowed[key] {
		if v == value {
			return key.String(v)
		}
	}
	return key.String(other)
}

// RecordLLM counts one provider invocation. It only adds to in-memory counters: it does no I/O
// and cannot wait for the collector.
//
// A row without any token count is counted with usage="unknown" and adds nothing to the token
// counter, so a provider that reports no usage does not look like one that used zero tokens.
func (e *Exporter) RecordLLM(u db.LLMUsage) {
	ctx := context.Background()
	tokens := []struct {
		kind string
		n    int
	}{{"input", u.InputTokens}, {"output", u.OutputTokens}, {"cache_read", u.CacheRead}, {"cache_write", u.CacheWrite}}
	usage := "unknown"
	for _, t := range tokens {
		if t.n > 0 {
			usage = "reported"
			e.tokens.Add(ctx, int64(t.n), metric.WithAttributes(
				attr("provider", u.Provider), attr("purpose", u.Purpose), attr("type", t.kind)))
		}
	}
	e.calls.Add(ctx, 1, metric.WithAttributes(
		attr("provider", u.Provider), attr("purpose", u.Purpose),
		attr("status", u.Status), attr("reason", u.Reason), attr("usage", usage)))
}
