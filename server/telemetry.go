package server

import (
	"context"
	"log"
	"time"

	"github.com/mkilijanek/artex/llmrec"
	"github.com/mkilijanek/artex/telemetry"
)

// telemetryFlush is how long a shutdown may wait for the collector to take the last totals.
const telemetryFlush = 3 * time.Second

// startTelemetry starts the metrics export if ARTEX_OTLP_ENDPOINT asks for it and returns the
// function that ends it. A bad setting is logged and leaves the export off: telemetry never
// keeps the server from starting.
func startTelemetry(getenv func(string) string) (stop func()) {
	off := func() {}
	cfg, err := telemetry.ConfigFromEnv(getenv)
	if err != nil {
		log.Printf("[telemetry] export is off: %v", err)
		return off
	}
	exp, err := telemetry.Start(cfg)
	if err != nil {
		log.Printf("[telemetry] export is off: %v", err)
		return off
	}
	if exp == nil {
		return off
	}
	llmrec.SetMetricsHook(exp.RecordLLM)
	log.Printf("[telemetry] exporting metrics to the collector named by %s", telemetry.EnvEndpoint)
	return func() {
		llmrec.SetMetricsHook(nil)
		ctx, cancel := context.WithTimeout(context.Background(), telemetryFlush)
		defer cancel()
		if err := exp.Shutdown(ctx); err != nil {
			log.Printf("[telemetry] the export did not end cleanly (%T)", err)
		}
	}
}
