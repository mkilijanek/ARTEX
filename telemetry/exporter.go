package telemetry

import (
	"context"
	"errors"
	"log"
	"net"
	"net/http"
	"net/netip"
	"sync/atomic"
	"syscall"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	"go.opentelemetry.io/otel/metric"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/exemplar"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"go.opentelemetry.io/otel/sdk/resource"
)

const (
	exportInterval = 30 * time.Second
	exportTimeout  = 5 * time.Second
	// maxSeries bounds the attribute sets kept per metric. The closed value lists already do;
	// this holds if a list grows carelessly.
	maxSeries = 1000
)

// Exporter counts events in memory and sends the totals to the collector periodically. The
// totals are cumulative, so a failed export is made up for by the next one that succeeds.
type Exporter struct {
	provider *sdkmetric.MeterProvider
	calls    metric.Int64Counter
	tokens   metric.Int64Counter
	failures atomic.Int64
}

// Start creates the exporter, or returns nil when cfg is off. It does not contact the collector:
// one that is down shows up as failed exports, never as a failed start.
func Start(cfg Config) (*Exporter, error) { return start(cfg, exportInterval) }

func start(cfg Config, interval time.Duration) (*Exporter, error) {
	if !cfg.Enabled() {
		return nil, nil
	}
	// Every option the SDK would otherwise take from an OTEL_* variable is set here.
	otlp, err := otlpmetrichttp.New(context.Background(),
		otlpmetrichttp.WithEndpointURL(cfg.metricsURL),
		otlpmetrichttp.WithHeaders(map[string]string{}),
		otlpmetrichttp.WithCompression(otlpmetrichttp.NoCompression),
		otlpmetrichttp.WithRetry(otlpmetrichttp.RetryConfig{Enabled: false}),
		otlpmetrichttp.WithHTTPClient(httpClient()),
	)
	if err != nil {
		return nil, errors.New("the OTLP exporter could not be created")
	}
	e := &Exporter{}
	e.provider = sdkmetric.NewMeterProvider(
		sdkmetric.WithReader(sdkmetric.NewPeriodicReader(&guarded{Exporter: otlp, failures: &e.failures},
			sdkmetric.WithInterval(interval), sdkmetric.WithTimeout(exportTimeout))),
		sdkmetric.WithExemplarFilter(exemplar.AlwaysOffFilter),
		sdkmetric.WithCardinalityLimit(maxSeries),
	)
	m := e.provider.Meter("artex")
	var errs [3]error
	e.calls, errs[0] = m.Int64Counter(metricCalls, metric.WithDescription("LLM provider invocations"))
	e.tokens, errs[1] = m.Int64Counter(metricTokens, metric.WithDescription("Tokens the providers reported"))
	_, errs[2] = m.Int64ObservableCounter(metricFailures, metric.WithDescription("Exports the collector did not accept"),
		metric.WithInt64Callback(func(_ context.Context, o metric.Int64Observer) error {
			o.Observe(e.failures.Load())
			return nil
		}))
	if err := errors.Join(errs[:]...); err != nil {
		_ = e.provider.Shutdown(context.Background())
		return nil, err
	}
	return e, nil
}

// Failures is the number of exports the collector did not accept.
func (e *Exporter) Failures() int64 { return e.failures.Load() }

// Shutdown sends the last totals and stops. It returns by ctx's deadline.
func (e *Exporter) Shutdown(ctx context.Context) error { return e.provider.Shutdown(ctx) }

// httpClient reaches the collector directly: no environment proxy, no redirect, and only at an
// address selfHosted accepts. The address is checked after DNS resolution, for every connection.
func httpClient() *http.Client {
	d := &net.Dialer{Timeout: exportTimeout, Control: controlDial}
	return &http.Client{
		Timeout: exportTimeout,
		Transport: &http.Transport{
			Proxy:               nil,
			DialContext:         d.DialContext,
			TLSHandshakeTimeout: exportTimeout,
			MaxIdleConns:        1,
			IdleConnTimeout:     2 * exportInterval,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func controlDial(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil || !selfHosted(ap.Addr()) {
		return errNotSelfHosted
	}
	return nil
}

// guarded is the last step before the wire. It replaces the resource, which the SDK fills from
// OTEL_RESOURCE_ATTRIBUTES and OTEL_SERVICE_NAME, and it counts failures instead of returning
// them: the SDK would log the error text, which can hold the collector's response.
type guarded struct {
	sdkmetric.Exporter
	failures *atomic.Int64
	failing  atomic.Bool
}

var fixedResource = resource.NewSchemaless(attribute.String("service.name", "artex"))

func (g *guarded) Export(ctx context.Context, rm *metricdata.ResourceMetrics) error {
	out := *rm
	out.Resource = fixedResource
	if err := g.Exporter.Export(ctx, &out); err != nil {
		g.failures.Add(1)
		if !g.failing.Swap(true) {
			log.Printf("[telemetry] the collector did not accept an export (%T); further failures are counted, not logged", err)
		}
		return nil
	}
	if g.failing.Swap(false) {
		log.Printf("[telemetry] exports are accepted again (%d failed so far)", g.failures.Load())
	}
	return nil
}
