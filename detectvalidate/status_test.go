package detectvalidate

import (
	"context"
	"strings"
	"testing"
)

func TestRawKQLIsRefusedUnlessTheTestsAllowIt(t *testing.T) {
	q := &fakeQ{fn: func(string, Window) (QueryResult, error) { return QueryResult{}, nil }}
	v := newV(q, nil, func(o *Options) { o.AllowRawKQL = false })
	r := v.Validate(context.Background(), Request{Format: FormatKQL, Body: "W3CIISLog | where x", Traffic: tp(t0.Unix(), t0.Unix()+300)})
	if r.Validation != Unvalidated || !strings.Contains(r.Reason, "only sigma") || len(q.calls) != 0 {
		t.Fatalf("raw KQL must fail closed without a query: %+v calls=%d", r, len(q.calls))
	}
}

func TestStatusReportsTheConfigurationWithoutSecrets(t *testing.T) {
	q := &fakeQ{fn: func(string, Window) (QueryResult, error) { return QueryResult{}, nil }}
	st := newV(q, nil, func(o *Options) { o.SampleRows = 3 }).Status()
	if !st.Configured || st.SigmaCompiler || !st.Samples || st.IngestDelaySeconds != 600 {
		t.Fatalf("status = %+v", st)
	}
	if st := NewStandard(nil, nil, Options{}).Status(); st.Configured {
		t.Fatalf("no client must be unconfigured: %+v", st)
	}
}
