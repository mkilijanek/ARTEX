package diskguard

import (
	"errors"
	"strings"
	"testing"
)

func fake(m map[string][2]uint64) StatFunc {
	return func(p string) (uint64, uint64, error) {
		v, ok := m[p]
		if !ok {
			return 0, 0, errors.New("boom")
		}
		return v[0], v[1], nil
	}
}

const G = uint64(1) << 30

func TestCheckLevels(t *testing.T) {
	th := DefaultThresholds()
	cases := []struct {
		name        string
		total, free uint64
		want        State
	}{
		{"plenty", 1000 * G, 500 * G, OK},
		{"warn pct", 1000 * G, 80 * G, Warn},
		{"warn abs", 20 * G, 4 * G, Warn},
		{"refuse pct", 1000 * G, 40 * G, Critical},
		{"refuse abs", 100 * G, G, Critical},
	}
	for _, c := range cases {
		r := Check(fake(map[string][2]uint64{"/": {c.total, c.free}}), []string{"/"}, th)
		if r.State != c.want {
			t.Errorf("%s: got %s want %s", c.name, r.State, c.want)
		}
	}
}

func TestWorstPathWinsAndFailOpen(t *testing.T) {
	s := fake(map[string][2]uint64{"/": {1000 * G, 900 * G}, "/data": {100 * G, G}})
	r := Check(s, []string{"/", "/data", "/missing"}, DefaultThresholds())
	if r.State != Critical || len(r.Paths) != 2 {
		t.Fatalf("got %+v", r)
	}
	r = Check(fake(nil), []string{"/", "/data"}, DefaultThresholds())
	if r.State != OK || len(r.Paths) != 0 {
		t.Fatalf("probe error must fail open: %+v", r)
	}
	if msg := Gate(fake(nil), []string{"/"}, DefaultThresholds(), "bbot"); msg != "" {
		t.Fatalf("gate blocked on probe error: %s", msg)
	}
}

func TestGate(t *testing.T) {
	s := fake(map[string][2]uint64{"/": {100 * G, G}})
	msg := Gate(s, []string{"/"}, DefaultThresholds(), "bbot")
	if !strings.Contains(msg, "refusing to start bbot") {
		t.Fatalf("msg=%q", msg)
	}
	s = fake(map[string][2]uint64{"/": {100 * G, 8 * G}})
	if msg := Gate(s, []string{"/"}, DefaultThresholds(), "bbot"); msg != "" {
		t.Fatalf("warn must not refuse: %q", msg)
	}
}

func TestThresholdsFromEnv(t *testing.T) {
	t.Setenv(EnvRefuseFreeGiB, "7")
	t.Setenv(EnvWarnPct, "garbage")
	th := ThresholdsFromEnv()
	if th.RefuseFreeGiB != 7 || th.WarnPct != 10 {
		t.Fatalf("%+v", th)
	}
	t.Setenv(EnvWorkspaceRoot, "/ws")
	if p := Paths(); p[1] != "/ws" {
		t.Fatalf("%v", p)
	}
}
