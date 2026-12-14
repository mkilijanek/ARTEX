package server

import (
	"context"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/intercept"
)

// #338 (slice S5 of #330): the time-left and port-scan cost hints of asm_get_context and asm_port_scan. The expected
// numbers are worked out by hand from the formulas of design 4.3, not from asmPortScanHint.

// The hint fixture: top 20 ports, custom ports 80 (already a top port), 2222 (a top port past the first 20) and 9999,
// so a scan has 22 ports; 2 requests per second and 2 connections per host.
const asmHintScope = `{"seed_domains":["asm-t.example"],"owned_cidrs":["203.0.113.0/24"],"owned_asns":["AS64500"],"exclusions":{"domains":["secret.asm-t.example"],"ips":["203.0.113.99"]},"custom_ports":[80,2222,9999]}`

func asmHintLimits() asm.Limits {
	return asm.Limits{RPSPerHost: 2, RPSGlobal: 20, MaxConnsPerHost: 2, TopPorts: 20}
}

func TestASMPortScanHintFormulas(t *testing.T) {
	sc := &asm.Scope{CustomPorts: []int{80, 2222, 9999}}
	cases := []struct {
		name                       string
		sc                         *asm.Scope
		l                          asm.Limits
		k                          int
		t                          time.Duration
		ports, workers             int
		responsive, full, filtered int64
	}{
		// ports 22: responsive ceil(22/2)=11, full ceil(22/2)*3=33.
		{"K=0 is full", sc, asmHintLimits(), 0, 3 * time.Second, 22, 2, 11, 33, 33},
		// K=4: the first 4 (80 443 22 21) plus the custom ports 2222 and 9999 (80 is among the first): ceil(6/2)*3=9.
		{"K=4", sc, asmHintLimits(), 4, 3 * time.Second, 22, 2, 11, 33, 9},
		// K=16: 16 + 2 custom: ceil(18/2)*3=27.
		{"K=16", sc, asmHintLimits(), 16, 3 * time.Second, 22, 2, 11, 33, 27},
		// K equal to or above top: no early stop, the filtered estimate is the full one.
		{"K=top", sc, asmHintLimits(), 20, 3 * time.Second, 22, 2, 11, 33, 33},
		{"K>top", sc, asmHintLimits(), 128, 3 * time.Second, 22, 2, 11, 33, 33},
		// A custom port that is a top port after the first K is still probed: 25 is the fifth top port, K=4 gives 4+1.
		{"custom inside top", &asm.Scope{CustomPorts: []int{25}}, asmHintLimits(), 4, 3 * time.Second, 20, 2, 10, 30, 9},
		// No custom ports: K=16 gives ceil(16/2)*3=24.
		{"no custom", &asm.Scope{}, asmHintLimits(), 16, 3 * time.Second, 20, 2, 10, 30, 24},
		// 3 workers, T=1.5 s, 0.5 rps: responsive ceil(22/0.5)=44, full ceil(22/3)*1.5=12, K=16 ceil(18/3)*1.5=9.
		{"3 workers fractional T", sc, asm.Limits{RPSPerHost: 0.5, RPSGlobal: 20, MaxConnsPerHost: 3, TopPorts: 20}, 16, 1500 * time.Millisecond, 22, 3, 44, 12, 9},
		// max_conns_per_host 0 counts as one worker: full 22*1=22, K=16 18*1=18.
		{"zero conns is one worker", sc, asm.Limits{RPSPerHost: 2, RPSGlobal: 20, TopPorts: 20}, 16, time.Second, 22, 1, 11, 22, 18},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := asmPortScanHint(c.sc, c.l, c.k, 7, c.t)
			if h["ports"] != c.ports || h["workers"] != c.workers || h["filtered_probe_ports"] != c.k || h["parallel_scans"] != 7 ||
				h["connect_timeout_seconds"] != c.t.Seconds() {
				t.Fatalf("hint %v", h)
			}
			if h["est_seconds_responsive"] != c.responsive || h["est_seconds_full_filtered"] != c.full || h["est_seconds_filtered"] != c.filtered {
				t.Fatalf("estimates responsive=%v full=%v filtered=%v, want %d %d %d", h["est_seconds_responsive"], h["est_seconds_full_filtered"], h["est_seconds_filtered"], c.responsive, c.full, c.filtered)
			}
			if h["note"] != asmPortScanNote {
				t.Fatalf("note %v", h["note"])
			}
		})
	}
}

func TestASMWindowLeft(t *testing.T) {
	now := time.Date(2026, 12, 8, 4, 30, 0, 0, time.UTC)
	at := func(d time.Duration) *asmSession {
		end := now.Add(d)
		return &asmSession{run: &db.ASMRun{WindowEnd: &end}}
	}
	if got := asmWindowLeft(&asmSession{run: &db.ASMRun{}}, now); got != nil {
		t.Fatalf("no window end: %v, want nil", got)
	}
	for d, want := range map[time.Duration]int64{30 * time.Minute: 1800, 30*time.Minute + 900*time.Millisecond: 1800, 0: 0, -time.Hour: 0} {
		if got := asmWindowLeft(at(d), now); got != want {
			t.Errorf("window end in %s: %v, want %d", d, got, want)
		}
	}
}

// AC5: with a fake clock 30 min before window_end, asm_get_context reports run.now, run.window_left_seconds = 1800 (0
// when closed, null without a window end) and the port_scan block for the fixture limits.
func TestASMContextTimeAndCostHints(t *testing.T) {
	t.Setenv("ARTEX_ASM_FILTERED_PROBE", "") // the default K (16)
	t.Setenv("ARTEX_ASM_PARALLEL_SCANS", "")
	f := newASMFixture(t, `{"user_agent":"ASM-agent/1.0 (+mailto:soc@asm-t.example)","rps_per_host":2,"rps_global":20,"max_conns_per_host":2,"top_ports":20}`)
	if _, err := f.s.m.pg.Exec(`UPDATE asm_schedules SET scope=$1::jsonb WHERE id=$2`, asmHintScope, f.sched.ID); err != nil {
		t.Fatal(err)
	}
	f.window = f.clock.Now().Add(30 * time.Minute)
	ctx, _ := f.run()

	out := f.mustOK(ctx, "asm_get_context", `{}`)
	run := out["run"].(map[string]any)
	if run["now"] != f.clock.Now().UTC().Format(time.RFC3339) || run["window_left_seconds"] != float64(1800) {
		t.Fatalf("run %v, want now %s and 1800 s left", run, f.clock.Now().UTC().Format(time.RFC3339))
	}
	ps := out["port_scan"].(map[string]any)
	// 22 ports, 2 workers, T = 3 s (asmConnectTimeout), parallel floor(20/2)=10, K=16:
	// responsive ceil(22/2)=11, full ceil(22/2)*3=33, filtered ceil((16+2)/2)*3=27.
	want := map[string]any{"ports": 22.0, "workers": 2.0, "connect_timeout_seconds": 3.0, "parallel_scans": 10.0, "filtered_probe_ports": 16.0,
		"est_seconds_responsive": 11.0, "est_seconds_full_filtered": 33.0, "est_seconds_filtered": 27.0, "note": asmPortScanNote}
	for k, v := range want {
		if ps[k] != v {
			t.Errorf("port_scan.%s = %v, want %v", k, ps[k], v)
		}
	}
	if len(ps) != len(want) {
		t.Errorf("port_scan has %d keys, want %d: %v", len(ps), len(want), ps)
	}
	if out["limits"].(map[string]any)["parallel_scans"] != 10.0 {
		t.Errorf("limits.parallel_scans %v", out["limits"])
	}

	// K = 0 (the early stop off): the filtered estimate is the full one.
	t.Setenv("ARTEX_ASM_FILTERED_PROBE", "0")
	ps = f.mustOK(ctx, "asm_get_context", `{}`)["port_scan"].(map[string]any)
	if ps["filtered_probe_ports"] != 0.0 || ps["est_seconds_filtered"] != 33.0 || ps["est_seconds_full_filtered"] != 33.0 {
		t.Errorf("K=0 port_scan %v", ps)
	}

	// One second on, at the window end and past it: no refusal, the time left counts down to 0 and stays there.
	for _, c := range []struct {
		at   time.Time
		want float64
	}{{f.window.Add(-29*time.Minute - 59*time.Second), 1799}, {f.window, 0}, {f.window.Add(time.Hour), 0}} {
		f.clock.set(c.at)
		run := f.mustOK(ctx, "asm_get_context", `{}`)["run"].(map[string]any)
		if run["window_left_seconds"] != c.want || run["now"] != c.at.UTC().Format(time.RFC3339) {
			t.Errorf("at %s: run %v, want %v s left", c.at, run, c.want)
		}
	}

	// A run without a window end: window_left_seconds is present and null, the port_scan block is still there.
	pg := f.s.m.pg
	conv, err := pg.CreateConversation(db.ASMAgentKey, "asm hint test", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteConversation(conv.ID) })
	if _, err := pg.CreateASMRun(context.Background(), db.ASMRun{ScheduleID: f.sched.ID, ConversationID: &conv.ID, Status: db.ASMRunRunning, StartedAt: f.clock.Now()}); err != nil {
		t.Fatal(err)
	}
	out = f.mustOK(intercept.WithConvID(context.Background(), conv.ID), "asm_get_context", `{}`)
	run = out["run"].(map[string]any)
	if v, ok := run["window_left_seconds"]; !ok || v != nil || run["window_end"] != nil {
		t.Fatalf("no window end: run %v, want window_left_seconds null", run)
	}
	if _, ok := out["port_scan"].(map[string]any); !ok {
		t.Fatalf("no window end: no port_scan block: %v", out)
	}
}

// OD4: the hints refuse nothing. A scan whose estimate is longer than the time left still runs, and its result carries
// window_left_seconds.
func TestASMPortScanCarriesWindowLeftAndIsNotRefused(t *testing.T) {
	a := newASMActive(t, "")
	a.record("www.asm-t.example")
	a.clock.set(a.window.Add(-2 * time.Second)) // less than est_seconds_full_filtered of the fixture
	ps := a.mustOK(a.ctx, "asm_get_context", `{}`)["port_scan"].(map[string]any)
	if ps["est_seconds_full_filtered"].(float64) <= 2 {
		t.Fatalf("fixture estimate %v is not above the time left", ps)
	}
	out := a.mustOK(a.ctx, "asm_port_scan", `{"host":"www.asm-t.example"}`)
	left, ok := out["window_left_seconds"].(float64)
	if !ok || left < 0 || left > 2 {
		t.Fatalf("window_left_seconds %v, want 0..2: %v", out["window_left_seconds"], out)
	}
	if a.nf.count() == 0 {
		t.Fatal("the scan sent no probe")
	}
}
