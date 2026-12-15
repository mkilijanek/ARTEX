package server

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/intercept"
)

// nudgeDriver installs a scripted agent that records every message it is driven with. turn gets the number of the call
// (1 is the brief) and returns after it has done its tool calls, like a model ending its turn with plain text.
func (f *asmFixture) nudgeDriver(turn func(ctx context.Context, n int) error) (msgs func() []string) {
	var mu sync.Mutex
	var got []string
	f.s.asmRT().drive = func(ctx context.Context, c *db.Conversation, msg string, _ int, _ time.Duration, _ func(db.Activity)) (string, error) {
		mu.Lock()
		got = append(got, msg)
		n := len(got)
		mu.Unlock()
		return "", turn(intercept.WithConvID(ctx, c.ID), n)
	}
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), got...)
	}
}

func TestASMFinishNudgeThenFinish(t *testing.T) {
	f := newRunFixture(t, nil)
	msgs := f.nudgeDriver(func(ctx context.Context, n int) error {
		if n == 1 { // ends with text: the data is recorded, asm_finish_run is not called
			return f.callAll(ctx, asmHappy...)
		}
		return f.callAll(ctx, [2]string{"asm_finish_run", `{"summary":"done after the reminder"}`})
	})
	r := f.mustRun(ASMRunRequest{})
	if r.Status != db.ASMRunComplete || !r.Complete {
		t.Fatalf("run after one reminder: %+v", r)
	}
	got := msgs()
	if len(got) != 2 || got[1] != asmFinishNudge || !strings.Contains(got[1], "asm_finish_run") {
		t.Fatalf("messages: %q", got)
	}
	// the reminder is on the conversation like the brief
	acts, _, err := f.s.m.pg.ConvActivityList(*r.ConversationID, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	users := 0
	for _, a := range acts {
		if a.Kind == "user" {
			users++
		}
	}
	if users != 2 {
		t.Errorf("%d user messages on the conversation, want brief and one reminder", users)
	}
}

// A model that ignores the reminders ends its stage without asm_finish_run: that is the LLM stage's status (no_finish),
// and the run is decided by its deterministic stages (ADR 0022 C8), so it completes.
func TestASMFinishNudgeIgnoredIsNoFinish(t *testing.T) {
	f := newRunFixture(t, nil)
	msgs := f.nudgeDriver(func(ctx context.Context, n int) error {
		if n == 1 {
			return f.callAll(ctx, asmHappy...)
		}
		return nil // the model answers every reminder with text
	})
	r := f.mustRun(ASMRunRequest{})
	if r.Status != db.ASMRunComplete || !r.Complete || r.StopReason != "" || parseASMCounters(r.Counters)[asmCtrLLMStage+asmLLMNoFinish] != 1 {
		t.Fatalf("run: %+v counters %s", r, r.Counters)
	}
	if n := len(msgs()); n != 1+asmMaxFinishNudges {
		t.Fatalf("the agent was driven %d times, want the brief and %d reminders", n, asmMaxFinishNudges)
	}
	if f.artifact(r, "assets.json") == "" {
		t.Error("the recorded assets are lost")
	}
}

func TestASMFinishNoNudgeAfterWindowClosed(t *testing.T) {
	f := newRunFixture(t, nil)
	msgs := f.nudgeDriver(func(ctx context.Context, n int) error {
		if err := f.callAll(ctx, asmHappy[:2]...); err != nil {
			return err
		}
		f.clock.set(f.window.Add(time.Minute))
		return nil
	})
	r := f.mustRun(ASMRunRequest{})
	f.clock.set(time.Date(2026, 12, 8, 2, 0, 0, 0, time.UTC))
	// The window only cut the optional LLM stage: the run is decided by its deterministic stages (ADR 0022 C8).
	if r.Status != db.ASMRunComplete || r.StopReason != "" || parseASMCounters(r.Counters)[asmCtrLLMStage+asmLLMWindow] != 1 {
		t.Fatalf("run: %+v counters %s", r, r.Counters)
	}
	if n := len(msgs()); n != 1 {
		t.Fatalf("the agent was reminded after the window closed: %d calls", n)
	}
}

func TestASMFinishNoNudgeWhenFinished(t *testing.T) {
	f := newRunFixture(t, nil)
	msgs := f.nudgeDriver(func(ctx context.Context, _ int) error { return f.finishing()(ctx, nil) })
	if r := f.mustRun(ASMRunRequest{}); r.Status != db.ASMRunComplete {
		t.Fatalf("run: %+v", r)
	}
	if n := len(msgs()); n != 1 {
		t.Fatalf("a finished run was reminded: %d calls", n)
	}
}

// A branded-asset finding is high for a name outside the seed domains, and not for the operator's own subdomain that is
// served from a third party's network (D7).
func TestASMBrandedSeverityBySeedPlacement(t *testing.T) {
	f := newASMFixture(t, "")
	ctx, _ := f.run()
	f.mustOK(ctx, "asm_record_asset", `{"host":"cdn.asm-t.example"}`)        // seed subdomain, resolves to 198.51.100.7 (not owned)
	f.mustOK(ctx, "asm_record_asset", `{"host":"www.asm-t.example"}`)        // seed subdomain, owned
	f.mustOK(ctx, "asm_record_asset", `{"host":"asm-t-brand.example"}`)      // outside the seed, not owned
	f.mustOK(ctx, "asm_record_asset", `{"host":"unresolved.asm-t.example"}`) // seed subdomain that does not resolve
	rec := func(host string) map[string]any {
		return f.mustOK(ctx, "asm_record_finding", `{"asset":"`+host+`","class":"unverified_branded_asset","title":"brand","evidence":"cert names the brand"}`)
	}
	if sev := rec("cdn.asm-t.example")["severity"]; sev != "info" {
		t.Errorf("seed subdomain on third-party hosting: %v, want info", sev)
	}
	if sev := rec("asm-t-brand.example")["severity"]; sev != "high" {
		t.Errorf("a branded name outside the seed: %v, want high", sev)
	}
	if sev := rec("www.asm-t.example")["severity"]; sev != "high" {
		t.Errorf("owned asset keeps the class floor: %v, want high", sev)
	}
	if sev := rec("unresolved.asm-t.example")["severity"]; sev != "high" {
		t.Errorf("a name that did not resolve is not third-party hosting: %v, want high", sev)
	}
	// the finding is stored under the class it was rated as, and the identity is stable between calls
	a := rec("cdn.asm-t.example")
	b := rec("cdn.asm-t.example")
	if a["id"] != b["id"] {
		t.Errorf("identity moved: %v %v", a["id"], b["id"])
	}
}

func TestASMThirdPartyAssetMarked(t *testing.T) {
	f := newASMFixture(t, "")
	ctx, run := f.run()
	f.mustOK(ctx, "asm_record_asset", `{"host":"asm-t-brand.example"}`)
	f.mustOK(ctx, "asm_record_asset", `{"host":"cdn.asm-t.example"}`)
	f.mustOK(ctx, "asm_record_asset", `{"host":"www.asm-t.example"}`)
	f.mustOK(ctx, "asm_record_asset", `{"host":"unresolved.asm-t.example"}`)
	var as []asm.Asset
	if err := json.Unmarshal([]byte(f.artifact(run, "assets.json")), &as); err != nil {
		t.Fatal(err)
	}
	third, external := map[string]bool{}, map[string]bool{}
	for _, a := range as {
		third[a.Host], external[a.Host] = a.ThirdParty, a.ExternalHosting
	}
	if !third["asm-t-brand.example"] || third["cdn.asm-t.example"] || third["www.asm-t.example"] {
		t.Errorf("third_party flags: %v (outside the seed and unverified only)", third)
	}
	// D16: a seed subdomain that resolved outside the owned networks is flagged as externally hosted, and only that.
	if !external["cdn.asm-t.example"] || external["www.asm-t.example"] || external["asm-t-brand.example"] || external["unresolved.asm-t.example"] {
		t.Errorf("external_hosting flags: %v (seed subdomain resolving outside the owned networks only)", external)
	}
}
