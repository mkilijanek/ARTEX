package server

import (
	"fmt"
	"testing"
)

// judgeSave is the judge form with the given selection; unreadable is what an untouched form of an unreadable
// selection sends back.
func judgeSave(profileID int, unreadable bool) string {
	flag := ""
	if unreadable {
		flag = `,"profile_unreadable":true`
	}
	return fmt.Sprintf(`{"enabled":true,"profile_id":%d%s,"prompt":"","timeout_seconds":5,"fail_action":"deny","ask_timeout_seconds":5,"ask_timeout_action":"deny"}`, profileID, flag)
}

// A stored selection that cannot be read from the database never blocks saving the other fields: the judge can
// always be enabled and its failure policy tightened, and the selection stays as it is.
func TestJudgeSaveWithAnUnreadableStoredSelectionSavesTheOtherFields(t *testing.T) {
	f := newNokeyFix(t, "judgedb")
	s := f.start(false)
	if err := f.m.pg.SetSetting("llm_judge_profile_id", "4"); err != nil {
		t.Fatal(err)
	}
	// a NULL value makes reading this one setting fail; writes keep working
	f.exec(`ALTER TABLE settings ALTER COLUMN value DROP NOT NULL`)
	f.exec(`UPDATE settings SET value=NULL WHERE key='llm_judge_profile_id'`)
	if _, _, err := f.m.pg.GetSetting("llm_judge_profile_id"); err == nil {
		t.Fatal("control: the selection is still readable")
	}
	if w := serverPOST(t, s, "PUT", "/api/intercept/judge", judgeSave(0, true)); w.Code != 200 {
		t.Fatalf("save: %d %s", w.Code, w.Body)
	}
	if !f.m.pg.GetBool("llm_judge_enabled", false) {
		t.Error("the judge was not enabled")
	}
	if v, _, err := f.m.pg.GetSetting("llm_judge_fail_action"); err != nil || v != "deny" {
		t.Errorf("fail action %q (%v), want deny", v, err)
	}
	var isNull bool
	if err := f.m.pg.QueryRow(`SELECT value IS NULL FROM settings WHERE key='llm_judge_profile_id'`).Scan(&isNull); err != nil || !isNull {
		t.Errorf("the stored selection was overwritten (%v)", err)
	}
}

// Choosing "follow the active profile" is a choice: it is written, whatever the stored value was.
func TestJudgeSaveOfFollowActiveReplacesAnUnreadableSelection(t *testing.T) {
	f := newNokeyFix(t, "judgefollow")
	s := f.start(false)
	if err := f.m.pg.SetSetting("llm_judge_profile_id", "7x"); err != nil {
		t.Fatal(err)
	}
	if w := serverPOST(t, s, "PUT", "/api/intercept/judge", judgeSave(0, false)); w.Code != 200 {
		t.Fatalf("save: %d %s", w.Code, w.Body)
	}
	if v, _, err := f.m.pg.GetSetting("llm_judge_profile_id"); err != nil || v != "0" {
		t.Errorf("stored selection %q (%v), want 0", v, err)
	}
}

// A request that switches the pool off and is then refused on a later field still applies the switch to the
// running engine.
func TestRefusedSettingsRequestStillAppliesTheAppliedPoolSwitch(t *testing.T) {
	f := newNokeyFix(t, "partial")
	head, headEP := f.profile("keyless", "")
	_, nextEP := f.profile("next", "k-next")
	f.activate(head)
	if err := f.m.SetLLMPoolEnabled(true); err != nil {
		t.Fatal(err)
	}
	f.start(true)
	f.sendGlobal()
	if nextEP.hits.Load() != 1 {
		t.Fatalf("control: the usable member got %d requests", nextEP.hits.Load())
	}
	nextEP.hits.Store(0)
	w := serverPOST(t, f.s, "PUT", "/api/settings", `{"llm_pool_enabled":false,"global_proxy":"ftp://proxy.invalid"}`)
	if w.Code != 400 {
		t.Fatalf("control: the bad proxy gave %d %s", w.Code, w.Body)
	}
	f.sendGlobal()
	f.noRequests(map[string]*llmEP{"keyless head": headEP, "member": nextEP, "environment": f.env})
	f.idle("no API key")
}
