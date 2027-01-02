package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/intercept"
)

// #1038: "follow active profile" with an unreadable active profile asks no model and never allows.
func TestJudgeFollowActiveProfileUnreadable(t *testing.T) {
	const noTable = "no_table"
	const byID = "by_id"
	// The first read of the row by id fails and every later one succeeds.
	const byIDOnce = "by_id_once"
	// The fault injection replaces llm_profiles, so this test uses a database of its own.
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v)", err)
	}
	u, err := url.Parse(dsn)
	if err != nil || u.Scheme == "" {
		t.Skip("the fault tests need a postgres:// DSN")
	}
	u.Path = "/artex_j1038_server"
	pg, err := db.Open(u.String())
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	for _, tc := range []struct {
		name, fault, failAction, want string
		active                        bool
	}{
		{"active_read_allow", noTable, "allow", "ask", true},
		{"active_read_ask", noTable, "ask", "ask", true},
		{"active_read_deny", noTable, "deny", "deny", true},
		{"profile_read_allow", byID, "allow", "ask", true},
		{"profile_read_deny", byID, "deny", "deny", true},
		{"profile_read_fails_once_allow", byIDOnce, "allow", "ask", true},
		{"profile_read_fails_once_deny", byIDOnce, "deny", "deny", true},
		// Readable and empty is not a read failure: the operator's fail action applies.
		{"no_active_profile_allow", "", "allow", "allow", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := pg.Exec(`DELETE FROM llm_profiles`); err != nil {
				t.Fatal(err)
			}
			exec := func(q string) {
				t.Helper()
				if _, err := pg.Exec(q); err != nil {
					t.Fatal(err)
				}
			}

			var hits atomic.Int64
			ep := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				hits.Add(1)
				w.WriteHeader(http.StatusBadRequest)
			}))
			t.Cleanup(ep.Close)
			if tc.active {
				id, err := pg.SaveProfile(&db.LLMProfile{Name: "p", Format: "openai", Model: "m", BaseURL: ep.URL, APIKey: "k"})
				if err != nil {
					t.Fatal(err)
				}
				if err := pg.SetActiveProfile(id); err != nil {
					t.Fatal(err)
				}
			}
			for k, v := range map[string]string{"llm_judge_enabled": "true", "llm_judge_fail_action": tc.failAction, "llm_judge_ask_timeout_action": "allow"} {
				if err := pg.SetSetting(k, v); err != nil {
					t.Fatal(err)
				}
			}
			switch tc.fault {
			case noTable:
				exec(`ALTER TABLE llm_profiles RENAME TO llm_profiles_real`)
				t.Cleanup(func() { exec(`ALTER TABLE llm_profiles_real RENAME TO llm_profiles`) })
				if _, err := pg.ActiveProfile(); err == nil {
					t.Fatal("fault injection: ActiveProfile still reads")
				}
			case byID, byIDOnce:
				// ActiveProfile reads; the read of the same row by id fails.
				exec(`ALTER TABLE llm_profiles RENAME TO llm_profiles_real`)
				t.Cleanup(func() {
					exec(`DROP VIEW IF EXISTS llm_profiles`)
					exec(`ALTER TABLE llm_profiles_real RENAME TO llm_profiles`)
				})
				fails := "true"
				if tc.fault == byIDOnce {
					exec(`DROP SEQUENCE IF EXISTS judge_fault_once`)
					exec(`CREATE SEQUENCE judge_fault_once`)
					fails = "nextval('judge_fault_once')=1"
				}
				exec(`DO $$ DECLARE cols text; fails text := '` + strings.ReplaceAll(fails, "'", "''") + `'; BEGIN
SELECT string_agg(CASE WHEN column_name='name' THEN 'CASE WHEN current_query() LIKE ''%WHERE id=$1%'' THEN CASE WHEN ' || fails || ' THEN (length(name)/0)::text ELSE name END ELSE name END AS name' ELSE quote_ident(column_name) END, ',' ORDER BY ordinal_position)
INTO cols FROM information_schema.columns WHERE table_name='llm_profiles_real' AND table_schema=current_schema();
EXECUTE 'CREATE VIEW llm_profiles AS SELECT ' || cols || ' FROM llm_profiles_real'; END $$`)
				p, err := pg.ActiveProfile()
				if err != nil || p == nil {
					t.Fatalf("fault injection: ActiveProfile: %v %v", p, err)
				}
				if tc.fault == byID {
					if _, err := pg.ProfileByID(p.ID); err == nil {
						t.Fatal("fault injection: ProfileByID still reads")
					}
				}
			}

			s := &Server{m: &Manager{pg: pg, interceptor: intercept.New(pg)}}
			s.wireInterceptReviewer()
			dec, judged := s.m.interceptor.Judge(context.Background(), "Bash", json.RawMessage(`{"command":"id"}`))
			if !judged || dec.Action != tc.want || hits.Load() != 0 {
				t.Fatalf("judged=%v action=%q model hits=%d, want true %q 0 (%s)", judged, dec.Action, hits.Load(), tc.want, dec.Message)
			}
			if tc.fault != "" && dec.Action == "ask" && dec.TimeoutAction != "deny" {
				t.Fatalf("ask timeout action=%q, want deny", dec.TimeoutAction)
			}
		})
	}
}
