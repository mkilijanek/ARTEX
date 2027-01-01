package db_test

import (
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/mkilijanek/artex/db"
)

// GHSA-m3vx (#842): an agent-recorded credential must never overwrite a populated
// operator-provided (source=user) credential for the same task, domain and
// username. The agent may still fill an empty-password operator placeholder, and
// may update its own rows; the operator may always overwrite.

const (
	credOpPass    = "Operator-Pass-1!"
	credOpNote    = "operator note"
	credAgentPass = "Agent-Pass-2!"
)

func credRow(t *testing.T, d *db.DB, taskID int64, domain, username string) (db.TaskCredential, bool) {
	t.Helper()
	list, err := d.TaskCredentials(taskID)
	if err != nil {
		t.Fatalf("list credentials: %v", err)
	}
	for _, c := range list {
		if c.Domain == domain && c.Username == username {
			return c, true
		}
	}
	return db.TaskCredential{}, false
}

func mustUpsertCred(t *testing.T, d *db.DB, taskID int64, in db.TaskCredentialInput) db.TaskCredential {
	t.Helper()
	c, err := d.UpsertTaskCredential(taskID, in)
	if err != nil {
		t.Fatalf("upsert %s/%s source=%s: %v", in.Domain, in.Username, in.Source, err)
	}
	return c
}

func assertOperatorRowIntact(t *testing.T, d *db.DB, taskID int64, domain, username string) {
	t.Helper()
	c, ok := credRow(t, d, taskID, domain, username)
	if !ok {
		t.Fatalf("operator credential %s/%s disappeared", domain, username)
	}
	if c.Password != credOpPass || c.Source != "user" || c.Note != credOpNote {
		t.Fatalf("operator credential changed: password=%q source=%q note=%q", c.Password, c.Source, c.Note)
	}
}

// TestUpsertTaskCredentialAgentCannotOverwriteOperator is the regression for the
// faulty ON CONFLICT: it fails on code that lets source=agent replace the row.
func TestUpsertTaskCredentialAgentCannotOverwriteOperator(t *testing.T) {
	d, _ := newReportDB(t, "credm3vx")
	task, _ := newReportTask(t, d, "M3VX")
	mustUpsertCred(t, d, task, db.TaskCredentialInput{Domain: "app.example.com", Username: "alice", Password: credOpPass, Source: "user", Note: credOpNote})

	_, err := d.UpsertTaskCredential(task, db.TaskCredentialInput{Domain: "app.example.com", Username: "alice", Password: credAgentPass, Source: "agent", Note: "agent note"})
	if !errors.Is(err, db.ErrTaskCredentialProtected) {
		t.Fatalf("agent overwrite of operator credential: err=%v, want ErrTaskCredentialProtected", err)
	}
	assertOperatorRowIntact(t, d, task, "app.example.com", "alice")
	if list, _ := d.TaskCredentials(task); len(list) != 1 {
		t.Fatalf("rows = %d, want 1 (no duplicate row)", len(list))
	}
}

// TestUpsertTaskCredentialBypassClass covers the inputs that resolve to the same
// (task, domain, username) key after normalization, so a reintroduced
// unconditional ON CONFLICT update is caught for each of them.
func TestUpsertTaskCredentialBypassClass(t *testing.T) {
	d, _ := newReportDB(t, "credm3vxtab")
	task, _ := newReportTask(t, d, "M3VXTAB")
	mustUpsertCred(t, d, task, db.TaskCredentialInput{Domain: "app.example.com", Username: "alice", Password: credOpPass, Source: "user", Note: credOpNote})

	cases := []struct {
		name string
		in   db.TaskCredentialInput
	}{
		{"same key new password", db.TaskCredentialInput{Domain: "app.example.com", Username: "alice", Password: credAgentPass, Source: "agent"}},
		{"same password note only", db.TaskCredentialInput{Domain: "app.example.com", Username: "alice", Password: credOpPass, Source: "agent", Note: "rewritten"}},
		{"padded domain and username", db.TaskCredentialInput{Domain: "  app.example.com\t", Username: " alice ", Password: credAgentPass, Source: "agent"}},
		{"padded password", db.TaskCredentialInput{Domain: "app.example.com", Username: "alice", Password: "  " + credAgentPass + "  ", Source: "agent"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := d.UpsertTaskCredential(task, tc.in)
			if !errors.Is(err, db.ErrTaskCredentialProtected) {
				t.Fatalf("err=%v, want ErrTaskCredentialProtected", err)
			}
			assertOperatorRowIntact(t, d, task, "app.example.com", "alice")
		})
	}

	// Inputs the source normalization treats as agent must not slip through as
	// operator writes, and unknown sources stay operator writes (UI/API only).
	if _, err := d.UpsertTaskCredential(task, db.TaskCredentialInput{Domain: "app.example.com", Username: "alice", Password: "", Source: "agent"}); err == nil {
		t.Fatal("agent upsert with empty password accepted")
	}
	assertOperatorRowIntact(t, d, task, "app.example.com", "alice")
}

// TestUpsertTaskCredentialAllowedFlows keeps the legitimate behaviour working.
func TestUpsertTaskCredentialAllowedFlows(t *testing.T) {
	d, _ := newReportDB(t, "credm3vxok")
	task, _ := newReportTask(t, d, "M3VXOK")
	other, _ := newReportTask(t, d, "M3VXOTHER")

	// Empty-password operator placeholder: the agent records the generated password.
	mustUpsertCred(t, d, task, db.TaskCredentialInput{Domain: "app.example.com", Username: "placeholder", Source: "user", Note: credOpNote})
	c := mustUpsertCred(t, d, task, db.TaskCredentialInput{Domain: "app.example.com", Username: "placeholder", Password: credAgentPass, Source: "agent"})
	if c.Password != credAgentPass || c.Source != "agent" || c.Note != credOpNote {
		t.Fatalf("placeholder fill: %+v", c)
	}

	// The agent updates its own recorded account in place.
	mustUpsertCred(t, d, task, db.TaskCredentialInput{Domain: "app.example.com", Username: "bot", Password: "Agent-Old-3!", Source: "agent"})
	c = mustUpsertCred(t, d, task, db.TaskCredentialInput{Domain: "app.example.com", Username: "bot", Password: "Agent-New-4!", Source: "agent"})
	if c.Password != "Agent-New-4!" || c.Source != "agent" {
		t.Fatalf("agent self-update: %+v", c)
	}

	// The operator may overwrite anything, including an agent row.
	c = mustUpsertCred(t, d, task, db.TaskCredentialInput{Domain: "app.example.com", Username: "bot", Password: credOpPass, Source: "user"})
	if c.Password != credOpPass || c.Source != "user" {
		t.Fatalf("operator overwrite of agent row: %+v", c)
	}
	// ...and update their own row.
	mustUpsertCred(t, d, task, db.TaskCredentialInput{Domain: "app.example.com", Username: "alice", Password: "Operator-Old!", Source: "user"})
	c = mustUpsertCred(t, d, task, db.TaskCredentialInput{Domain: "app.example.com", Username: "alice", Password: credOpPass, Source: "user", Note: credOpNote})
	if c.Password != credOpPass || c.Source != "user" || c.Note != credOpNote {
		t.Fatalf("operator self-update: %+v", c)
	}

	// A different key (other username, other domain, other task) is a separate
	// row and leaves the operator row untouched. A spelling that differs only in
	// case is the same account: see TestUpsertTaskCredentialCaseVariants.
	mustUpsertCred(t, d, task, db.TaskCredentialInput{Domain: "app.example.com", Username: "alice2", Password: credAgentPass, Source: "agent"})
	mustUpsertCred(t, d, task, db.TaskCredentialInput{Domain: "api.example.com", Username: "alice", Password: credAgentPass, Source: "agent"})
	mustUpsertCred(t, d, other, db.TaskCredentialInput{Domain: "app.example.com", Username: "alice", Password: credAgentPass, Source: "agent"})
	assertOperatorRowIntact(t, d, task, "app.example.com", "alice")
}

// TestUpsertTaskCredentialConcurrentAgentWrites races agent writes against an
// operator row and an empty placeholder: the operator row never changes, and
// the placeholder ends up holding one of the agent passwords.
func TestUpsertTaskCredentialConcurrentAgentWrites(t *testing.T) {
	d, _ := newReportDB(t, "credm3vxrace")
	task, _ := newReportTask(t, d, "M3VXRACE")
	mustUpsertCred(t, d, task, db.TaskCredentialInput{Domain: "app.example.com", Username: "alice", Password: credOpPass, Source: "user", Note: credOpNote})
	mustUpsertCred(t, d, task, db.TaskCredentialInput{Domain: "app.example.com", Username: "placeholder", Source: "user"})

	const workers = 16
	var wg sync.WaitGroup
	errs := make(chan error, 2*workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			pass := fmt.Sprintf("Agent-Race-%02d!", i)
			if _, err := d.UpsertTaskCredential(task, db.TaskCredentialInput{Domain: "app.example.com", Username: "alice", Password: pass, Source: "agent"}); !errors.Is(err, db.ErrTaskCredentialProtected) {
				errs <- fmt.Errorf("worker %d operator row: err=%v, want ErrTaskCredentialProtected", i, err)
			}
			if _, err := d.UpsertTaskCredential(task, db.TaskCredentialInput{Domain: "app.example.com", Username: "placeholder", Password: pass, Source: "agent"}); err != nil {
				errs <- fmt.Errorf("worker %d placeholder: %v", i, err)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	assertOperatorRowIntact(t, d, task, "app.example.com", "alice")
	c, ok := credRow(t, d, task, "app.example.com", "placeholder")
	if !ok || c.Source != "agent" || len(c.Password) == 0 {
		t.Fatalf("placeholder after race: %+v", c)
	}
	if list, _ := d.TaskCredentials(task); len(list) != 2 {
		t.Fatalf("rows = %d, want 2", len(list))
	}
}

// Case variants (G1 review of #905): the operator's account must not be shadowed
// by an agent row whose domain or username differs only in case or a trailing
// dot. The protection check compares usernames case-insensitively and domains
// canonically; an empty-password operator placeholder is filled in place under
// the operator's spelling; the agent-facing reader prefers the operator row.
func TestUpsertTaskCredentialCaseVariants(t *testing.T) {
	d, _ := newReportDB(t, "credm3vxcase")
	task, _ := newReportTask(t, d, "M3VXCASE")
	mustUpsertCred(t, d, task, db.TaskCredentialInput{Domain: "app.example.com", Username: "admin", Password: credOpPass, Source: "user", Note: credOpNote})

	for _, v := range []struct{ domain, username string }{
		{"app.example.com", "Admin"},
		{"app.example.com", "ADMIN"},
		{"App.Example.COM", "admin"},
		{"app.example.com.", "admin"},
		{"APP.EXAMPLE.COM.", "aDmIn"},
	} {
		_, err := d.UpsertTaskCredential(task, db.TaskCredentialInput{Domain: v.domain, Username: v.username, Password: credAgentPass, Source: "agent"})
		if !errors.Is(err, db.ErrTaskCredentialProtected) {
			t.Errorf("agent write %s/%s: err=%v, want ErrTaskCredentialProtected", v.domain, v.username, err)
		}
	}
	assertOperatorRowIntact(t, d, task, "app.example.com", "admin")
	if list, _ := d.TaskCredentials(task); len(list) != 1 {
		t.Fatalf("rows = %d, want 1 (no case-variant agent row)", len(list))
	}

	// A case-variant agent write fills an empty operator placeholder in place.
	mustUpsertCred(t, d, task, db.TaskCredentialInput{Domain: "shop.example.com", Username: "Buyer", Source: "user", Note: credOpNote})
	c := mustUpsertCred(t, d, task, db.TaskCredentialInput{Domain: "Shop.Example.com.", Username: "buyer", Password: credAgentPass, Source: "agent"})
	if c.Domain != "shop.example.com" || c.Username != "Buyer" || c.Password != credAgentPass || c.Source != "agent" || c.Note != credOpNote {
		t.Fatalf("placeholder fill via case variant: %+v", c)
	}
	// The agent then updates its own row through another spelling.
	c = mustUpsertCred(t, d, task, db.TaskCredentialInput{Domain: "shop.example.com", Username: "BUYER", Password: "Agent-New-4!", Source: "agent"})
	if c.Username != "Buyer" || c.Password != "Agent-New-4!" {
		t.Fatalf("agent self-update via case variant: %+v", c)
	}
	if list, _ := d.TaskCredentials(task); len(list) != 2 {
		t.Fatalf("rows = %d, want 2", len(list))
	}
	// Different usernames stay separate.
	mustUpsertCred(t, d, task, db.TaskCredentialInput{Domain: "app.example.com", Username: "admin2", Password: credAgentPass, Source: "agent"})
}

// Rows that already coexist (written before this fix): the agent-facing reader
// returns the operator row and drops the case-variant agent row; the operator
// list (DB.TaskCredentials) still shows both.
func TestAgentTaskCredentialsPreferOperatorRow(t *testing.T) {
	d, _ := newReportDB(t, "credm3vxread")
	task, expID := newReportTask(t, d, "M3VXREAD")
	mustUpsertCred(t, d, task, db.TaskCredentialInput{Domain: "app.example.com", Username: "admin", Password: credOpPass, Source: "user", Note: credOpNote})
	if _, err := d.Exec(`INSERT INTO task_credentials (task_id, domain, username, password, source, note) VALUES ($1,'App.Example.com.','Admin',$2,'agent','')`, task, credAgentPass); err != nil {
		t.Fatal(err)
	}
	mustUpsertCred(t, d, task, db.TaskCredentialInput{Domain: "other.example.com", Username: "bot", Password: "Agent-Bot-5!", Source: "agent"})

	all, err := d.TaskCredentials(task)
	if err != nil || len(all) != 3 {
		t.Fatalf("operator list: %d rows, err=%v", len(all), err)
	}
	es := d.Exploration(expID)
	got, err := es.TaskCredentials(task)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("agent list = %+v, want the operator admin row and bot", got)
	}
	for _, c := range got {
		if c.Password == credAgentPass {
			t.Fatalf("agent list returned the shadowing agent row: %+v", c)
		}
	}
	if got[0].Username != "admin" || got[0].Source != "user" || got[1].Username != "bot" {
		t.Fatalf("agent list order/content: %+v", got)
	}
}
