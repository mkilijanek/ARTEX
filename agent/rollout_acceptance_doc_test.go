package agent

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// TestRolloutAcceptanceDocMatchesCodeAndCompose keeps the acceptance ledger honest (#250):
// the default of every flag it lists must equal the default in docker-compose.yml and,
// where the code exposes a reader, the behaviour of the code with the variable unset. It
// also fails when a setting loses its owner issue or the ledger claims an accepted state.
func TestRolloutAcceptanceDocMatchesCodeAndCompose(t *testing.T) {
	docB, err := os.ReadFile("../docs/rollout-acceptance.md")
	if err != nil {
		t.Fatal(err)
	}
	composeB, err := os.ReadFile("../docker-compose.yml")
	if err != nil {
		t.Fatal(err)
	}
	doc, compose := string(docB), string(composeB)

	flags := map[string]string{ // setting -> default in the ledger
		"ARTEX_BOUNDED_CONTEXT":    "0",
		"ARTEX_CACHE_PREFIX":       "0",
		"ARTEX_COMPACTION_MEMO":    "0",
		"ARTEX_WORKER_CONTEXT":     "0",
		"ARTEX_WORKER_ASSETS":      "0",
		"ARTEX_DATA_ENVELOPE":      "1",
		"ARTEX_UNTRUSTED_BOUNDARY": "1",
	}
	ledger := doc[strings.Index(doc, "### Per setting"):strings.Index(doc, "Interactions of the worker switches")]
	for name, want := range flags {
		// Ledger row: "| `NAME` (...) | `default` | ... | owner |".
		row := regexp.MustCompile("(?m)^\\| `" + name + "`[^\n]*$").FindString(ledger)
		if row == "" {
			t.Errorf("%s has no row in the acceptance ledger", name)
			continue
		}
		cells := strings.Split(row, "|")
		if len(cells) < 8 {
			t.Errorf("%s: ledger row has %d cells, want 6 columns", name, len(cells)-2)
			continue
		}
		if got := strings.Trim(strings.TrimSpace(cells[2]), "`"); got != want {
			t.Errorf("%s: ledger default %q, want %q", name, got, want)
		}
		owner := cells[len(cells)-2]
		if !strings.Contains(owner, "#217") && !strings.Contains(owner, "ADR 0002") {
			t.Errorf("%s: no owner issue or owner decision in %q", name, owner)
		}
		m := regexp.MustCompile(`(?m)^\s+` + name + `: \$\{` + name + `:-([^}]*)\}`).FindStringSubmatch(compose)
		if m == nil {
			t.Errorf("%s is not forwarded with a default in docker-compose.yml", name)
		} else if m[1] != want {
			t.Errorf("%s: compose default %q, ledger %q", name, m[1], want)
		}
	}

	// The code with every variable unset.
	for name := range flags {
		t.Setenv(name, "")
		os.Unsetenv(name)
	}
	if compactWorkerLaunchEnabled() || workerAssetsEnabled() || boundedContextEnabled() || workerAssetProjectionEnabled(false) {
		t.Error("an opt-in worker or context switch is on with every variable unset")
	}
	if !dataEnvelopeEnabled() || !normaBoundaryEnabled() {
		t.Error("a default-on security switch is off with every variable unset")
	}
	// ARTEX_CACHE_PREFIX and ARTEX_COMPACTION_MEMO are read inline (== "1"), so they have no reader to call.

	// No row may claim an accepted production state: no comparison has passed its gate.
	for _, l := range strings.Split(ledger, "\n") {
		if strings.HasPrefix(l, "| `ARTEX_") && regexp.MustCompile(`(?i)\|\s*accepted\s*\|`).MatchString(l) {
			t.Errorf("ledger row claims an accepted state: %s", l)
		}
	}
	if !strings.Contains(doc, "**No row is in this state.**") {
		t.Error("the ledger no longer states that no row is accepted; update this test with the evidence for the change")
	}
}
