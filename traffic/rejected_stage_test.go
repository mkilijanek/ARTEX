package traffic

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// A refused delete-staging journal is reported as a RejectedStageError only, so the caller can start without it; the
// stage (journal and files) is left exactly as it was, and the next recovery refuses it the same way instead of
// replaying it (GHSA-8539-g4w3-pxwv).
func TestRecoverHostDeleteStagesReportsRefusedJournalsAsRejected(t *testing.T) {
	for name, body := range map[string]string{
		"unreadable":    `{"version":1,`,
		"wrong version": `{"version":9}`,
		"outside path":  `{"version":1,"moves":[{"source":"/etc/passwd","staged":"/tmp/x"}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			f := newPathFixture(t)
			stageDir := f.newStageDir(t, "hosts-bad")
			if err := os.WriteFile(filepath.Join(stageDir, hostDeleteStageJournalName), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(stageDir, "0-data"), []byte("kept"), 0o600); err != nil {
				t.Fatal(err)
			}
			err := f.tr.RecoverHostDeleteStages(nil)
			if err == nil || !OnlyRejectedStages(err) {
				t.Fatalf("want a refused-journal error, got %v", err)
			}
			if b, statErr := os.ReadFile(filepath.Join(stageDir, hostDeleteStageJournalName)); statErr != nil || string(b) != body {
				t.Fatalf("the refused journal was changed: %q %v", b, statErr)
			}
			if b, statErr := os.ReadFile(filepath.Join(stageDir, "0-data")); statErr != nil || string(b) != "kept" {
				t.Fatalf("the stage's files were not kept: %q %v", b, statErr)
			}
			if err := f.tr.RecoverHostDeleteStages(nil); !OnlyRejectedStages(err) {
				t.Fatalf("the second recovery did not refuse the journal the same way: %v", err)
			}
		})
	}
}

func TestOnlyRejectedStages(t *testing.T) {
	rej := &RejectedStageError{Stage: "s", Err: errors.New("bad")}
	other := errors.New("disk")
	for _, c := range []struct {
		err  error
		want bool
	}{
		{nil, false},
		{rej, true},
		{errors.Join(rej, rej), true},
		{errors.Join(rej, other), false},
		{other, false},
		{fmt.Errorf("wrapped: %w", rej), false}, // only errors recovery itself returns count
		{errors.Join(errors.Join(rej), rej), true},
	} {
		if got := OnlyRejectedStages(c.err); got != c.want {
			t.Errorf("OnlyRejectedStages(%v) = %v, want %v", c.err, got, c.want)
		}
	}
}
