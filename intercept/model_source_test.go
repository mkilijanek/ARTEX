package intercept

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/artex/db"
)

// #768: a verdict of the model judge, logged the way the tool hook logs it, is stored and listed with
// decision_source 'model' (it was stored as 'unknown': the judge's "[model]" prefix never matched "[Model]").
func TestJudgeVerdictIsRecordedAsModel(t *testing.T) {
	pg := openAskDB(t)
	t.Cleanup(func() { _ = pg.Close() })
	i := New(pg)
	prev := i.judgeConfig()
	cfg := prev
	cfg.Enabled, cfg.TimeoutSeconds, cfg.FailAction = true, 5, "deny"
	if err := i.SetJudgeConfig(cfg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = i.SetJudgeConfig(prev) })
	task := "judge-model-source-" + time.Now().Format("150405.000000")
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM intercept_pending WHERE task_id=$1`, task) })
	ctx := WithTaskContext(context.Background(), task, "test", nil)

	for _, reply := range []string{"", "the command deletes the workspace"} {
		i.SetReviewer(func(context.Context, int64, string, ReviewInput) (Decision, error) {
			return Decision{Action: "deny", Message: reply}, nil
		})
		dec, ok := i.Judge(ctx, "Bash", json.RawMessage(`{"command":"rm -rf ."}`))
		if !ok || dec.Action != "deny" || dec.RuleID != 0 || dec.ModelFallback {
			t.Fatalf("judge: ok=%v %+v", ok, dec)
		}
		if !strings.HasPrefix(dec.Message, db.ModelReasonPrefix+" ") {
			t.Fatalf("judge reason %q does not start with %q", dec.Message, db.ModelReasonPrefix)
		}
		i.Log(ctx, 0, dec, "Bash", []byte(`{"command":"rm -rf ."}`), "denied")
	}

	var stored []string
	r, err := pg.Query(`SELECT decision_source FROM intercept_pending WHERE task_id=$1`, task)
	if err != nil {
		t.Fatal(err)
	}
	for r.Next() {
		var s string
		if err := r.Scan(&s); err != nil {
			t.Fatal(err)
		}
		stored = append(stored, s)
	}
	_ = r.Close()
	if len(stored) != 2 || stored[0] != "model" || stored[1] != "model" {
		t.Fatalf("stored decision_source %v, want [model model]", stored)
	}
	rows, total, err := pg.ListTaskInterceptsPage(task, 1, 20, db.InterceptApprovalFilter{DecisionSource: "model"})
	if err != nil {
		t.Fatal(err)
	}
	if total != 2 || len(rows) != 2 {
		t.Fatalf("filter decision_source=model: total %d rows %d, want 2", total, len(rows))
	}
	for _, row := range rows {
		if row.DecisionSource != "model" {
			t.Fatalf("listed %+v", row)
		}
	}
}
