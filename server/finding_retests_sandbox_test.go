package server

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mkilijanek/Norma/llm"
	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/sandbox"
)

// A retest runs as a conversation, not as a task worker. Its Bash must still reach the worker of the task that filed
// the finding, with that task's egress scope; a finding without a task must stay refused (no local fallback).
func TestRetestBashRunsInFindingTaskSandbox(t *testing.T) {
	for _, withTask := range []bool{true, false} {
		t.Run("task="+strconv.FormatBool(withTask), func(t *testing.T) {
			s, fid := newRetestServer(t)
			pg := s.m.pg
			var taskID, dom string
			if withTask {
				suffix := strconv.FormatInt(time.Now().UnixNano(), 36)
				task, err := pg.CreateTaskWithOptions("retest-sandbox-"+suffix, "goal", db.TaskCreateOptions{})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })
				taskID, dom = strconv.FormatInt(task.ID, 10), "retest-"+suffix+".test"
				if _, err := pg.Exec(`INSERT INTO task_scope(task_id,kind,domain,source) VALUES($1,'subdomain',$2,'manual')`, task.ID, dom); err != nil {
					t.Fatal(err)
				}
				if _, err := pg.Exec(`UPDATE findings SET task_id=$1 WHERE id=$2`, task.ID, fid); err != nil {
					t.Fatal(err)
				}
			}

			var mu sync.Mutex
			var gotTasks []string
			stub := &stubSandboxClient{execFn: func(_ context.Context, id string, _ sandbox.ExecRequest) (sandbox.ExecResponse, error) {
				mu.Lock()
				gotTasks = append(gotTasks, id)
				mu.Unlock()
				return sandbox.ExecResponse{Stdout: "sandbox-marker"}, nil
			}}
			s.engine = &Engine{m: s.m}
			s.engine.SetSandbox(stub, sandbox.ModeRequired, "/app/data")
			old := agent.CurrentSandboxExecutor()
			agent.SetSandboxExecutor(&agent.SandboxExecutor{Mode: sandbox.ModeRequired, Runner: stub})
			t.Cleanup(func() { agent.SetSandboxExecutor(old) })

			var calls atomic.Int32
			var bashResult []byte
			setRetestProvider(s, retestProvider{complete: func(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
				name, input := "Bash", `{"command":"id"}`
				switch calls.Add(1) {
				case 1:
				case 2:
					bashResult, _ = json.Marshal(req.Messages)
					name, input = "record_finding_retest_result", `{"verdict":"inconclusive","summary":"s","evidence":"e"}`
				default:
					return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("done")}}, "end_turn", llm.Usage{}, nil
				}
				return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: name, Name: name, Input: json.RawMessage(input)}}}, "tool_use", llm.Usage{}, nil
			}})
			if w := retestRequest(s.startFindingRetest, "POST", fid, `{}`); w.Code != 202 {
				t.Fatalf("create: %d %s", w.Code, w.Body)
			}
			waitRetestIdle(t, s)

			mu.Lock()
			defer mu.Unlock()
			if !withTask {
				if len(gotTasks) != 0 || !bytes.Contains(bashResult, []byte("missing task sandbox context")) {
					t.Fatalf("finding without a task: execs=%v result=%s", gotTasks, bashResult)
				}
				return
			}
			if !slices.Equal(gotTasks, []string{taskID}) || !bytes.Contains(bashResult, []byte("sandbox-marker")) {
				t.Fatalf("execs=%v want task %s, result=%s", gotTasks, taskID, bashResult)
			}
			if got := stub.execs[0].ScopeDomains; !slices.Equal(got, []string{dom}) {
				t.Fatalf("scope=%v want %s", got, dom)
			}
		})
	}
}
