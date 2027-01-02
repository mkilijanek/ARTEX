package sandbox

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// #940: the task key reaches setpriv's command line as a number. Every key that is not exactly a task id or
// "retest-<id>" is refused, so no value can add a second group (a comma list), a sign, or a group outside the
// task ranges (root's group 0, the tool group, a host group).
func TestTaskGIDParsesOnlyPlainTaskKeys(t *testing.T) {
	for key, want := range map[string]uint32{
		"1": 1_000_000_001, "5": 1_000_000_005, "999999999": 1_999_999_999,
		"retest-1": 2_000_000_001, "retest-42": 2_000_000_042, "retest-999999999": 2_999_999_999,
	} {
		got, err := TaskGID(key)
		if err != nil || got != want {
			t.Errorf("TaskGID(%q) = %d, %v; want %d", key, got, err, want)
		}
	}
	for _, key := range []string{
		"", "0", "05", "+5", "-1", " 5", "5 ", "5\n", "5,0", "5,30002", "5:0", "1e3", "0x10", "٥", "５",
		"1000000000", "4294967295", "99999999999999999999", "retest-", "retest-0", "retest-05", "retest--1",
		"retest-1,0", "Retest-1", "retest-1000000000", "task-1", "--groups=0", "5\x000",
	} {
		if gid, err := TaskGID(key); err == nil {
			t.Errorf("TaskGID(%q) = %d, want an error", key, gid)
		}
	}
}

func TestParseTaskGIDArgAcceptsOnlyATaskGroup(t *testing.T) {
	for _, ok := range []string{"1000000001", "1999999999", "2000000001", "2999999999"} {
		if _, err := ParseTaskGIDArg([]string{ok}); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range [][]string{nil, {}, {""}, {"0"}, {"30002"}, {"1000000000"}, {"2000000000"}, {"3000000000"},
		{"01000000001"}, {"+1000000001"}, {"1000000001", "x"}, {"1000000001,0"}, {"-1"}, {"4294967296"}} {
		if _, err := ParseTaskGIDArg(bad); err == nil || ExitCodeOf(err) != ExitUsage {
			t.Errorf("%q: err %v, want a usage error", bad, err)
		}
	}
}

// The root stage turns the task key into --groups=<gid> in place of --clear-groups; without a key it still clears
// the groups; a malformed or ambiguous key refuses the start instead of running the program unmarked.
func TestPlanAstoolMarksTheTasksProcesses(t *testing.T) {
	l := DefaultLayout()
	plan, err := PlanAstool(l, []string{"--", "/bin/bash", "-c", "id"}, []string{"PATH=/bin", EnvToolTask + "=7"})
	if err != nil {
		t.Fatal(err)
	}
	argv := strings.Join(plan.Argv, " ")
	if !strings.Contains(argv, " --groups=1000000007 ") || strings.Contains(argv, "--clear-groups") {
		t.Errorf("argv %q", argv)
	}
	for _, kv := range plan.Env {
		if strings.HasPrefix(kv, EnvToolTask+"=") {
			t.Errorf("the task key reached the tool's environment: %q", kv)
		}
	}
	plan, err = PlanAstool(l, []string{"--", "/bin/bash"}, []string{"PATH=/bin"})
	if err != nil {
		t.Fatal(err)
	}
	if argv := strings.Join(plan.Argv, " "); !strings.Contains(argv, " --clear-groups ") || strings.Contains(argv, "--groups=") {
		t.Errorf("unmarked argv %q", argv)
	}
	for _, env := range [][]string{
		{EnvToolTask + "=5,0"}, {EnvToolTask + "="}, {EnvToolTask + "=0"}, {EnvToolTask + "=x"},
		{EnvToolTask + "=5", EnvToolTask + "=6"},
	} {
		if _, err := PlanAstool(l, []string{"--", "/bin/bash"}, env); err == nil || ExitCodeOf(err) != ExitUsage {
			t.Errorf("%q: err %v, want the start refused", env, err)
		}
	}
	if _, err := PlanAstool(l, []string{"--", "/bin/bash"}, []string{EnvToolTask + "=5", EnvToolTask + "=5"}); err != nil {
		t.Errorf("the same key twice: %v", err)
	}
}

// The mark never reaches a tool: the allow-list has no place for it.
func TestToolEnvNeverPassesTheTaskKey(t *testing.T) {
	for _, kv := range ToolEnv([]string{EnvToolTask + "=5", "TERM=xterm"}) {
		if strings.HasPrefix(kv, EnvToolTask) {
			t.Fatalf("%q passed", kv)
		}
	}
}

func TestPlanAstoolLimitsProcessesExceptForTheTaskKill(t *testing.T) {
	l := DefaultLayout()
	for _, tc := range []struct {
		args  []string
		env   []string
		limit bool
	}{
		{[]string{"--", l.Artex, CmdKilltask, "1000000005"}, nil, false},
		{[]string{"--", l.Artex, CmdKilltask, "1000000005"}, []string{EnvToolTask + "=5"}, true}, // a marked plan is a tool's
		{[]string{"--", l.Artex, CmdKilltask, "5"}, nil, true},
		{[]string{"--", l.Artex, CmdKilltask}, nil, true},
		{[]string{"--", l.Artex, CmdKilltask, "1000000005", "x"}, nil, true},
		{[]string{"--", "/bin/sh", CmdKilltask, "1000000005"}, nil, true},
		{[]string{"--cd", "/tmp", "--", l.Artex, CmdKilltask, "1000000005"}, nil, true},
	} {
		plan, err := PlanAstool(l, tc.args, tc.env)
		if err != nil {
			t.Fatal(err)
		}
		if plan.LimitProcesses() != tc.limit {
			t.Errorf("%v %v: limit %v, want %v", tc.args, tc.env, plan.LimitProcesses(), tc.limit)
		}
	}
}

func TestCheckToolIdentityRefusesOthers(t *testing.T) {
	if err := CheckToolIdentity(CmdKilltask, ToolUID, ToolUID); err != nil {
		t.Fatal(err)
	}
	for _, ids := range [][2]int{{0, 0}, {ToolUID, 0}, {0, ToolUID}, {1000, 1000}} {
		if err := CheckToolIdentity(CmdKilltask, ids[0], ids[1]); err == nil {
			t.Errorf("%v accepted", ids)
		}
	}
}

// fakeProc writes /proc/<pid>/status (and environ) entries.
func fakeProc(t *testing.T, root string, pid int, state string, uid uint32, groups string, environ ...string) {
	t.Helper()
	d := filepath.Join(root, strconv.Itoa(pid))
	if err := os.MkdirAll(d, 0o755); err != nil {
		t.Fatal(err)
	}
	st := fmt.Sprintf("Name:\tsleep\nState:\t%s (x)\nUid:\t%d\t%d\t%d\t%d\nGid:\t30002\t30002\t30002\t30002\nGroups:\t%s\n", state, uid, uid, uid, uid, groups)
	if err := os.WriteFile(filepath.Join(d, "status"), []byte(st), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, "environ"), []byte(strings.Join(environ, "\x00")+"\x00"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestScanTaskProcessesFindsOnlyTheTasksLiveProcesses(t *testing.T) {
	root := t.TempDir()
	fakeProc(t, root, 10, "S", ToolUID, "1000000005")            // the task's
	fakeProc(t, root, 11, "R", ToolUID, "1000000006 1000000005") // the task's, the group not first
	fakeProc(t, root, 12, "S", ToolUID, "1000000006")            // another task's
	fakeProc(t, root, 13, "S", ToolUID, "")                      // unmarked tool process
	fakeProc(t, root, 14, "Z", ToolUID, "1000000005")            // zombie
	fakeProc(t, root, 15, "S", 0, "1000000005")                  // not the tool user
	fakeProc(t, root, 16, "S", ToolUID, "10000000050 100000000") // a prefix or a suffix of the number is not the group
	fakeProc(t, root, 17, "S", ToolUID, "1000000005")            // the helper itself
	if err := os.MkdirAll(filepath.Join(root, "self"), 0o755); err != nil {
		t.Fatal(err)
	}
	got, err := ScanTaskProcesses(root, ToolUID, 1_000_000_005, 17)
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(got) != "[10 11]" {
		t.Fatalf("found %v, want [10 11]", got)
	}
	// fail closed: a /proc that cannot be listed is an error, not "none left"
	if _, err := ScanTaskProcesses(filepath.Join(root, "missing"), ToolUID, 1_000_000_005, 0); err == nil {
		t.Fatal("an unreadable /proc reported no process")
	}
	// a process gone between the listing and the read is skipped
	if err := os.Remove(filepath.Join(root, "10", "status")); err != nil {
		t.Fatal(err)
	}
	if got, err := ScanTaskProcesses(root, ToolUID, 1_000_000_005, 17); err != nil || fmt.Sprint(got) != "[11]" {
		t.Fatalf("after exit: %v %v", got, err)
	}
}

// killSim is a set of fake processes: one that exits on SIGTERM, one that ignores it, and an optional forker.
type killSim struct {
	mu      sync.Mutex
	alive   map[int]bool
	ignore  map[int]bool // ignores SIGTERM
	forkOn  int          // a process that forks a new one on each signal it survives
	next    int
	signals []string
	scanErr error
	sigErr  error
	stuck   map[int]bool // survives SIGKILL too (uninterruptible)
}

func (s *killSim) scan() ([]int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.scanErr != nil {
		return nil, s.scanErr
	}
	var out []int
	for p, ok := range s.alive {
		if ok {
			out = append(out, p)
		}
	}
	return out, nil
}

func (s *killSim) signal(pid int, sig syscall.Signal) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.signals = append(s.signals, fmt.Sprintf("%d:%d", pid, sig))
	if s.sigErr != nil {
		return s.sigErr
	}
	if !s.alive[pid] {
		return syscall.ESRCH
	}
	if s.stuck[pid] {
		return nil
	}
	if sig == syscall.SIGTERM && s.ignore[pid] {
		if pid == s.forkOn {
			s.next++
			s.alive[s.next] = true
			s.ignore[s.next] = true
		}
		return nil
	}
	s.alive[pid] = false
	return nil
}

var fastKill = KillTaskOptions{Grace: 30 * time.Millisecond, Poll: time.Millisecond, Rounds: 5}

func TestKillTaskRounds(t *testing.T) {
	// An empty scan does not end the kill (#940, see TestKillTaskRoundsDoesNotStopAtAnEmptyScan); it only skips the grace.
	t.Run("nothing to kill waits out no grace and signals nothing", func(t *testing.T) {
		s := &killSim{alive: map[int]bool{}}
		start := time.Now()
		left, err := KillTaskRounds(s.scan, s.signal, KillTaskOptions{Grace: time.Hour, Poll: time.Millisecond})
		if left != 0 || err != nil || len(s.signals) != 0 || time.Since(start) > time.Second {
			t.Fatalf("left %d err %v signals %v", left, err, s.signals)
		}
	})
	t.Run("SIGTERM first, then SIGKILL for what ignores it, forks included", func(t *testing.T) {
		s := &killSim{alive: map[int]bool{1: true, 2: true}, ignore: map[int]bool{2: true}, forkOn: 2, next: 100}
		left, err := KillTaskRounds(s.scan, s.signal, fastKill)
		if left != 0 || err != nil {
			t.Fatalf("left %d err %v", left, err)
		}
		joined := strings.Join(s.signals, " ")
		if !strings.Contains(joined, "1:15") || !strings.Contains(joined, "2:15") || !strings.Contains(joined, "2:9") || !strings.Contains(joined, "101:9") {
			t.Fatalf("signals %v", s.signals)
		}
		if strings.Contains(" "+joined+" ", " 1:9 ") {
			t.Errorf("a process that exited on SIGTERM got SIGKILL: %v", s.signals)
		}
	})
	t.Run("leftovers are counted", func(t *testing.T) {
		s := &killSim{alive: map[int]bool{1: true}, ignore: map[int]bool{1: true}, stuck: map[int]bool{1: true}}
		if left, err := KillTaskRounds(s.scan, s.signal, fastKill); left != 1 || err != nil {
			t.Fatalf("left %d err %v", left, err)
		}
	})
	t.Run("a scan error fails closed", func(t *testing.T) {
		s := &killSim{alive: map[int]bool{1: true}, scanErr: errors.New("proc unreadable")}
		if _, err := KillTaskRounds(s.scan, s.signal, fastKill); err == nil {
			t.Fatal("no error")
		}
	})
	t.Run("a signal error other than a gone process fails closed", func(t *testing.T) {
		s := &killSim{alive: map[int]bool{1: true}, sigErr: syscall.EPERM}
		if left, err := KillTaskRounds(s.scan, s.signal, fastKill); err == nil || left != 1 {
			t.Fatalf("left %d err %v", left, err)
		}
	})
}

func TestGIDRangeMapped(t *testing.T) {
	lo, hi := uint64(TaskGIDBase), uint64(RetestGIDBase+TaskGIDSpan)
	for m, want := range map[string]bool{
		"         0          0 4294967295\n":                               true,  // rootful
		"0 1000 1\n1 100000 65536\n":                                       false, // rootless
		"0 0 1000000000\n1000000000 5 1000000000\n2000000000 9 1000000000": true,
		"0 0 1000000000\n2000000000 9 1000000000\n":                        false, // a hole
		"": false, "garbage": false,
	} {
		if got := gidRangeMapped([]byte(m), lo, hi); got != want {
			t.Errorf("%q: %v, want %v", m, got, want)
		}
	}
}

// C13: in off mode, a user namespace that does not map the task groups is reported in the status warnings.
func TestActivateUnmappedTaskGroupsDegrade(t *testing.T) {
	needRootForOwnership(t)
	e := newActEnv(t)
	if err := os.WriteFile(filepath.Join(e.cfg.Layout.ProcRoot, "self", "gid_map"), []byte("0 1000 1\n1 100000 65536\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	iso, err := Activate(t.Context(), e.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if v := iso.View(); v.Status != Enforced {
		t.Fatalf("activation alone (the required mode never calls C13): view %+v, want enforced", v)
	}
	iso.CheckTaskGroups()
	// A warning, not a degradation: Degraded would refuse the tools of every session, task-less chats included.
	if v := iso.View(); v.Status != Enforced || !iso.On() || !strings.Contains(strings.Join(v.Warnings, "|"), "C13") {
		t.Fatalf("view %+v, want enforced with a C13 warning and isolation on", v)
	}
	if err := iso.Authorize(InitiatorAnalyst); err != nil {
		t.Fatalf("C13 must not refuse the tools of sessions that carry no task group: %v", err)
	}
	if !iso.TaskGroupsUnmapped() {
		t.Fatal("C13 failed but TaskGroupsUnmapped is false: a stop would be reported as confirmed")
	}
	// a mapped namespace passes
	e = newActEnv(t)
	if iso, err = Activate(t.Context(), e.cfg); err != nil {
		t.Fatal(err)
	}
	iso.CheckTaskGroups()
	if v := iso.View(); v.Status != Enforced || iso.TaskGroupsUnmapped() {
		t.Fatalf("mapped: view %+v unmapped=%v, want enforced", v, iso.TaskGroupsUnmapped())
	}
}

// A task kill needs isolation on and a killer that can end one task; otherwise it reports, never pretends.
func TestIsolationKillTaskRefusesWithoutTheMeans(t *testing.T) {
	if err := Current().KillTask(context.Background(), "5"); err == nil {
		t.Error("an inactive isolation claimed a task kill")
	}
	iso := &Isolation{on: true, killer: &fakeKiller{}}
	if err := iso.KillTask(context.Background(), "5"); err == nil {
		t.Error("a killer without KillTask claimed a task kill")
	}
	if err := (ProcKiller{Layout: DefaultLayout()}).KillTask(context.Background(), "5,0"); err == nil {
		t.Error("a malformed key reached the helper")
	}
}
