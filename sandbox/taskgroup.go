package sandbox

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Per-task supplementary groups (#940). Every tool process of a task carries one supplementary group that the root
// stage adds through setpriv. The tool user has no capabilities and runs with no_new_privs, so it cannot drop the
// group (setgroups needs CAP_SETGID), and the group survives setsid, nohup, env -i, double forks and re-parenting. The
// group owns no file and grants nothing; it only lets `__killtask` find the task's processes among those of the one
// tool user that all tasks share.
const (
	// TaskGIDBase + task id is the group of a task, for task ids 1 .. TaskGIDSpan-1.
	TaskGIDBase = 1_000_000_000
	// RetestGIDBase + retest id is the group of a finding retest (key "retest-<id>"); reserved, same span.
	RetestGIDBase = 2_000_000_000
	TaskGIDSpan   = 1_000_000_000
	retestPrefix  = "retest-"
)

// TaskGID maps a task key ("<task id>" or "retest-<retest id>") to its group. The key comes from the server, never
// from a tool; it is still parsed strictly, because the result goes on setpriv's command line: only ASCII digits
// without a sign or a leading zero, and an id inside the span.
func TaskGID(key string) (uint32, error) {
	base, digits := uint64(TaskGIDBase), key
	if rest, ok := strings.CutPrefix(key, retestPrefix); ok {
		base, digits = RetestGIDBase, rest
	}
	if digits == "" || len(digits) > 9 || digits[0] == '0' {
		return 0, fmt.Errorf("%s: not a task key", EnvToolTask)
	}
	for i := 0; i < len(digits); i++ {
		if digits[i] < '0' || digits[i] > '9' {
			return 0, fmt.Errorf("%s: not a task key", EnvToolTask)
		}
	}
	id, err := strconv.ParseUint(digits, 10, 32)
	if err != nil || id == 0 || id >= TaskGIDSpan {
		return 0, fmt.Errorf("%s: task id out of range", EnvToolTask)
	}
	return uint32(base + id), nil
}

// IsTaskGID reports whether gid lies in one of the task group ranges.
func IsTaskGID(gid uint64) bool {
	return (gid > TaskGIDBase && gid < TaskGIDBase+TaskGIDSpan) || (gid > RetestGIDBase && gid < RetestGIDBase+TaskGIDSpan)
}

// ParseTaskGIDArg reads the one argument of `__killtask`: a group in a task range, in plain decimal.
func ParseTaskGIDArg(args []string) (uint32, error) {
	if len(args) != 1 || args[0] == "" || args[0][0] == '0' || args[0][0] == '+' {
		return 0, usage("usage: %s <task group>", CmdKilltask)
	}
	n, err := strconv.ParseUint(args[0], 10, 32)
	if err != nil || !IsTaskGID(n) || strconv.FormatUint(n, 10) != args[0] {
		return 0, usage("%s: not a task group", CmdKilltask)
	}
	return uint32(n), nil
}

// taskKeyOf returns the task key in environ. Present but malformed, or given twice with different values, is an
// error: the root stage then refuses to start the program rather than start it without its task's mark.
func taskKeyOf(environ []string) (key string, present bool, err error) {
	for _, kv := range environ {
		v, ok := strings.CutPrefix(kv, EnvToolTask+"=")
		if !ok {
			continue
		}
		if present && v != key {
			return "", true, fmt.Errorf("%s given twice", EnvToolTask)
		}
		key, present = v, true
	}
	if present {
		if _, err := TaskGID(key); err != nil {
			return "", true, err
		}
	}
	return key, present, nil
}

// CheckToolIdentity refuses to run a kill helper as anyone but the tool user.
func CheckToolIdentity(cmd string, uid, euid int) error {
	if uid != ToolUID || euid != ToolUID {
		return fmt.Errorf("%s runs as uid %d only (uid %d, effective %d)", cmd, ToolUID, uid, euid)
	}
	return nil
}

// ScanTaskProcesses lists the processes under procRoot whose real uid is uid, that carry gid among their
// supplementary groups and are not zombies; self is left out. It fails closed: a /proc it cannot list or a status it
// cannot read (other than a process that is gone) is an error, never "none left".
func ScanTaskProcesses(procRoot string, uid, gid uint32, self int) ([]int, error) {
	ents, err := os.ReadDir(procRoot)
	if err != nil {
		return nil, fmt.Errorf("list processes: %w", err)
	}
	var pids []int
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || !e.IsDir() || pid == self {
			continue
		}
		ok, err := taskProcess(procRoot, pid, uid, gid)
		if err != nil {
			return nil, err
		}
		if ok {
			pids = append(pids, pid)
		}
	}
	return pids, nil
}

// ScanTaskProcess reports whether pid is a live process of uid carrying gid. A process that is gone is not one.
func ScanTaskProcess(procRoot string, pid int, uid, gid uint32) (bool, error) {
	return taskProcess(procRoot, pid, uid, gid)
}

func taskProcess(procRoot string, pid int, uid, gid uint32) (bool, error) {
	data, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "status"))
	if err != nil {
		return false, goneOr(err, pid)
	}
	state, realUID, ok := parseStatus(data)
	if !ok || realUID != uid || state == 'Z' || state == 'X' {
		return false, nil
	}
	return hasGroup(data, gid), nil
}

// hasGroup reports whether the Groups: line of a /proc status lists gid.
func hasGroup(status []byte, gid uint32) bool {
	want := strconv.FormatUint(uint64(gid), 10)
	for _, line := range bytes.Split(status, []byte("\n")) {
		if v, found := bytes.CutPrefix(line, []byte("Groups:")); found {
			for _, f := range bytes.Fields(v) {
				if string(f) == want {
					return true
				}
			}
			return false
		}
	}
	return false
}

// KillTaskOptions times the kill. The zero value is the production timing.
type KillTaskOptions struct {
	Grace  time.Duration // after SIGTERM, how long processes get to exit (default 2 s)
	Poll   time.Duration // between two scans (default 50 ms)
	Rounds int           // SIGKILL rounds after the grace (default 40)
}

func (o KillTaskOptions) withDefaults() KillTaskOptions {
	if o.Grace <= 0 {
		o.Grace = 2 * time.Second
	}
	if o.Poll <= 0 {
		o.Poll = 50 * time.Millisecond
	}
	if o.Rounds <= 0 {
		o.Rounds = 40
	}
	return o
}

// KillTaskRounds ends what scan finds: SIGTERM to every process, a grace period that ends early once a scan finds
// none, then all SIGKILL rounds, and last a stable double scan. It never returns at an empty scan: a walk of /proc is
// not atomic, so a process that forks and exits while it runs can be missed (#940). It returns how many were left in
// the last two scans; zero means "none found", never a proof that none exists. scan and signal errors end it with the
// error (fail closed); a process that is already gone when signalled is not an error.
func KillTaskRounds(scan func() ([]int, error), signal func(pid int, sig syscall.Signal) error, opt KillTaskOptions) (left int, err error) {
	opt = opt.withDefaults()
	send := func(pids []int, sig syscall.Signal) error {
		for _, p := range pids {
			if err := signal(p, sig); err != nil && !isNoProcess(err) {
				return fmt.Errorf("signal process %d: %w", p, err)
			}
		}
		return nil
	}
	pids, err := scan()
	if err != nil {
		return 0, err
	}
	if err := send(pids, syscall.SIGTERM); err != nil {
		return len(pids), err
	}
	for end := time.Now().Add(opt.Grace); len(pids) > 0 && time.Now().Before(end); {
		time.Sleep(opt.Poll)
		if pids, err = scan(); err != nil {
			return 0, err
		}
	}
	for r := 0; r < opt.Rounds; r++ {
		if pids, err = scan(); err != nil {
			return 0, err
		}
		if err := send(pids, syscall.SIGKILL); err != nil {
			return len(pids), err
		}
		time.Sleep(opt.Poll)
	}
	for i := 0; i < 2; i++ {
		if i > 0 {
			time.Sleep(opt.Poll)
		}
		if pids, err = scan(); err != nil {
			return 0, err
		}
		left = max(left, len(pids))
	}
	return left, nil
}

// taskGroupsMapped is check C13: the task group ranges must be mapped in the container's user namespace, or every
// tagged tool shell fails at setgroups (setpriv refuses; the tool call fails, it never runs untagged). Rootless
// engines and userns-remap usually map only 0-65535. An unreadable map is a failure too: it proved nothing.
// It is a warning of the status and does not degrade it: Degraded would refuse the tools of every session (Authorize),
// where only a task's tagged shell is affected, and that one fails closed by itself (setpriv refuses the group).
func taskGroupsMapped(procRoot string) (CheckResult, bool) {
	data, err := os.ReadFile(filepath.Join(procRoot, "self", "gid_map"))
	if err == nil && gidRangeMapped(data, TaskGIDBase, RetestGIDBase+TaskGIDSpan) {
		return CheckResult{}, false
	}
	return CheckResult{ID: "C13", Detail: "the per-task groups (gid 1000000000-2999999999) are not mapped in this user namespace: a task's tool shell cannot start here (setpriv refuses the group; it never runs without it), and a stop of a task's tool processes cannot be confirmed", Degrades: false}, true
}

// gidRangeMapped reports whether [lo, hi) is covered by the inside ranges of a uid_map/gid_map text.
func gidRangeMapped(gidMap []byte, lo, hi uint64) bool {
	type rng struct{ a, b uint64 }
	var rs []rng
	for _, line := range bytes.Split(gidMap, []byte("\n")) {
		f := bytes.Fields(line)
		if len(f) != 3 {
			continue
		}
		in, e1 := strconv.ParseUint(string(f[0]), 10, 64)
		n, e2 := strconv.ParseUint(string(f[2]), 10, 64)
		if e1 == nil && e2 == nil && n > 0 {
			rs = append(rs, rng{in, in + n})
		}
	}
	for cur := lo; cur < hi; {
		advanced := false
		for _, r := range rs {
			if r.a <= cur && cur < r.b {
				cur, advanced = r.b, true
			}
		}
		if !advanced {
			return false
		}
	}
	return true
}

// KillUnisolatedTask is the best-effort kill for tool isolation off (#940): tools then run as the server's own user
// and carry no group, so it ends the processes of that user whose initial environment holds the task's mark
// (EnvToolTask=key, which the server puts into the task's tool shells and which their children inherit). A process
// started with a cleared environment (env -i), or one that rewrote its environment block, is not found; those
// survive. self (the server) is never signalled. It returns how many marked processes are left.
func KillUnisolatedTask(procRoot, key string, uid uint32, self int, opt KillTaskOptions) (int, error) {
	if _, err := TaskGID(key); err != nil {
		return 0, err
	}
	mark := []byte(EnvToolTask + "=" + key)
	var mu sync.Mutex
	hidden := map[int]bool{} // processes whose environment could not be read (made non-dumpable, for one)
	marked := func(pid int) (bool, error) {
		data, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "status"))
		if err != nil {
			return false, goneOr(err, pid)
		}
		state, realUID, ok := parseStatus(data)
		if !ok || realUID != uid || state == 'Z' || state == 'X' {
			return false, nil
		}
		env, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "environ"))
		if errors.Is(err, os.ErrPermission) {
			mu.Lock()
			hidden[pid] = true
			mu.Unlock()
			return false, nil
		}
		if err != nil {
			return false, goneOr(err, pid)
		}
		for _, kv := range bytes.Split(env, []byte{0}) {
			if bytes.Equal(kv, mark) {
				return true, nil
			}
		}
		return false, nil
	}
	scan := func() ([]int, error) {
		ents, err := os.ReadDir(procRoot)
		if err != nil {
			return nil, fmt.Errorf("list processes: %w", err)
		}
		var pids []int
		for _, e := range ents {
			pid, err := strconv.Atoi(e.Name())
			if err != nil || !e.IsDir() || pid == self {
				continue
			}
			ok, err := marked(pid)
			if err != nil {
				return nil, err
			}
			if ok {
				pids = append(pids, pid)
			}
		}
		return pids, nil
	}
	signal := func(pid int, sig syscall.Signal) error {
		return SignalPinned(pid, sig, func() (bool, error) { return marked(pid) })
	}
	left, err := KillTaskRounds(scan, signal, opt)
	if err == nil && len(hidden) > 0 {
		err = fmt.Errorf("%d processes of the server user could not be inspected and may belong to the task", len(hidden))
	}
	return left, err
}

// goneOr is nil for a read that failed because the process exited, the error otherwise.
func goneOr(err error, pid int) error {
	if os.IsNotExist(err) {
		return nil
	}
	var pe *os.PathError
	if errors.As(err, &pe) && isNoProcess(pe.Err) {
		return nil
	}
	return fmt.Errorf("read process %d: %w", pid, err)
}
