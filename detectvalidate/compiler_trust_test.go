package detectvalidate

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// gatedConfig builds a validator whose compiler is a script that records each run in a marker file. The file system
// check is replaced (pathErr); the isolation status comes from *status.
func gatedConfig(t *testing.T, status *string, pathErr error, logs *[]string) (*Standard, string) {
	t.Helper()
	marker := filepath.Join(t.TempDir(), "ran")
	trust := CompilerTrust{
		IsolationStatus: func() string { return *status },
		ToolUID:         30002,
		Logf:            func(f string, a ...any) { *logs = append(*logs, fmt.Sprintf(f, a...)) },
		checkPaths:      func(string, []string) error { return pathErr },
	}
	v, err := Config{Enabled: true, Creds: testCreds, SigmaCompiler: script(t, "touch "+marker+"; echo 'W3CIISLog | take 1'"), SigmaTrust: trust}.Build("")
	if err != nil || v == nil {
		t.Fatalf("build: %v %v", v, err)
	}
	return v.(*Standard), marker
}

func ran(marker string) bool { _, err := os.Stat(marker); return err == nil }

func TestCompilerGateRunsTheCompilerOnlyWhileIsolationIsEnforced(t *testing.T) {
	status := IsolationEnforced
	var logs []string
	v, marker := gatedConfig(t, &status, nil, &logs)
	if k, err := v.Compiler.Compile(context.Background(), "title: a\n"); err != nil || k != "W3CIISLog | take 1" || !ran(marker) {
		t.Fatalf("enforced: %q %v ran=%v", k, err, ran(marker))
	}
	if st := v.Status(); !st.SigmaCompiler || st.SigmaCompilerRefused != "" {
		t.Fatalf("enforced status: %+v", st)
	}
	if len(logs) != 0 {
		t.Fatalf("enforced start must not log a refusal: %q", logs)
	}
	// The status can change while the server runs: every compilation asks again.
	for _, s := range []string{"degraded", "unavailable", "disabled", "inactive", ""} {
		status = s
		os.Remove(marker)
		_, err := v.Compiler.Compile(context.Background(), "title: a\n")
		var refused *CompilerRefusedError
		if !errors.As(err, &refused) || !strings.Contains(refused.Reason, "not enforced") || ran(marker) {
			t.Fatalf("status %q: %v ran=%v", s, err, ran(marker))
		}
		if st := v.Status(); st.SigmaCompiler || !strings.Contains(st.SigmaCompilerRefused, "not enforced") {
			t.Fatalf("status %q: %+v", s, st)
		}
		r := v.Validate(context.Background(), Request{Format: FormatSigma, Body: "title: a\n", Traffic: tp(t0.Unix(), t0.Unix()+300)})
		if r.Validation != Unvalidated || !strings.Contains(r.Reason, "refused") || ran(marker) {
			t.Fatalf("status %q: validate %+v ran=%v", s, r, ran(marker))
		}
	}
	status = IsolationEnforced
	if _, err := v.Compiler.Compile(context.Background(), "title: a\n"); err != nil {
		t.Fatalf("enforced again: %v", err)
	}
}

func TestCompilerGateRefusesAtStartupWithoutEnforcedIsolation(t *testing.T) {
	status := "degraded"
	var logs []string
	v, marker := gatedConfig(t, &status, nil, &logs)
	if len(logs) != 1 || !strings.Contains(logs[0], "tool isolation is degraded, not enforced") {
		t.Fatalf("startup log: %q", logs)
	}
	if _, err := v.Compiler.Compile(context.Background(), "title: a\n"); !errors.As(err, new(*CompilerRefusedError)) || ran(marker) {
		t.Fatalf("degraded: %v ran=%v", err, ran(marker))
	}
	// The zero CompilerTrust (main never set it) refuses too: no status function, and tool uid 0 owns the system.
	v2, err := Config{Enabled: true, Creds: testCreds, SigmaCompiler: "/bin/true"}.Build("")
	if err != nil {
		t.Fatal(err)
	}
	if st := v2.(*Standard).Status(); st.SigmaCompiler || st.SigmaCompilerRefused == "" {
		t.Fatalf("zero trust: %+v", st)
	}
}

func TestCompilerGateRefusesWhenItsFilesCanBeChanged(t *testing.T) {
	status := IsolationEnforced
	var logs []string
	v, marker := gatedConfig(t, &status, errors.New("/opt/sigma/lib is writable by group or others"), &logs)
	_, err := v.Compiler.Compile(context.Background(), "title: a\n")
	var refused *CompilerRefusedError
	if !errors.As(err, &refused) || ran(marker) {
		t.Fatalf("writable venv: %v ran=%v", err, ran(marker))
	}
	st := v.Status()
	if st.SigmaCompiler || st.SigmaCompilerRefused != compilerPathRefusal || strings.Contains(st.SigmaCompilerRefused, "/") {
		t.Fatalf("status must refuse without a path: %+v", st)
	}
	if len(logs) != 1 || !strings.Contains(logs[0], "/opt/sigma/lib is writable") {
		t.Fatalf("the log carries the detail: %q", logs)
	}
}

// trustFixture is a venv and a server home with a pySigma cache, all 0755/0644 and owned by the test's uid, below a
// boundary (the test's temporary directory, itself under the world-writable /tmp).
type trustFixture struct{ root, venv, python, home, cacheFile string }

func newTrustFixture(t *testing.T) trustFixture {
	t.Helper()
	root := t.TempDir()
	f := trustFixture{root: root, venv: filepath.Join(root, "opt", "sigma"), home: filepath.Join(root, "root")}
	f.python = filepath.Join(f.venv, "bin", "python")
	f.cacheFile = filepath.Join(f.home, ".cache", "pysigma", "mitre_attack", "cache.db")
	for _, d := range []string{filepath.Dir(f.python), filepath.Join(f.venv, "lib", "site-packages", "diskcache"), filepath.Dir(f.cacheFile)} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for p, mode := range map[string]os.FileMode{
		filepath.Join(f.venv, "pyvenv.cfg"): 0o644, f.python: 0o755, f.cacheFile: 0o644,
		filepath.Join(f.venv, "lib", "site-packages", "diskcache", "core.py"): 0o644,
	} {
		if err := os.WriteFile(p, []byte("x"), mode); err != nil {
			t.Fatal(err)
		}
	}
	// Undo the umask on every directory, so a sound fixture is 0755 throughout.
	if err := filepath.Walk(root, func(p string, fi os.FileInfo, err error) error {
		if err == nil && fi.IsDir() {
			err = os.Chmod(p, 0o755)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f trustFixture) check(toolUID int) error {
	return trustCheck{toolUID: toolUID, home: f.home, boundary: f.root}.compilerPaths(f.python)
}

func TestCompilerTrustCheckOfTheVenvHomeAndCache(t *testing.T) {
	other := os.Getuid() + 12345 // a tool uid that owns nothing here
	if err := newTrustFixture(t).check(other); err != nil {
		t.Fatalf("sound fixture refused: %v", err)
	}
	cases := []struct {
		name   string
		break_ func(f trustFixture) string // returns the path the error must name
		uid    int
	}{
		{"venv directory group-writable", func(f trustFixture) string {
			p := filepath.Join(f.venv, "lib", "site-packages", "diskcache")
			os.Chmod(p, 0o775)
			return p
		}, other},
		{"file in the venv other-writable", func(f trustFixture) string {
			p := filepath.Join(f.venv, "lib", "site-packages", "diskcache", "core.py")
			os.Chmod(p, 0o646)
			return p
		}, other},
		{"venv root group-writable", func(f trustFixture) string { os.Chmod(f.venv, 0o775); return f.venv }, other},
		{"parent of the venv world-writable with sticky bit", func(f trustFixture) string {
			p := filepath.Dir(f.venv)
			os.Chmod(p, 0o1777)
			return p
		}, other},
		{"interpreter other-writable", func(f trustFixture) string { os.Chmod(f.python, 0o757); return f.python }, other},
		{"home group-writable", func(f trustFixture) string { os.Chmod(f.home, 0o775); return f.home }, other},
		{"pySigma cache entry other-writable", func(f trustFixture) string { os.Chmod(f.cacheFile, 0o666); return f.cacheFile }, other},
		{"home .cache group-writable", func(f trustFixture) string {
			p := filepath.Join(f.home, ".cache")
			os.Chmod(p, 0o775)
			return p
		}, other},
		{"owned by the tool user", func(f trustFixture) string { return "owned by the tool user" }, os.Getuid()},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newTrustFixture(t)
			want := c.break_(f)
			err := f.check(c.uid)
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("want a refusal naming %s, got %v", want, err)
			}
		})
	}
}

func TestCompilerTrustCheckFollowsTheInterpreterLink(t *testing.T) {
	f := newTrustFixture(t)
	other := os.Getuid() + 12345
	real := filepath.Join(f.root, "usr", "bin", "python3")
	if err := os.MkdirAll(filepath.Dir(real), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(real, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	os.Chmod(filepath.Join(f.root, "usr"), 0o755)
	os.Chmod(filepath.Dir(real), 0o755)
	os.Remove(f.python)
	if err := os.Symlink(real, f.python); err != nil {
		t.Fatal(err)
	}
	if err := f.check(other); err != nil {
		t.Fatalf("a link to a sound interpreter: %v", err)
	}
	os.Chmod(filepath.Dir(real), 0o777)
	if err := f.check(other); err == nil || !strings.Contains(err.Error(), filepath.Dir(real)) {
		t.Fatalf("a link into a writable directory must be refused: %v", err)
	}
}

func TestCompilerTrustCheckRefusesWhatItCannotVerify(t *testing.T) {
	f := newTrustFixture(t)
	other := os.Getuid() + 12345
	if err := (trustCheck{toolUID: other, home: f.home, boundary: f.root}).compilerPaths("opt/sigma/bin/python"); err == nil {
		t.Fatal("a relative compiler path must be refused")
	}
	if err := (trustCheck{toolUID: other, homeErr: errors.New("no home"), boundary: f.root}).compilerPaths(f.python); err == nil {
		t.Fatal("an unknown home must be refused")
	}
	if err := (trustCheck{toolUID: other, home: f.home, boundary: f.root}).compilerPaths(filepath.Join(f.root, "missing")); err == nil {
		t.Fatal("a missing compiler must be refused")
	}
	// A home without .cache is fine; its parents are still checked.
	os.RemoveAll(filepath.Join(f.home, ".cache"))
	if err := f.check(other); err != nil {
		t.Fatalf("home without a cache: %v", err)
	}
	os.Chmod(f.home, 0o777)
	if err := f.check(other); err == nil {
		t.Fatal("a writable home without a cache must be refused")
	}
}

// argFixture is the script and mapping of ARTEX_DETECT_SIGMA_ARGS in their own directory below the fixture root.
type argFixture struct {
	trustFixture
	dir, script, mapping string
}

func newArgFixture(t *testing.T) argFixture {
	t.Helper()
	f := argFixture{trustFixture: newTrustFixture(t)}
	f.dir = filepath.Join(f.root, "app", "scripts", "detect")
	f.script, f.mapping = filepath.Join(f.dir, "sigma_to_kql.py"), filepath.Join(f.dir, "mapping.default.json")
	if err := os.MkdirAll(f.dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{f.script, f.mapping, filepath.Join(f.dir, "helper.py")} {
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, d := range []string{filepath.Join(f.root, "app"), filepath.Join(f.root, "app", "scripts"), f.dir} {
		if err := os.Chmod(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

// checkArgs runs the whole startup check (trustCheck.all) with the fixture's sound venv and home.
func (f argFixture) checkArgs(toolUID int, args ...string) error {
	return trustCheck{toolUID: toolUID, home: f.home, boundary: f.root}.all(f.python, args)
}

func TestCompilerTrustCheckOfTheScriptMappingAndScriptDirectory(t *testing.T) {
	other := os.Getuid() + 12345
	if f := newArgFixture(t); f.checkArgs(other, f.script, "--mapping", f.mapping) != nil ||
		f.checkArgs(other, f.script, "--mapping="+f.mapping, "--limit", "10") != nil ||
		f.checkArgs(other, "-X", "utf8", "-X", "dev", "-W", "ignore", f.script, "--mapping", f.mapping) != nil {
		t.Fatalf("sound script and mapping refused: %v", f.checkArgs(other, f.script, "--mapping", f.mapping))
	}
	cases := []struct {
		name   string
		break_ func(f argFixture) string
		args   func(f argFixture) []string
		uid    int
	}{
		{"script other-writable", func(f argFixture) string { os.Chmod(f.script, 0o646); return f.script }, nil, other},
		{"mapping group-writable", func(f argFixture) string { os.Chmod(f.mapping, 0o664); return f.mapping }, nil, other},
		{"mapping outside the script directory group-writable, as --mapping=", func(f argFixture) string {
			return filepath.Join(f.root, "etc", "mapping.json")
		}, func(f argFixture) []string {
			m := filepath.Join(f.root, "etc", "mapping.json")
			os.Mkdir(filepath.Dir(m), 0o755)
			os.Chmod(filepath.Dir(m), 0o755)
			os.WriteFile(m, []byte("x"), 0o664)
			os.Chmod(m, 0o664)
			return []string{f.script, "--mapping=" + m}
		}, other},
		{"script directory group-writable", func(f argFixture) string { os.Chmod(f.dir, 0o775); return f.dir }, nil, other},
		{"other module in the script directory writable", func(f argFixture) string {
			p := filepath.Join(f.dir, "helper.py")
			os.Chmod(p, 0o666)
			return p
		}, nil, other},
		{"parent of the script directory sticky world-writable", func(f argFixture) string {
			p := filepath.Dir(f.dir)
			os.Chmod(p, 0o1777)
			return p
		}, nil, other},
		{"mapping a link into a writable directory", func(f argFixture) string {
			d := filepath.Join(f.root, "drop")
			os.Mkdir(d, 0o777)
			os.Chmod(d, 0o777)
			real := filepath.Join(d, "mapping.json")
			os.WriteFile(real, []byte("x"), 0o644)
			os.Remove(f.mapping)
			os.Symlink(real, f.mapping)
			return d
		}, nil, other},
		{"module next to a script without .py after an interpreter option with a separate value", func(f argFixture) string {
			p := filepath.Join(f.dir, "planted.py")
			os.WriteFile(p, []byte("x"), 0o666)
			os.Chmod(p, 0o666)
			return p
		}, func(f argFixture) []string {
			s := filepath.Join(f.dir, "sigma_to_kql")
			os.WriteFile(s, []byte("x"), 0o644)
			return []string{"-X", "utf8", s} // no mapping: its directory is the script's and would be walked anyway
		}, other},
		{"module next to __main__.py of a script directory given as the script", func(f argFixture) string {
			os.WriteFile(filepath.Join(f.dir, "__main__.py"), []byte("x"), 0o644)
			p := filepath.Join(f.dir, "planted.py")
			os.WriteFile(p, []byte("x"), 0o666)
			os.Chmod(p, 0o666)
			return p
		}, func(f argFixture) []string { return []string{f.dir} }, other},
		{"module next to a sourceless __main__.pyc of a script directory given as the script", func(f argFixture) string {
			os.WriteFile(filepath.Join(f.dir, "__main__.pyc"), []byte("x"), 0o644)
			p := filepath.Join(f.dir, "planted.py")
			os.WriteFile(p, []byte("x"), 0o666)
			os.Chmod(p, 0o666)
			return p
		}, func(f argFixture) []string { return []string{f.dir} }, other},
		{"__main__.py a link into a writable directory", func(f argFixture) string {
			d := filepath.Join(f.root, "drop")
			os.Mkdir(d, 0o777)
			os.Chmod(d, 0o777)
			real := filepath.Join(d, "main.py")
			os.WriteFile(real, []byte("x"), 0o644)
			os.Symlink(real, filepath.Join(f.dir, "__main__.py"))
			return d
		}, func(f argFixture) []string { return []string{f.dir} }, other},
		{"mapping missing", func(f argFixture) string { os.Remove(f.mapping); return f.mapping }, nil, other},
		{"owned by the tool user", func(f argFixture) string { return "owned by the tool user" }, nil, os.Getuid()},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newArgFixture(t)
			want := c.break_(f)
			args := []string{f.script, "--mapping", f.mapping}
			if c.args != nil {
				args = c.args(f)
			}
			if err := f.checkArgs(c.uid, args...); err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("want a refusal naming %s, got %v", want, err)
			}
		})
	}
}

func TestCompilerExitCodeIsLoggedWithoutTheMessage(t *testing.T) {
	var logs []string
	old := compileLogf
	compileLogf = func(f string, a ...any) { logs = append(logs, fmt.Sprintf(f, a...)) }
	t.Cleanup(func() { compileLogf = old })
	for code, want := range map[int]string{2: "exited 2 (rule refused)", 3: "exited 3 (prohibited import refused by the import block)", 1: "exited 1 (tool failure)"} {
		logs = nil
		_, _ = ExecCompiler{Path: script(t, fmt.Sprintf("echo 'quoted rule body' >&2; exit %d", code))}.Compile(context.Background(), "x")
		if len(logs) != 1 || !strings.Contains(logs[0], want) || strings.Contains(logs[0], "quoted rule body") {
			t.Fatalf("exit %d: %q", code, logs)
		}
	}
	logs = nil
	status := "degraded"
	var startup []string
	v, _ := gatedConfig(t, &status, nil, &startup)
	_, _ = v.Compiler.Compile(context.Background(), "x")
	if len(logs) != 1 || !strings.Contains(logs[0], "refused: tool isolation is degraded, not enforced") {
		t.Fatalf("gate refusal log: %q", logs)
	}
}
