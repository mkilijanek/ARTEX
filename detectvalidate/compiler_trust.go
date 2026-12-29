package detectvalidate

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
)

// The Sigma compiler runs as the server's user (ExecCompiler), not as the tool user. Its pinned dependencies include
// diskcache 5.6.3, which unpickles what it reads from its cache directory (GHSA-w8v5-vhqr-4h9v). The owner's
// condition for the v0.9.0m exception (#556, 2026-12-26) is that lower-trust processes cannot change what the
// compiler runs or reads: with the Sigma compiler configured, tool isolation must be enforced (tools run as the tool
// user), and the compiler's executable, its venv and the server user's home and pySigma cache must not be writable by
// group or others nor owned by the tool user. Otherwise the compiler is refused, never run as a fallback.

// IsolationEnforced is the tool isolation status the compiler requires (sandbox.Enforced; this package does not
// import sandbox, main passes the status in).
const IsolationEnforced = "enforced"

// CompilerRefusedError means a Sigma compiler is configured but this server refuses to run it. Reason is safe to
// show: it names no path (the server log has the details).
type CompilerRefusedError struct{ Reason string }

func (e *CompilerRefusedError) Error() string {
	return "the Sigma compiler is refused on this server: " + e.Reason
}

// CompilerTrust is what the compiler gate needs from the server. The zero value refuses the compiler.
type CompilerTrust struct {
	// IsolationStatus returns the current tool isolation status (sandbox.Current().Status in main). It is asked at
	// startup and again before every compilation, because the status can change while the server runs. nil counts as
	// not enforced.
	IsolationStatus func() string
	ToolUID         int                                   // uid of tool processes (sandbox.ToolUID)
	Logf            func(string, ...any)                  // startup log; nil: no log
	checkPaths      func(exe string, args []string) error // tests only: replaces the file system check
}

// compilerPathRefusal is the reason shown when the file system check fails; the details go to the log only.
const compilerPathRefusal = "its executable, venv, script, mapping, or the server user's home or cache directory can be changed by lower-trust processes (see the server log)"

// gatedCompiler runs inner only while tool isolation is enforced and the startup file system check passed.
type gatedCompiler struct {
	inner   SigmaCompiler
	status  func() string
	refused string // set at startup when the file system check failed; permanent
}

func (g gatedCompiler) refusal() string {
	if g.refused != "" {
		return g.refused
	}
	return isolationRefusal(g.status)
}

func (g gatedCompiler) Compile(ctx context.Context, sigma string) (string, error) {
	if why := g.refusal(); why != "" {
		compileLogf("[detect] Sigma compile refused: %s", why)
		return "", &CompilerRefusedError{Reason: why}
	}
	return g.inner.Compile(ctx, sigma)
}

// isolationRefusal is "" when tool isolation is enforced, otherwise why the compiler is refused.
func isolationRefusal(status func() string) string {
	st := ""
	if status != nil {
		st = status()
	}
	if st == IsolationEnforced {
		return ""
	}
	if st == "" {
		st = "unknown"
	}
	return "tool isolation is " + st + ", not " + IsolationEnforced
}

// gateCompiler wraps the configured compiler in the isolation and file system gate and logs a refusal at startup.
func (t CompilerTrust) gateCompiler(exe string, args []string, inner SigmaCompiler) gatedCompiler {
	logf := t.Logf
	if logf == nil {
		logf = func(string, ...any) {}
	}
	check := t.checkPaths
	if check == nil {
		check = func(exe string, args []string) error {
			home, err := serverHome()
			return trustCheck{toolUID: t.ToolUID, home: home, homeErr: err}.all(exe, args)
		}
	}
	g := gatedCompiler{inner: inner, status: t.IsolationStatus}
	if err := check(exe, args); err != nil {
		g.refused = compilerPathRefusal
		logf("[detect] Sigma compiler refused: %v", err)
		return g
	}
	if why := isolationRefusal(t.IsolationStatus); why != "" {
		logf("[detect] Sigma compiler configured, but %s: every compile request is refused while it is not enforced", why)
	}
	return g
}

// serverHome is the home the compiler's Python resolves: ExecCompiler gives it no HOME, so Path.home() falls back to
// the password entry of the server's uid. user.LookupId has no fallback to $HOME, unlike user.Current.
func serverHome() (string, error) {
	u, err := user.LookupId(strconv.Itoa(os.Getuid()))
	if err != nil {
		return "", fmt.Errorf("the home directory of uid %d cannot be found: %w", os.Getuid(), err)
	}
	if u.HomeDir == "" || !filepath.IsAbs(u.HomeDir) {
		return "", fmt.Errorf("uid %d has no absolute home directory", os.Getuid())
	}
	return u.HomeDir, nil
}

// trustCheck checks that no lower-trust process can change a path: neither it nor any directory above it may be
// writable by group or others (the sticky /tmp included) or owned by the tool user.
type trustCheck struct {
	toolUID int
	home    string
	homeErr error
	// boundary, tests only: the directories above it are not checked (a test's temporary directory sits under the
	// world-writable /tmp). Empty: up to /.
	boundary string
}

// all is the startup check: the compiler, its venv, home and cache, then its script and mapping.
func (c trustCheck) all(exe string, args []string) error {
	if err := c.compilerPaths(exe); err != nil {
		return err
	}
	return c.argPaths(args)
}

// compilerPaths checks the compiler executable (the literal path and, through symbolic links, its target), the venv
// it belongs to (every entry, when its directory is bin/ next to a pyvenv.cfg), the server user's home and the
// pySigma cache below it (every entry, when it exists).
func (c trustCheck) compilerPaths(exe string) error {
	if !filepath.IsAbs(exe) {
		return fmt.Errorf("the compiler %q is not an absolute path", exe)
	}
	exe = filepath.Clean(exe)
	if err := c.ancestors(exe); err != nil {
		return err
	}
	target, err := filepath.EvalSymlinks(exe)
	if err != nil {
		return fmt.Errorf("the compiler %s cannot be resolved: %w", exe, err)
	}
	if err := c.ancestors(target); err != nil {
		return err
	}
	if bin := filepath.Dir(exe); filepath.Base(bin) == "bin" {
		venv := filepath.Dir(bin)
		if _, err := os.Lstat(filepath.Join(venv, "pyvenv.cfg")); err == nil {
			if err := c.tree(venv); err != nil {
				return err
			}
		}
	}
	if c.homeErr != nil {
		return c.homeErr
	}
	cache := filepath.Join(c.home, ".cache", "pysigma")
	deepest := c.home
	for _, p := range []string{filepath.Join(c.home, ".cache"), cache} {
		if _, err := os.Lstat(p); err != nil {
			break
		}
		deepest = p
	}
	if err := c.ancestors(deepest); err != nil {
		return err
	}
	if deepest == cache {
		return c.tree(cache)
	}
	return nil
}

// argPaths checks the files the compiler's fixed arguments (ARTEX_DETECT_SIGMA_ARGS) name: the script and the
// mapping. Each argument, or the value of an --option=value argument, that is an absolute path, or a relative path
// that exists below / (ExecCompiler runs the compiler in /), is checked with the directories above it, through its
// symbolic links too. An absolute path that does not exist is refused. The directory of every argument that is an
// existing regular file (and of any *.py argument), and every argument that is a directory with a __main__ entry
// (__main__.py, .pyc or an extension module, run by python3 <dir> with <dir> first on sys.path) itself, is checked with every entry in it, for the path as given and for
// its link target: one of them is the script, and Python puts its directory first on sys.path, so a module planted or
// changed there would run as the server user. Which argument is the script is not guessed: an interpreter option
// with a separate value (-X utf8, -W ignore) would make that value look like the script.
func (c trustCheck) argPaths(args []string) error {
	for _, a := range args {
		v := a
		if strings.HasPrefix(a, "-") {
			_, val, ok := strings.Cut(a, "=")
			if !ok {
				continue
			}
			v = val
		}
		p := v
		if !filepath.IsAbs(p) {
			p = filepath.Join("/", p)
			if _, err := os.Lstat(p); err != nil {
				continue // a plain value, not a file
			}
		}
		p = filepath.Clean(p)
		if err := c.ancestors(p); err != nil {
			return err
		}
		target, err := filepath.EvalSymlinks(p)
		if err != nil {
			return fmt.Errorf("the compiler argument %s cannot be resolved: %w", p, err)
		}
		if err := c.ancestors(target); err != nil {
			return err
		}
		fi, err := os.Stat(target)
		if err != nil {
			return fmt.Errorf("the compiler argument %s cannot be checked: %w", p, err)
		}
		var dirs []string
		switch {
		case fi.Mode().IsRegular() || strings.HasSuffix(p, ".py"):
			dirs = []string{filepath.Dir(p), filepath.Dir(target)}
		case fi.IsDir():
			// python3 <dir> runs <dir>/__main__.py (or __main__.pyc, or an extension module) with <dir> first on
			// sys.path. Other directories (-X dev resolving to /dev) get the ancestors check only.
			mains, err := c.mainEntries(target)
			if err != nil {
				return err
			}
			if len(mains) > 0 {
				dirs = []string{p, target}
			}
		}
		for _, d := range dirs {
			if err := c.tree(d); err != nil {
				return err
			}
		}
	}
	return nil
}

// mainEntries returns the entries of dir named __main__ or __main__.* (what python3 <dir> can run). An entry that is
// a symbolic link has its target checked like a script argument: the directories above it and every entry of its
// directory.
func (c trustCheck) mainEntries(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("the compiler argument %s cannot be listed: %w", dir, err)
	}
	var mains []string
	for _, e := range entries {
		if n := e.Name(); n != "__main__" && !strings.HasPrefix(n, "__main__.") {
			continue
		}
		p := filepath.Join(dir, e.Name())
		mains = append(mains, p)
		if e.Type()&fs.ModeSymlink == 0 {
			continue
		}
		target, err := filepath.EvalSymlinks(p)
		if err != nil {
			return nil, fmt.Errorf("%s cannot be resolved: %w", p, err)
		}
		if err := c.ancestors(target); err != nil {
			return nil, err
		}
		if err := c.tree(filepath.Dir(target)); err != nil {
			return nil, err
		}
	}
	return mains, nil
}

// ancestors checks path and every directory above it (up to / or the boundary). Each entry is checked as it is
// (Lstat); a symbolic link is checked for its owner only, its target separately by the caller.
func (c trustCheck) ancestors(path string) error {
	for p := path; ; p = filepath.Dir(p) {
		fi, err := os.Lstat(p)
		if err != nil {
			return fmt.Errorf("%s cannot be checked: %w", p, err)
		}
		if err := c.entry(p, fi); err != nil {
			return err
		}
		if p == c.boundary || p == filepath.Dir(p) {
			return nil
		}
	}
}

// tree checks root, the directories above it and every entry below it, without following symbolic links.
func (c trustCheck) tree(root string) error {
	if err := c.ancestors(root); err != nil {
		return err
	}
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return fmt.Errorf("%s cannot be checked: %w", p, err)
		}
		fi, err := d.Info()
		if err != nil {
			return fmt.Errorf("%s cannot be checked: %w", p, err)
		}
		return c.entry(p, fi)
	})
}

func (c trustCheck) entry(p string, fi fs.FileInfo) error {
	uid, ok := fileOwner(fi)
	if !ok {
		return fmt.Errorf("the owner of %s cannot be read", p)
	}
	if uid == c.toolUID {
		return fmt.Errorf("%s is owned by the tool user (uid %d)", p, c.toolUID)
	}
	if fi.Mode()&fs.ModeSymlink == 0 && fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s is writable by group or others (mode %v)", p, fi.Mode())
	}
	return nil
}
