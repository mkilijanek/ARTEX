// Package diskguard is a statfs-based free-space probe for the container root and the data volume
// (issue 175). It never blocks on a probe error: a path that cannot be measured is skipped.
package diskguard

import (
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
)

const (
	EnvWarnPct       = "ARTEX_DISK_WARN_PCT"
	EnvWarnFreeGiB   = "ARTEX_DISK_WARN_FREE_GIB"
	EnvRefusePct     = "ARTEX_DISK_REFUSE_PCT"
	EnvRefuseFreeGiB = "ARTEX_DISK_REFUSE_FREE_GIB"
	EnvWorkspaceRoot = "ARTEX_WORKSPACE_ROOT"
	DefaultDataDir   = "/app/data"
	gib              = int64(1) << 30
)

type State string

const (
	OK       State = "ok"
	Warn     State = "warn"     // low free space: logged, health degraded
	Critical State = "critical" // heavy tools refused
)

// Thresholds: a path is at a level when free space is below the percentage OR below the GiB value.
// A value of 0 disables that criterion.
type Thresholds struct {
	WarnPct, RefusePct         float64
	WarnFreeGiB, RefuseFreeGiB float64
}

func DefaultThresholds() Thresholds {
	return Thresholds{WarnPct: 10, WarnFreeGiB: 5, RefusePct: 5, RefuseFreeGiB: 2}
}

// ThresholdsFromEnv reads the env overrides; an unparsable or negative value keeps the default.
func ThresholdsFromEnv() Thresholds {
	t := DefaultThresholds()
	set := func(name string, dst *float64) {
		if v := strings.TrimSpace(os.Getenv(name)); v != "" {
			if f, err := strconv.ParseFloat(v, 64); err == nil && f >= 0 {
				*dst = f
			}
		}
	}
	set(EnvWarnPct, &t.WarnPct)
	set(EnvWarnFreeGiB, &t.WarnFreeGiB)
	set(EnvRefusePct, &t.RefusePct)
	set(EnvRefuseFreeGiB, &t.RefuseFreeGiB)
	return t
}

// StatFunc returns total and available (to unprivileged users) bytes for the filesystem at path.
type StatFunc func(path string) (total, avail uint64, err error)

// Usage is one measured path.
type Usage struct {
	Path    string  `json:"path"`
	TotalB  uint64  `json:"total_bytes"`
	FreeB   uint64  `json:"free_bytes"`
	FreePct float64 `json:"free_pct"`
	State   State   `json:"state"`
}

// Report is the result of a probe. State is the worst state over Paths.
type Report struct {
	State State   `json:"state"`
	Paths []Usage `json:"paths"`
}

// Paths returns the probed locations: the container root and the data volume.
func Paths() []string {
	data := strings.TrimSpace(os.Getenv(EnvWorkspaceRoot))
	if data == "" {
		data = DefaultDataDir
	}
	return []string{"/", data}
}

func classify(u Usage, t Thresholds) State {
	freeGiB := float64(u.FreeB) / float64(gib)
	if (t.RefusePct > 0 && u.FreePct < t.RefusePct) || (t.RefuseFreeGiB > 0 && freeGiB < t.RefuseFreeGiB) {
		return Critical
	}
	if (t.WarnPct > 0 && u.FreePct < t.WarnPct) || (t.WarnFreeGiB > 0 && freeGiB < t.WarnFreeGiB) {
		return Warn
	}
	return OK
}

// Check probes paths with stat. A path whose stat fails (or reports zero size) is left out of the
// report: the probe fails open.
func Check(stat StatFunc, paths []string, t Thresholds) Report {
	r := Report{State: OK}
	for _, p := range paths {
		total, avail, err := stat(p)
		if err != nil || total == 0 {
			continue
		}
		u := Usage{Path: p, TotalB: total, FreeB: avail, FreePct: float64(avail) * 100 / float64(total)}
		u.State = classify(u, t)
		r.Paths = append(r.Paths, u)
		if u.State == Critical || (u.State == Warn && r.State == OK) {
			r.State = u.State
		}
	}
	return r
}

// CheckDefault probes the real filesystems with env thresholds.
func CheckDefault() Report { return Check(statfs, Paths(), ThresholdsFromEnv()) }

// Summary describes the paths that are not OK.
func (r Report) Summary() string {
	var parts []string
	for _, u := range r.Paths {
		if u.State != OK {
			parts = append(parts, fmt.Sprintf("%s has %.1f GiB free (%.1f%%)", u.Path, float64(u.FreeB)/float64(gib), u.FreePct))
		}
	}
	return strings.Join(parts, "; ")
}

// Gate is the pre-flight for a heavy tool. It returns a non-empty refusal message when a path is
// under the refuse threshold, and logs a warning when under the warn threshold.
func Gate(stat StatFunc, paths []string, t Thresholds, what string) string {
	r := Check(stat, paths, t)
	switch r.State {
	case Critical:
		return fmt.Sprintf("Error: refusing to start %s: disk space is critically low (%s). Free space on the container root or the data volume (ARTEX_WORKSPACE_ROOT) and retry; thresholds are set by %s/%s.", what, r.Summary(), EnvRefusePct, EnvRefuseFreeGiB)
	case Warn:
		log.Printf("[diskguard] warning: low disk space before %s: %s", what, r.Summary())
	}
	return ""
}

// GateDefault is Gate against the real filesystems.
func GateDefault(what string) string { return Gate(statfs, Paths(), ThresholdsFromEnv(), what) }

// FreeBytes returns the space available to an unprivileged writer on the file
// system holding path. It fails on platforms without a probe (Windows).
func FreeBytes(path string) (uint64, error) {
	_, free, err := statfs(path)
	return free, err
}
