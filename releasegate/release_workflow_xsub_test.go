// Package releasegate holds static checks of the release workflow (#842, owner directive 2026-12-31).
package releasegate

// Cross-subsystem security contract (#842): the release process BUILD -> STAGING -> VERIFY -> APPROVAL -> PROMOTE.
//
// Depends on: branch ci/release-staged-promotion (owner decision Q-TAG1 variant B, #559; GHSA-x4gg review finding for
// the example.env pin). Expected to FAIL on RC5 (e2534c20), where a tag push builds and pushes the public images
// (including latest-m) and creates the GitHub Release with no approval gate and without the image scan.
//
// The contract, read from .github/workflows/release.yml without running it:
//   - a job publishes when it pushes an image anywhere but by digest only (a private staging push), runs
//     promote-digests.sh in release mode, or creates/edits/publishes a GitHub Release;
//   - every publishing job runs only after an approval: it, or a job it transitively needs, has an environment;
//   - every publishing job transitively needs the verification of what it publishes: the security audit
//     (security-audit.yml), an image scan of the staged digests (trivy image) and the release configuration check
//     (example-deployment/example.env pins the version);
//   - those verification and approval jobs publish nothing themselves;
//   - the workflow never creates, moves or pushes a tag.
// Markers are the steps' content, not job names, so renaming a job cannot satisfy or break the check.

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

type wfStep struct {
	Name string            `yaml:"name"`
	Uses string            `yaml:"uses"`
	Run  string            `yaml:"run"`
	With map[string]any    `yaml:"with"`
	Env  map[string]string `yaml:"env"`
}

type wfJob struct {
	Needs       any      `yaml:"needs"`
	If          string   `yaml:"if"`
	Uses        string   `yaml:"uses"`
	Environment any      `yaml:"environment"`
	Steps       []wfStep `yaml:"steps"`
}

type workflow struct {
	Jobs map[string]wfJob `yaml:"jobs"`
}

func (j wfJob) needs() []string {
	switch v := j.Needs.(type) {
	case string:
		return []string{v}
	case []any:
		out := make([]string, 0, len(v))
		for _, x := range v {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func (j wfJob) environment() string {
	switch v := j.Environment.(type) {
	case string:
		return v
	case map[string]any:
		if n, ok := v["name"].(string); ok {
			return n
		}
	}
	return ""
}

var (
	reReleaseCLI   = regexp.MustCompile(`\bgh\s+release\s+(create|edit|upload)\b`)
	rePromote      = regexp.MustCompile(`promote-digests\.sh\s+release\b`)
	rePushCLI      = regexp.MustCompile(`(?m)^\s*(docker\s+push|crane\s+(copy|cp|tag|push)|oras\s+push|skopeo\s+copy)\b|imagetools\s+create\b`)
	reGitTag       = regexp.MustCompile(`(?m)^\s*git\s+(tag|push)\b`)
	reTrivyImage   = regexp.MustCompile(`(?s)\btrivy\s+image\b.*@`)
	reExampleEnv   = regexp.MustCompile(`example-deployment/example\.env`)
	reSecAuditCall = regexp.MustCompile(`security-audit\.ya?ml$`)
)

func withString(s wfStep, key string) string {
	if s.With == nil {
		return ""
	}
	switch v := s.With[key].(type) {
	case string:
		return v
	case bool:
		if v {
			return "true"
		}
		return "false"
	}
	return ""
}

// publishes reports why a job publishes, or "".
func publishes(j wfJob) string {
	for _, s := range j.Steps {
		if strings.Contains(s.Uses, "docker/build-push-action") {
			push := withString(s, "push") == "true"
			out := withString(s, "outputs")
			if strings.Contains(out, "push=true") {
				push = true
			}
			if push && !strings.Contains(out, "push-by-digest=true") {
				return "pushes an image by tag (" + s.Name + ")"
			}
		}
		if strings.Contains(s.Uses, "action-gh-release") {
			return "creates a GitHub Release (" + s.Uses + ")"
		}
		if reReleaseCLI.MatchString(s.Run) {
			return "creates or edits a GitHub Release (" + s.Name + ")"
		}
		if rePromote.MatchString(s.Run) {
			return "promotes images to the public packages (" + s.Name + ")"
		}
		if rePushCLI.MatchString(s.Run) {
			return "pushes an image (" + s.Name + ")"
		}
	}
	return ""
}

func ancestors(wf workflow, job string) map[string]bool {
	seen := map[string]bool{}
	var walk func(string)
	walk = func(n string) {
		for _, d := range wf.Jobs[n].needs() {
			if !seen[d] {
				seen[d] = true
				walk(d)
			}
		}
	}
	walk(job)
	return seen
}

func loadReleaseWorkflow(t *testing.T) workflow {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", ".github", "workflows", "release.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var wf workflow
	if err := yaml.Unmarshal(raw, &wf); err != nil {
		t.Fatal(err)
	}
	if len(wf.Jobs) < 3 {
		t.Fatalf("release.yml has %d jobs", len(wf.Jobs))
	}
	return wf
}

func jobMatches(j wfJob, re *regexp.Regexp) bool {
	if re == reSecAuditCall {
		return re.MatchString(j.Uses)
	}
	for _, s := range j.Steps {
		if re.MatchString(s.Run) {
			return true
		}
	}
	return false
}

func TestXSubReleaseCannotPublishBeforeVerifyAndApproval(t *testing.T) {
	wf := loadReleaseWorkflow(t)
	names := make([]string, 0, len(wf.Jobs))
	for n := range wf.Jobs {
		names = append(names, n)
	}
	sort.Strings(names)
	nPub := 0
	for _, n := range names {
		why := publishes(wf.Jobs[n])
		if why == "" {
			continue
		}
		nPub++
		anc := ancestors(wf, n)
		gated := wf.Jobs[n].environment() != ""
		have := map[string]bool{}
		for a := range anc {
			gated = gated || wf.Jobs[a].environment() != ""
			for label, re := range map[string]*regexp.Regexp{"security audit": reSecAuditCall, "image scan of the staged digests": reTrivyImage, "release configuration check": reExampleEnv} {
				if jobMatches(wf.Jobs[a], re) {
					have[label] = true
				}
			}
		}
		if !gated {
			t.Errorf("job %s %s with no approval: neither it nor a job it needs has an environment", n, why)
		}
		for _, label := range []string{"security audit", "image scan of the staged digests", "release configuration check"} {
			if !have[label] {
				t.Errorf("job %s %s without depending on the %s", n, why, label)
			}
		}
	}
	if nPub == 0 {
		t.Fatal("no publishing job found: the markers no longer describe release.yml")
	}
	// The verification and approval stages publish nothing themselves.
	for _, n := range names {
		j := wf.Jobs[n]
		if jobMatches(j, reTrivyImage) || jobMatches(j, reSecAuditCall) || jobMatches(j, reExampleEnv) {
			if why := publishes(j); why != "" {
				t.Errorf("verification job %s also %s", n, why)
			}
		}
	}
}

func TestXSubReleaseWorkflowNeverCreatesOrMovesTags(t *testing.T) {
	wf := loadReleaseWorkflow(t)
	for n, j := range wf.Jobs {
		for _, s := range j.Steps {
			if reGitTag.MatchString(s.Run) {
				t.Errorf("job %s step %q runs git tag/push: tags are created by the owner, never by the workflow", n, s.Name)
			}
		}
	}
}
