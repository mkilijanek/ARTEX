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
//   - every publishing job runs only after the owner's approval: it, or a job it transitively needs, runs in the
//     protected environment release-publish (the preflight job checks that it has a required reviewer); any other
//     environment name would be created on first use without protection;
//   - every publishing job transitively needs the verification of what it publishes: the security audit
//     (security-audit.yml), an image scan of the staged digests (trivy image) and the release configuration check
//     (example-deployment/example.env pins the version);
//   - those verification and approval jobs publish nothing themselves;
//   - the workflow never creates, moves or pushes a tag, anywhere in a run script (after && ; || | or a line
//     continuation, inside $( ) or a group): git tag (other than listing/verifying), git push, gh release create without
//     --verify-tag or with --target, gh api writes to git/refs or git/tags, github-script createRef/updateRef/createTag.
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

// releaseApprovalEnv is the environment whose required reviewer is the owner's publication GO.
const releaseApprovalEnv = "release-publish"

var (
	reReleaseCLI   = regexp.MustCompile(`\bgh\s+release\s+(create|edit|upload)\b`)
	rePromote      = regexp.MustCompile(`promote-digests\.sh\s+release\b`)
	rePushCLI      = regexp.MustCompile(`(?m)^\s*(docker\s+push|crane\s+(copy|cp|tag|push)|oras\s+push|skopeo\s+copy)\b|imagetools\s+create\b`)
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
		gated := wf.Jobs[n].environment() == releaseApprovalEnv
		have := map[string]bool{}
		for a := range anc {
			gated = gated || wf.Jobs[a].environment() == releaseApprovalEnv
			for label, re := range map[string]*regexp.Regexp{"security audit": reSecAuditCall, "image scan of the staged digests": reTrivyImage, "release configuration check": reExampleEnv} {
				if jobMatches(wf.Jobs[a], re) {
					have[label] = true
				}
			}
		}
		if !gated {
			t.Errorf("job %s %s with no approval: neither it nor a job it needs runs in environment %s", n, why, releaseApprovalEnv)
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
			if cmd := tagWrite(s.Run); cmd != "" {
				t.Errorf("job %s step %q runs %q: tags are created by the owner, never by the workflow", n, s.Name, cmd)
			}
			if strings.Contains(s.Uses, "github-script") && reScriptRef.MatchString(withString(s, "script")) {
				t.Errorf("job %s step %q writes a git ref or tag through the API (github-script)", n, s.Name)
			}
		}
	}
}

// TestXSubTagWriteDetector pins the detector on synthetic scripts, so a weaker matcher cannot pass the check above.
func TestXSubTagWriteDetector(t *testing.T) {
	writes := []string{
		"git tag v1.0.0m",
		"git tag -f v1.0.0m",
		"git tag -s -F msg.txt v1.0.0m",
		"git tag -d v1.0.0m",
		"make dist && git tag v1",
		"true; git tag -f v1",
		"false || git push origin v1",
		"echo x | git push --tags",
		"git push --follow-tags origin main",
		"git push origin refs/tags/v1",
		"git push origin +v1:v1",
		"git push origin :refs/tags/v1",
		"git -C src tag v1",
		"git -c user.name=x tag v1",
		"FOO=1 git tag v1",
		"sudo git tag v1",
		"if true; then git tag v1; fi",
		"x=$(git tag v1)",
		"{ git tag v1; }",
		"(cd src && git tag v1)",
		"echo a \\\n  && git tag v1",
		"gh release create v1 --notes x",
		"gh release create v1 --verify-tag --target main",
		"gh release create v1 --target=abc123",
		"gh api repos/o/r/git/refs -f ref=refs/tags/v1 -f sha=abc",
		"gh api -X PATCH repos/o/r/git/refs/tags/v1 -f sha=abc",
		"gh api --method POST repos/o/r/git/tags -f tag=v1",
	}
	keeps := []string{
		"git fetch -q --no-tags origin +refs/tags/v1:refs/tags/v1",
		"git tag -l 'v*'",
		"git tag --list",
		"git tag -v v1",
		"git for-each-ref refs/tags/v1",
		"git describe --tags --abbrev=0",
		"git log --merges",
		"git ls-remote origin refs/tags/v1",
		"# git tag v1 (a comment)",
		"echo build # then git push --tags",
		`echo "::error::needs an annotated, signed tag (git tag -s)"; exit 1`,
		`echo 'never git push --tags here'`,
		"gh release create v1 --verify-tag --draft --title v1",
		"gh release edit v1 --draft=false --latest",
		"gh api repos/o/r/git/refs/tags/v1",
		"./build.sh --target linux/amd64",
	}
	for _, sc := range writes {
		if tagWrite(sc) == "" {
			t.Errorf("tag write not detected: %q", sc)
		}
	}
	for _, sc := range keeps {
		if got := tagWrite(sc); got != "" {
			t.Errorf("read-only command flagged as a tag write: %q (%q)", sc, got)
		}
	}
	if !reScriptRef.MatchString("await github.rest.git.createRef({ref: 'refs/tags/v1'})") {
		t.Error("github-script createRef not detected")
	}
}

var (
	reScriptRef  = regexp.MustCompile(`\b(createRef|updateRef|createTag|deleteRef)\b`)
	reCmdPrefix  = regexp.MustCompile(`^(?:(?:sudo|env|command|exec|time|nohup|then|do|else|elif|if|while|until|!)\s+|[A-Za-z_][A-Za-z0-9_]*=\S*\s+)*`)
	reGitGlobals = regexp.MustCompile(`^git((?:\s+(?:-C|-c|--git-dir|--work-tree|--namespace)(?:\s+|=)\S+|\s+--no-pager|\s+--bare)*)\s+(\S+)(.*)$`)
	reTagList    = regexp.MustCompile(`^\s*(-l|--list|-v|--verify|--contains|--no-contains|--points-at|--merged|--no-merged|-n\d*|--column|--sort)\b`)
	reGhRelease  = regexp.MustCompile(`^gh\s+release\s+create\b(.*)$`)
	reGhAPI      = regexp.MustCompile(`^gh\s+api\b(.*)$`)
	reAPIGitRefs = regexp.MustCompile(`\bgit/(refs|tags)\b`)
	reAPIWrite   = regexp.MustCompile(`(?:^|\s)(-X|--method)(?:\s+|=)(POST|PATCH|PUT|DELETE)\b|(?:^|\s)(-f|-F|--field|--raw-field|--input)(?:\s|=)`)
)

// tagWrite returns the first command in a run script that creates, moves, deletes or pushes a tag, or "".
func tagWrite(script string) string {
	for _, cmd := range shellCommands(script) {
		c := strings.TrimSpace(reCmdPrefix.ReplaceAllString(cmd, ""))
		if m := reGitGlobals.FindStringSubmatch(c); m != nil {
			switch sub, rest := m[2], m[3]; sub {
			case "tag":
				if !reTagList.MatchString(rest) {
					return cmd
				}
			case "push":
				return cmd
			}
		}
		if m := reGhRelease.FindStringSubmatch(c); m != nil {
			args := " " + m[1] + " "
			if !strings.Contains(args, " --verify-tag ") || strings.Contains(args, " --target") {
				return cmd
			}
		}
		if m := reGhAPI.FindStringSubmatch(c); m != nil && reAPIGitRefs.MatchString(m[1]) && reAPIWrite.MatchString(m[1]) {
			return cmd
		}
	}
	return ""
}

// shellCommands splits a bash script into simple commands: comments are dropped, quoted text is replaced by a
// placeholder (a quoted word is an argument, never a command, so "git tag" inside an echo is not one), line
// continuations are joined, and the script is cut at newlines, ; & | ( ) { } and the start of $( and backticks.
func shellCommands(script string) []string {
	var out []string
	var cur strings.Builder
	flush := func() {
		if s := strings.TrimSpace(cur.String()); s != "" {
			out = append(out, s)
		}
		cur.Reset()
	}
	rs := []rune(script)
	for i := 0; i < len(rs); i++ {
		c := rs[i]
		switch {
		case c == '\\' && i+1 < len(rs):
			if rs[i+1] != '\n' {
				cur.WriteRune(rs[i+1])
			} else {
				cur.WriteRune(' ')
			}
			i++
		case c == '\'':
			for i++; i < len(rs) && rs[i] != '\''; i++ {
			}
			cur.WriteString("Q")
		case c == '"':
			for i++; i < len(rs) && rs[i] != '"'; i++ {
				if rs[i] == '\\' {
					i++
				}
			}
			cur.WriteString("Q")
		case c == '#' && (cur.Len() == 0 || strings.HasSuffix(cur.String(), " ") || strings.HasSuffix(cur.String(), "\t")):
			for i+1 < len(rs) && rs[i+1] != '\n' {
				i++
			}
		case strings.ContainsRune("\n;&|(){}`", c):
			flush()
		case c == '$' && i+1 < len(rs) && rs[i+1] == '(':
			flush()
			i++
		default:
			cur.WriteRune(c)
		}
	}
	flush()
	return out
}
