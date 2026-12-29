package agent

import (
	"os"
	"strings"
	"testing"

	actool "github.com/mkilijanek/Norma/tool"
	"github.com/mkilijanek/artex/sandbox"
)

// The Bash prompt names the worker's runtime profile only when commands run in the worker (issue 575).
func TestBashPromptNamesWorkerProfileOnlyInRequiredMode(t *testing.T) {
	sdk := actool.NewBash().Prompt()
	bash := NewBashTool()

	SetSandboxExecutor(nil)
	if bash.Prompt() != sdk {
		t.Error("without the sandbox the Bash prompt must be the SDK prompt")
	}
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeOff})
	if bash.Prompt() != sdk {
		t.Error("in off mode the Bash prompt must be the SDK prompt")
	}
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired})
	t.Cleanup(func() { SetSandboxExecutor(nil) })
	got := bash.Prompt()
	if !strings.HasPrefix(got, sdk) || !strings.HasSuffix(got, workerProfileNote) {
		t.Error("in required mode the Bash prompt must be the SDK prompt followed by the worker profile note")
	}
	// The session tool list starts from defaultTools; its Bash carries the note too.
	if !strings.HasSuffix(wrapped("Bash").Prompt(), workerProfileNote) {
		t.Error("the Bash tool of defaultTools does not carry the worker profile note in required mode")
	}
}

// Every tool the note says the worker has is supported in docker/profiles/worker.manifest, and every
// tool it says the worker lacks is excluded there; the image check enforces the manifest.
func TestWorkerProfileNoteMatchesManifest(t *testing.T) {
	b, err := os.ReadFile("../docker/profiles/worker.manifest")
	if err != nil {
		t.Fatal(err)
	}
	class := map[string]string{}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) >= 3 && f[1] == "cmd" {
			class[f[2]] = f[0]
		}
	}
	for _, tool := range []string{"bash", "curl", "dig", "nslookup", "git", "ping", "jq", "nc", "nmap", "openssl", "perl", "ps", "python3"} {
		if !strings.Contains(workerProfileNote, " "+tool) {
			t.Errorf("the note does not name %s", tool)
		}
		if class[tool] != "supported" {
			t.Errorf("the note says the worker has %s, the manifest says %q", tool, class[tool])
		}
	}
	// The OpenSSH client is in neither image (#748): the note must not offer it.
	if strings.Contains(workerProfileNote, "ssh") || class["ssh"] != "excluded" {
		t.Errorf("ssh: the note must not name it and the manifest must exclude it (manifest says %q)", class["ssh"])
	}
	for _, tool := range []string{"node", "npm", "npx", "pip", "playwright", "bbot", "nuclei", "httpx", "katana", "ffuf", "dalfox", "sqlmap", "sudo"} {
		if !strings.Contains(workerProfileNote, tool) {
			t.Errorf("the note does not name %s", tool)
		}
		if c := class[tool]; c != "excluded" && c != "unavailable" && c != "prohibited" {
			t.Errorf("the note says the worker lacks %s, the manifest says %q", tool, c)
		}
	}
}
