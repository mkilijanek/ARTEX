package sandbox

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// docker/profiles/check-profile.sh rebuilds the environment of a panel tool process from its own
// copy of passEnv. If the two lists drift, the profile check tests an environment the server does
// not build (issue 575: NODE_PATH set in the image but dropped by ToolEnv is exactly that case).
func TestProfileCheckMirrorsPassEnv(t *testing.T) {
	b, err := os.ReadFile("../docker/profiles/check-profile.sh")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^PANEL_PASS_ENV="([^"]*)"$`).FindSubmatch(b)
	if m == nil {
		t.Fatal("check-profile.sh has no PANEL_PASS_ENV line")
	}
	got := strings.Fields(string(m[1]))
	if strings.Join(got, " ") != strings.Join(passEnv, " ") {
		t.Errorf("PANEL_PASS_ENV in check-profile.sh differs from passEnv:\n script: %v\n passEnv: %v", got, passEnv)
	}
	for _, want := range []string{"HOME=" + ToolHome, "USER=" + ToolUser, "LOGNAME=" + ToolUser, "TMPDIR=/tmp"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("check-profile.sh does not set %s for the panel profile", want)
		}
	}
	if !strings.Contains(string(b), "TOOL_NODE_PATH="+ToolNodePath) {
		t.Errorf("check-profile.sh TOOL_NODE_PATH is not ToolNodePath (%s)", ToolNodePath)
	}
	if !strings.Contains(string(b), "TOOL_PATH="+ToolPath) {
		t.Errorf("check-profile.sh TOOL_PATH is not ToolPath (%s)", ToolPath)
	}
}
