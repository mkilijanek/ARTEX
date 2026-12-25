package server

import (
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/mkilijanek/artex/sandbox"
)

// Issue 77, acceptance criterion 11: the user documentation states the roles, the upgrade notes and the limits. The
// facts that the page names are the ones the code enforces, so this test keeps the page from drifting: a tool,
// a workspace directory, a switch or an error code that changes in code has to change in docs/user-accounts.md.
func TestUserAccountsDocumentationNamesWhatTheCodeEnforces(t *testing.T) {
	raw, err := os.ReadFile("../docs/user-accounts.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	var want []string
	for name := range platformApprovalTools {
		want = append(want, name)
	}
	for dir := range wsAnalystDirs {
		want = append(want, "`"+dir+"`")
	}
	want = append(want, sandbox.EnvAdminLab, envAllowAnalystsWithoutIsolation, codeIsolationNotActive, codeForbiddenRole, codePasswordChangeRequired,
		"route_classes.txt", "5008_users.sql", "reset-password.sh", "tool-isolation.md")
	sort.Strings(want)
	for _, w := range want {
		if !strings.Contains(doc, w) {
			t.Errorf("docs/user-accounts.md does not mention %s", w)
		}
	}
	readme, err := os.ReadFile("../README.md")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(readme), "docs/user-accounts.md") {
		t.Error("README.md does not link docs/user-accounts.md")
	}
	for _, link := range []string{"design-analyst-accounts.md", "schema-upgrade.md", "tool-isolation.md"} {
		if _, err := os.Stat("../docs/" + link); err != nil {
			t.Errorf("docs/user-accounts.md links %s: %v", link, err)
		}
	}
}

// #673 (Q5): the operator page names the LAB switch, every deployment mode and the refusal codes the code uses, so an
// unsafe configuration is documented as what it is.
func TestToolIsolationDocumentationNamesTheDeploymentModes(t *testing.T) {
	raw, err := os.ReadFile("../docs/tool-isolation.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	for _, w := range []string{sandbox.EnvAdminLab + "=1", "`" + string(sandbox.DeploymentMultiUser) + "`", "`" + string(sandbox.DeploymentAdminOnly) + "`",
		"`" + string(sandbox.DeploymentAdminLab) + "`", "`" + string(sandbox.DeploymentRestricted) + "`", sandbox.ErrExecutionNotIsolated.Error(),
		codeIsolationNotActive, "not a secure multi-user deployment", "multi_user_supported"} {
		if !strings.Contains(doc, w) {
			t.Errorf("docs/tool-isolation.md does not mention %s", w)
		}
	}
}
