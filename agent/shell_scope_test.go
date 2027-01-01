package agent

import "testing"

// Every session's hooks name a scope of their own for the guard's interactive-shell line state, so the shell ids of
// two sessions sharing a task's guard (both start at sh_1) are not one shell (GHSA-x74w-mcqq-g9jv).
func TestSessionHooksHaveDistinctShellScopes(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 100; i++ {
		h := newGuardHooks(nil, SessionInfo{Kind: "worker"})
		if h.shellScope == "" || seen[h.shellScope] {
			t.Fatalf("shell scope %q is empty or repeated", h.shellScope)
		}
		seen[h.shellScope] = true
	}
}
