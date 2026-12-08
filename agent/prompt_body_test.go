package agent

import (
	"context"
	"strings"
	"testing"
)

// A run's own prompt replaces the agent row's template as literal text and still gets the code-owned untrusted tail; an
// empty body changes nothing.
func TestWithPromptBodyReplacesTheBodyOnly(t *testing.T) {
	p := RestrictedProfile{DefaultPrompt: "the default prompt"}
	plain := restrictedSystemFor(context.Background(), "k", p)
	if !strings.Contains(plain, "the default prompt") {
		t.Fatalf("default: %q", plain)
	}
	if got := restrictedSystemFor(WithPromptBody(context.Background(), "  "), "k", p); got != plain {
		t.Error("an empty body changed the prompt")
	}
	own := restrictedSystemFor(WithPromptBody(context.Background(), "run prompt {{.Nope}} [RoE-ID]"), "k", p)
	if !strings.Contains(own, "run prompt {{.Nope}} [RoE-ID]") || strings.Contains(own, "the default prompt") {
		t.Errorf("own prompt: %q", own)
	}
	// Whatever follows the body in the default case follows it here too.
	tail := strings.TrimPrefix(plain, "the default prompt")
	if tail == plain || !strings.HasSuffix(own, tail) {
		t.Errorf("the untrusted-content tail is missing: %q", own)
	}
}
