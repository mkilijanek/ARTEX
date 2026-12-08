package agent

import (
	"context"
	"strings"
)

type promptBodyKey struct{}

// WithPromptBody makes a restricted agent's turn use body as its prompt in place of the agent row's template (ADR 0018
// section 7: the ASM run's prompt comes from its schedule). The body is literal text: it is not a template, so braces in
// it are not interpreted. It changes the words the model reads and nothing else: the tool list is the profile's, and the
// code-owned untrusted-content tail is still appended. An empty body changes nothing.
func WithPromptBody(ctx context.Context, body string) context.Context {
	if strings.TrimSpace(body) == "" {
		return ctx
	}
	return context.WithValue(ctx, promptBodyKey{}, body)
}

// restrictedSystemFor is restrictedSystem with the run's own prompt body, when the context carries one.
func restrictedSystemFor(ctx context.Context, agentKey string, p RestrictedProfile) string {
	if body, ok := ctx.Value(promptBodyKey{}).(string); ok {
		return addStaticTail(body, untrustedContentTail(body))
	}
	return restrictedSystem(agentKey, p)
}
