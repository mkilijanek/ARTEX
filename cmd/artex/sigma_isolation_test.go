package main

import (
	"testing"

	"github.com/mkilijanek/artex/detectvalidate"
	"github.com/mkilijanek/artex/sandbox"
)

// The Sigma compiler gate compares the isolation status main passes in with its own copy of sandbox.Enforced
// (detectvalidate does not import sandbox). A rename of either would refuse the compiler on every server.
func TestSigmaCompilerGateIsolationStatusMatchesTheSandbox(t *testing.T) {
	if detectvalidate.IsolationEnforced != string(sandbox.Enforced) {
		t.Fatalf("detectvalidate.IsolationEnforced %q != sandbox.Enforced %q", detectvalidate.IsolationEnforced, sandbox.Enforced)
	}
}
