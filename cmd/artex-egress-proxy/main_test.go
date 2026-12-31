package main

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/artex/sandbox"
)

// A wrong ARTEX_EGRESS_UPSTREAM stops the start, and the log does not show the value.
func TestInvalidEgressUpstreamStopsTheStart(t *testing.T) {
	if os.Getenv("ARTEX_TEST_AS_BIN") == "1" {
		main()
		return
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestInvalidEgressUpstreamStopsTheStart$")
	cmd.Env = append(os.Environ(), "ARTEX_TEST_AS_BIN=1", "ARTEX_TASK_ID=t", "ARTEX_EGRESS_LOG_PATH="+t.TempDir()+"/egress.jsonl", sandbox.EnvEgressUpstream+"=http://u:s3cret@proxy.test:1080")
	out, err := cmd.CombinedOutput()
	if err == nil || ctx.Err() != nil || !strings.Contains(string(out), "invalid "+sandbox.EnvEgressUpstream) || strings.Contains(string(out), "s3cret") {
		t.Fatalf("%v\n%s", err, out)
	}
}
