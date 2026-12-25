package main

import (
	"os"
	"strings"
	"testing"
)

// The agent session gate (#673) lets an inactive isolation through, because only package tests run without one. That
// holds only while the server activates isolation, and stops when activation fails, before it builds the manager
// (which starts tasks and sessions). This pins that order.
func TestServerActivatesIsolationBeforeTheManager(t *testing.T) {
	raw, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	activate := strings.Index(src, "iso, err := sandbox.Activate(")
	fail := strings.Index(src, `log.Printf("[isolation] start-up failed: %v", err)`)
	set := strings.Index(src, "sandbox.Set(iso)")
	manager := strings.Index(src, "server.NewManager(")
	if activate < 0 || fail < 0 || set < 0 || manager < 0 {
		t.Fatalf("main.go changed shape: activate=%d fail=%d set=%d manager=%d", activate, fail, set, manager)
	}
	if !(activate < fail && fail < set && set < manager) {
		t.Fatalf("isolation must be activated (and a failure must stop the start) before the manager is built: activate=%d fail=%d set=%d manager=%d", activate, fail, set, manager)
	}
	if !strings.HasPrefix(strings.TrimSpace(src[fail+len(`log.Printf("[isolation] start-up failed: %v", err)`):]), "return 1") {
		t.Fatalf("a failed activation must stop the start")
	}
}
