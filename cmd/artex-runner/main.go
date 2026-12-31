package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/mkilijanek/artex/sandbox"
)

var version = "dev"

func envOr(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func main() {
	token := strings.TrimSpace(os.Getenv(sandbox.EnvRunnerToken))
	if token == "" {
		log.Fatalf("[runner] %s is required (refusing to start unauthenticated)", sandbox.EnvRunnerToken)
	}
	addr := envOr("ARTEX_RUNNER_ADDR", sandbox.DefaultRunnerAddr)
	sock := envOr("DOCKER_SOCK", "/var/run/docker.sock")
	if dh := strings.TrimSpace(os.Getenv("DOCKER_HOST")); strings.HasPrefix(dh, "unix://") {
		sock = strings.TrimPrefix(dh, "unix://")
	}

	wsRoot := envOr(sandbox.EnvWorkspaceRoot, sandbox.DefaultWorkspaceRoot)
	hostWSRoot := envOr("ARTEX_HOST_WORKSPACE_ROOT", wsRoot)
	auditRoot := envOr(sandbox.EnvAuditRoot, sandbox.DefaultAuditRoot)
	hostAuditRoot := envOr("ARTEX_HOST_AUDIT_ROOT", auditRoot)
	// Checked here, so that a wrong value stops the runner and not every task's egress proxy later.
	upstream := strings.TrimSpace(os.Getenv(sandbox.EnvEgressUpstream))
	if upstream != "" {
		_, where, err := sandbox.NewUpstreamDialer(upstream)
		if err != nil {
			log.Fatalf("[runner] invalid %s: %v", sandbox.EnvEgressUpstream, err)
		}
		log.Printf("[runner] tasks reach public targets via upstream socks5 %s, private ones in scope directly", where)
	}
	backend := sandbox.NewDockerBackend(sandbox.DockerConfig{
		SocketPath:        sock,
		WorkerImage:       envOr(sandbox.EnvWorkerImage, sandbox.DefaultWorkerImage),
		ProxyImage:        envOr(sandbox.EnvProxyImage, sandbox.DefaultProxyImage),
		WorkspaceRoot:     wsRoot,
		HostWorkspaceRoot: hostWSRoot,
		AuditRoot:         auditRoot,
		HostAuditRoot:     hostAuditRoot,
		TaskNetPrefix:     envOr(sandbox.EnvTaskNetPrefix, sandbox.DefaultTaskNetPrefix),
		EgressNet:         envOr(sandbox.EnvEgressNet, sandbox.DefaultEgressNet),
		EgressUpstream:    upstream,
	})

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if n, err := backend.Recover(ctx); err != nil {
		// Serve anyway (every other task stays available), but Kill and Delete of a task the runner does not know
		// answer "unconfirmed" instead of "not found" until a retry succeeds.
		log.Printf("[runner] startup container recovery failed, retrying in the background: %v", err)
		go backend.RetryRecover(ctx, 2*time.Second, time.Minute)
	} else {
		log.Printf("[runner] recovered %d managed task container(s) by label", n)
	}

	rs, err := sandbox.NewRunnerServer(token, version, backend)
	if err != nil {
		log.Fatalf("[runner] init failed: %v", err)
	}
	srv := &http.Server{
		Addr:              addr,
		Handler:           rs.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		log.Printf("[runner] listening on %s (version=%s)", addr, version)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("[runner] serve failed: %v", err)
		}
	}()

	<-ctx.Done()
	log.Printf("[runner] shutting down")
	sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = srv.Shutdown(sctx)
}
