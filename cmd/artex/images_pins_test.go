package main

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// #842 (GHSA-h7g8 class, after #886): every base image of the shipped Dockerfiles and the
// PostgreSQL image of the compose files is pinned by digest, and one tag resolves to one digest
// in every file, so no image builds or runs from a moving tag and no file lags behind another.

var (
	fromRef   = regexp.MustCompile(`^FROM\s+(?:--platform=\S+\s+)?(\S+)`)
	imageRef  = regexp.MustCompile(`^\s*image:\s*(\S+)`)
	digestRef = regexp.MustCompile(`^([a-z0-9./_-]+(?::[A-Za-z0-9._-]+)?)@(sha256:[0-9a-f]{64})$`)
	stageName = regexp.MustCompile(`(?i)\sAS\s+(\S+)`)
)

// pinnedRefs checks refs and records tag -> digest; refs of an earlier stage are skipped. It
// returns the problems it found.
func pinnedRefs(where string, refs []string, stages map[string]bool, seen map[string]string) []string {
	var bad []string
	for _, ref := range refs {
		if stages[ref] {
			continue
		}
		m := digestRef.FindStringSubmatch(ref)
		if m == nil {
			bad = append(bad, where+": "+ref+" is not [tag]@sha256:<64 hex>")
			continue
		}
		if prev, ok := seen[m[1]]; ok && prev != m[2] {
			bad = append(bad, where+": "+m[1]+" is pinned to "+m[2]+" here and "+prev+" elsewhere")
		}
		seen[m[1]] = m[2]
	}
	return bad
}

func TestBaseAndDatabaseImagesArePinnedByDigest(t *testing.T) {
	seen := map[string]string{}
	files, _ := filepath.Glob("../../Dockerfile*")
	files = append(files, "../../docker/base/Dockerfile", "../../docker/signal/Dockerfile")
	if len(files) < 6 {
		t.Fatalf("Dockerfiles: %v", files)
	}
	for _, f := range files {
		stages := map[string]bool{}
		var refs []string
		for _, line := range codeLines(t, f) {
			m := fromRef.FindStringSubmatch(strings.TrimSpace(line))
			if m == nil {
				continue
			}
			refs = append(refs, m[1])
			for _, e := range pinnedRefs(f, []string{m[1]}, stages, seen) {
				t.Error(e)
			}
			if s := stageName.FindStringSubmatch(line); s != nil {
				stages[s[1]] = true
			}
		}
		if len(refs) == 0 {
			t.Errorf("%s: no FROM", f)
		}
	}
	for _, f := range []string{"../../docker-compose.yml", "../../example-deployment/docker-compose.yml"} {
		var pg []string
		for _, line := range codeLines(t, f) {
			m := imageRef.FindStringSubmatch(line)
			if m == nil || !strings.Contains(m[1], "postgres") {
				continue
			}
			ref := m[1]
			// ${POSTGRES_IMAGE:-default}: the default is what runs unless the operator overrides it.
			if inner, ok := strings.CutPrefix(ref, "${POSTGRES_IMAGE:-"); ok {
				ref = strings.TrimSuffix(inner, "}")
			}
			pg = append(pg, ref)
		}
		if len(pg) != 1 {
			t.Fatalf("%s: postgres images %v, want one", f, pg)
		}
		for _, e := range pinnedRefs(f, pg, nil, seen) {
			t.Error(e)
		}
	}
}

// The check itself catches the faulty shapes: a bare tag, a short digest, an older digest of the
// same tag in another file.
func TestPinCheckCatchesMutations(t *testing.T) {
	d1 := "sha256:" + strings.Repeat("a", 64)
	d2 := "sha256:" + strings.Repeat("b", 64)
	for name, refs := range map[string][]string{
		"bare tag":     {"postgres:16-alpine"},
		"short digest": {"postgres:16-alpine@sha256:abc"},
		"tag only ref": {"postgres@sha256:" + strings.Repeat("A", 64)},
		"two digests":  {"debian:bookworm-slim@" + d1, "debian:bookworm-slim@" + d2},
	} {
		if len(pinnedRefs(name, refs, nil, map[string]string{})) == 0 {
			t.Errorf("%s: %v passed the check", name, refs)
		}
	}
	if bad := pinnedRefs("ok", []string{"debian:bookworm-slim@" + d1, "debian:bookworm-slim@" + d1, "build"}, map[string]bool{"build": true}, map[string]string{}); len(bad) != 0 {
		t.Errorf("a pinned, consistent set failed the check: %v", bad)
	}
}
