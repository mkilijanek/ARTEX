package server

import (
	"net/http"
	"path/filepath"
	"strings"

	"github.com/mkilijanek/artex/traffic"
)

// The file manager works on the whole data directory as the server, which runs as root under tool isolation. Parts
// of that directory are the server's own state, which it replays or trusts on its own authority: the traffic
// store's CA key, index, blobs and delete journals; archive packages with their staging and restore journals;
// export staging; hidden server directories (.isolation, .delete-staging); the evidence key in secrets. A change
// there through the file manager would be a change made by the server (GHSA-m4h4-qcv8-x4c8,
// GHSA-fqvh-fxhq-4wxf, GHSA-8539-g4w3-pxwv), so those paths are never served, not even to the administrator.
//
// Server records that the panel also shows (traffic host trees, the CA certificate published for tools, evidence,
// transcripts) stay readable for the administrator, but the file manager does not change them.

// wsInternalDirs are top-level data directories the file manager never serves. Hidden top-level entries and the
// traffic store's own directories are internal as well (see wsInternal).
var wsInternalDirs = []string{"archives", "export-staging"}

// wsReadOnlyDirs are top-level data directories the file manager lists and reads but does not change.
var wsReadOnlyDirs = []string{"traffic", "public", "evidence", "transcripts"}

func wsFoldIn(name string, list []string) bool {
	for _, d := range list {
		if strings.EqualFold(name, d) {
			return true
		}
	}
	return false
}

// wsInternal reports whether rel (cleaned, relative to the data directory) is, or lies under, server-internal state.
// Names are compared without regard to case, so a case-insensitive file system cannot reach them by another spelling.
func wsInternal(rel string) bool {
	if rel == "." || rel == "" {
		return false
	}
	parts := strings.Split(filepath.ToSlash(rel), "/")
	top := parts[0]
	if strings.HasPrefix(top, ".") || wsIsServerSecretDir(top) || wsFoldIn(top, wsInternalDirs) {
		return true
	}
	return strings.EqualFold(top, "traffic") && len(parts) > 1 && traffic.IsStoreDirName(parts[1])
}

// wsReadOnly reports whether rel lies in a directory of server records that the file manager does not change. The
// directory itself counts, so it cannot be deleted as a whole either.
func wsReadOnly(rel string) bool {
	top := wsTopLevel(rel)
	return top != "" && wsFoldIn(top, wsReadOnlyDirs)
}

func wsRefuseInternal(w http.ResponseWriter) {
	writeJSON(w, http.StatusForbidden, map[string]any{"error": "This directory is managed by the server and is not available in the file manager", "code": "workspace_internal"})
}

// wsWritable answers 403 and returns false when a change at rel is not allowed for anyone: internal state, or a
// directory of server records.
func wsWritable(w http.ResponseWriter, rel string) bool {
	if wsInternal(rel) {
		wsRefuseInternal(w)
		return false
	}
	if wsReadOnly(rel) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "This directory holds server records and is read-only in the file manager", "code": "workspace_read_only"})
		return false
	}
	return true
}
