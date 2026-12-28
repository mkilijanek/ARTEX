package sandbox

import (
	"net/http"
	"strings"
	"testing"
)

// A sibling's cancelled exec removed the shared worker: the next exec gets 409 before its command starts and is retried
// once on a new worker.
func TestExecIsRetriedOnceWhenTheWorkerIsGone(t *testing.T) {
	for refusals, wantErr := range []bool{false, false, true} {
		d := &recoverDocker{running: map[string]bool{}}
		execs := 0
		b := recoveredBackend(t, d)
		b.http = newFakeDockerBackend(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/exec") {
				if execs++; execs <= refusals {
					http.Error(w, `{"message":"container is not running"}`, http.StatusConflict)
					return
				}
			}
			d.ServeHTTP(w, r)
		})).http
		_, err := b.Exec(t.Context(), "task-1", recoverExecReq)
		if (err != nil) != wantErr || execs != min(refusals+1, 2) {
			t.Errorf("%d refusals: %d execs, error %v", refusals, execs, err)
		}
	}
}
