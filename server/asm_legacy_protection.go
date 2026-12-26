package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"

	"github.com/mkilijanek/artex/db"
)

// The retention protection of the legacy assets.json originals (#386; owner decisions A of 2026-12-25 and Q-R of
// 2026-12-26 on #675). GET shows what the retention keeps for a schedule:
//   - pending_import: the selection of a pending (refused or not yet run) legacy import (decision A). It is released by
//     the import itself, never by an operator.
//   - truncated_originals: the originals of a schedule imported by v0.8.9m with runs_truncated > 0 (decision Q-R),
//     kept until an admin releases them with POST .../legacy-protection/release, body {"confirm": true}. The release
//     is recorded (operator, time, what was protected) and logged as one [audit] line; from the next prune on, the
//     originals follow retention_runs. exhausted: more originals than limit, all of them still kept.

type asmLegacyProtectionView struct {
	ScheduleID    int64 `json:"schedule_id"`
	PendingImport struct {
		Artifacts int   `json:"artifacts"`
		Bytes     int64 `json:"bytes"`
	} `json:"pending_import"`
	TruncatedOriginals db.ASMLegacyTruncatedProtection `json:"truncated_originals"`
}

func (s *Server) asmGetLegacyProtection(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	id, ok := asmID(w, r)
	if pg == nil || !ok {
		return
	}
	st, err := pg.ASMLegacyTruncatedProtectionState(r.Context(), id)
	if err != nil {
		asmWriteFailure(w, err)
		return
	}
	v := asmLegacyProtectionView{ScheduleID: id, TruncatedOriginals: st}
	if v.PendingImport.Artifacts, v.PendingImport.Bytes, err = pg.ASMLegacyImportProtection(r.Context(), id); err != nil {
		asmWriteFailure(w, err)
		return
	}
	writeJSON(w, 200, v)
}

func (s *Server) asmReleaseLegacyProtection(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	id, ok := asmID(w, r)
	if pg == nil || !ok {
		return
	}
	var body struct {
		Confirm bool `json:"confirm"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
	dec.DisallowUnknownFields()
	operator := operatorSubject(r)
	if err := dec.Decode(&body); err != nil || !body.Confirm {
		// An unconfirmed attempt changes nothing; it is audited like every other attempt (the body is not logged).
		log.Printf("[audit] asm legacy-protection release: schedule=%d operator=%s remote=%s result=unconfirmed",
			id, auditField(operator), auditField(r.RemoteAddr))
		writeErr(w, 400, `the release must be confirmed with the body {"confirm": true}`)
		return
	}
	result := "ok"
	st, err := pg.ReleaseASMLegacyTruncatedProtection(r.Context(), id, operator)
	switch {
	case err == nil:
	case errors.Is(err, db.ErrASMNotFound):
		result = "not_found"
	case errors.Is(err, db.ErrASMLegacyProtectionNotApplicable):
		result = "not_applicable"
	case errors.Is(err, db.ErrASMLegacyProtectionReleased):
		result = "already_released"
	default:
		result = "error"
	}
	// One content-free audit line per attempt: who, which schedule, what was protected, the outcome. On success st is
	// the state after the release, and what was protected is in its release record.
	artifacts, bytes, exhausted := st.Artifacts, st.Bytes, st.Exhausted
	if result == "ok" && st.Release != nil {
		artifacts, bytes = st.Release.Artifacts, st.Release.Bytes
		exhausted = artifacts > int64(db.ASMLegacyTruncatedProtectionLimit)
	}
	log.Printf("[audit] asm legacy-protection release: schedule=%d operator=%s remote=%s runs_truncated=%d artifacts=%d bytes=%d exhausted=%v result=%s",
		id, auditField(operator), auditField(r.RemoteAddr), st.RunsTruncated, artifacts, bytes, exhausted, result)
	switch result {
	case "ok":
		writeJSON(w, 200, st)
	case "not_found":
		writeErr(w, 404, "not found")
	case "not_applicable", "already_released":
		writeErr(w, 409, err.Error())
	default:
		writeErr(w, 500, err.Error())
	}
}

// asmLogTruncatedOriginalsProtection logs, at start, every schedule whose truncated originals are protected (decision
// Q-R), so the state is visible in the admin log view without a query; an exhausted protection says so.
func (s *Server) asmLogTruncatedOriginalsProtection(ctx context.Context) {
	if s.m == nil || s.m.pg == nil {
		return
	}
	list, err := s.m.pg.ASMLegacyTruncatedProtections(ctx)
	if err != nil {
		log.Printf("[asm] legacy protection: listing the protected schedules: %v", err)
		return
	}
	for _, st := range list {
		log.Printf("[asm] legacy protection: schedule=%d imported by v0.8.9m with runs_truncated=%d: retention keeps its %d legacy assets.json originals (%d bytes) until an admin releases them (POST /api/asm/schedules/%d/legacy-protection/release)%s",
			st.ScheduleID, st.RunsTruncated, st.Artifacts, st.Bytes, st.ScheduleID, asmExhaustedNote(st.Exhausted, st.Artifacts))
	}
}

// asmExhaustedNote is the suffix of a protection log line when the protection limit is exceeded.
func asmExhaustedNote(exhausted bool, n int64) string {
	if !exhausted {
		return ""
	}
	return fmt.Sprintf("; EXHAUSTED: %d originals exceed the protection limit of %d, all of them are kept and nothing is deleted; an admin decision is needed", n, db.ASMLegacyTruncatedProtectionLimit)
}
