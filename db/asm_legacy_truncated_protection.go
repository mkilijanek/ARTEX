package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Retention protection of the originals of schedules imported by v0.8.9m with runs_truncated > 0 (owner decision Q-R of
// 2026-12-26 on #675, option 1).
//
// v0.8.9m imported a schedule even when some of its legacy assets.json were cut at their cap: it skipped those runs,
// counted them in runs_truncated and wrote the marker (decision Q1 keeps such markers and rows as they are). Without
// this protection the retention of PruneASMArtifacts would delete the cut originals, and the other legacy originals of
// the schedule, as they leave the retention window: an automatic, silent deletion of data the owner has not decided on.
//
//   - What is protected: the assets.json of every legacy run (the definition of asmLegacyRuns: ended, no coverage
//     marker, no observation of a source other than legacy_import, an assets.json) of a schedule whose marker has
//     counts.runs_truncated > 0, until the protection is released. Both the cut originals (never imported) and the
//     imported ones are kept. findings.json and actions.log follow retention_runs as before. Legacy runs are never
//     created again (every run of this release has a coverage marker), so the protected set cannot grow.
//   - The limit (ASMLegacyTruncatedProtectionLimit, 500 per schedule, the bound of the pending import's protection)
//     is not a cut-off: a schedule with more protected originals than the limit keeps all of them and is reported as
//     exhausted (the prune report, a log line at every prune and at every start, GET
//     /api/asm/schedules/{id}/legacy-protection). Nothing protected is deleted because of the limit; the operator decides.
//   - Release: only ReleaseASMLegacyTruncatedProtection, the explicit admin action POST
//     /api/asm/schedules/{id}/legacy-protection/release, which records who released it, when, and what was protected
//     at that moment, and is logged as an audit line. From the next prune on, the schedule's originals follow
//     retention_runs. The release is kept in the settings table (one key per schedule, no schema change under the
//     freeze), so it and the protection itself (derived from the marker) persist across restarts and upgrades.
//   - Deleting the schedule deletes its runs and artifacts as before: that is itself an explicit admin action.

// ASMLegacyTruncatedProtectionLimit is the number of protected originals per schedule above which the protection is
// reported as exhausted (and still deletes nothing).
const ASMLegacyTruncatedProtectionLimit = 500

// asmLegacyProtectionReleaseKey is the settings key that records the release of the protection of one schedule.
const asmLegacyProtectionReleaseKey = "asm_legacy_truncated_protection_released:"

var (
	// ErrASMLegacyProtectionNotApplicable: the schedule has no protection to release (no marker with
	// runs_truncated > 0; a pending import's protection is released only by its import).
	ErrASMLegacyProtectionNotApplicable = errors.New("asm legacy protection: the schedule has no protection of truncated originals to release (no v0.8.9m import marker with runs_truncated > 0)")
	// ErrASMLegacyProtectionReleased: the protection was released already.
	ErrASMLegacyProtectionReleased = errors.New("asm legacy protection: already released")
)

// asmLegacyTruncatedOriginalsSQL selects the protected originals of a schedule (id and size of their assets.json): the
// legacy runs of a schedule whose import marker has runs_truncated > 0 and whose protection is not released. No LIMIT:
// see the limit above. sched is the placeholder of the schedule id (a bigint).
func asmLegacyTruncatedOriginalsSQL(sched string) string {
	return fmt.Sprintf(`SELECT r.id, la.size FROM asm_runs r JOIN asm_run_artifacts la ON la.run_id = r.id AND la.name = 'assets.json'
  WHERE r.schedule_id = %[1]s AND r.status NOT IN ('%[2]s', '%[3]s')
    AND EXISTS (SELECT 1 FROM asm_legacy_imports i WHERE i.schedule_id = %[1]s AND COALESCE((i.counts->>'runs_truncated')::bigint, 0) > 0)
    AND NOT EXISTS (SELECT 1 FROM settings st WHERE st.key = '%[5]s' || (%[1]s::bigint)::text)
    AND NOT EXISTS (SELECT 1 FROM asm_run_coverage_totals t WHERE t.run_id = r.id)
    AND NOT EXISTS (SELECT 1 FROM asm_observations o WHERE o.schedule_id = r.schedule_id AND o.run_id = r.id AND o.source <> '%[4]s')`,
		sched, ASMRunQueued, ASMRunRunning, ASMLegacyImportSource, asmLegacyProtectionReleaseKey)
}

// ASMLegacyProtectionRelease records the release of the protection of one schedule.
type ASMLegacyProtectionRelease struct {
	ReleasedBy    string    `json:"released_by"`
	ReleasedAt    time.Time `json:"released_at"`
	RunsTruncated int64     `json:"runs_truncated"`
	Artifacts     int64     `json:"artifacts"` // protected originals at the release
	Bytes         int64     `json:"bytes"`
}

// ASMLegacyTruncatedProtection is the state of the protection of one schedule.
type ASMLegacyTruncatedProtection struct {
	ScheduleID int64 `json:"schedule_id"`
	// Imported: the schedule has its import marker. RunsTruncated is the marker's counter (v0.8.9m markers only).
	Imported      bool  `json:"imported"`
	RunsTruncated int64 `json:"runs_truncated"`
	// Protected: RunsTruncated > 0 and not released. Artifacts and Bytes are the originals retention keeps for it.
	Protected bool  `json:"protected"`
	Artifacts int64 `json:"artifacts"`
	Bytes     int64 `json:"bytes"`
	Limit     int   `json:"limit"`
	// Exhausted: more protected originals than Limit. All of them are still kept; the operator decides.
	Exhausted bool                        `json:"exhausted"`
	Release   *ASMLegacyProtectionRelease `json:"release,omitempty"`
}

// ASMLegacyTruncatedProtectionState returns the state of the protection of a schedule. ErrASMNotFound when the schedule
// does not exist.
func (d *DB) ASMLegacyTruncatedProtectionState(ctx context.Context, scheduleID int64) (ASMLegacyTruncatedProtection, error) {
	return asmLegacyTruncatedProtectionState(ctx, d, scheduleID)
}

func asmLegacyTruncatedProtectionState(ctx context.Context, q asmLegacyQuerier, scheduleID int64) (ASMLegacyTruncatedProtection, error) {
	st := ASMLegacyTruncatedProtection{ScheduleID: scheduleID, Limit: ASMLegacyTruncatedProtectionLimit}
	var truncated sql.NullInt64
	var marked bool
	var release sql.NullString
	err := q.QueryRowContext(ctx, `SELECT i.schedule_id IS NOT NULL, COALESCE((i.counts->>'runs_truncated')::bigint, 0),
  (SELECT value FROM settings WHERE key = $2 || s.id::text)
FROM asm_schedules s LEFT JOIN asm_legacy_imports i ON i.schedule_id = s.id WHERE s.id = $1`,
		scheduleID, asmLegacyProtectionReleaseKey).Scan(&marked, &truncated, &release)
	if errors.Is(err, sql.ErrNoRows) {
		return st, ErrASMNotFound
	} else if err != nil {
		return st, err
	}
	st.Imported, st.RunsTruncated = marked, truncated.Int64
	if release.Valid {
		var rel ASMLegacyProtectionRelease
		if err := json.Unmarshal([]byte(release.String), &rel); err != nil {
			// A release key that does not parse still releases (the prune tests only for the key); report what is known.
			rel = ASMLegacyProtectionRelease{}
		}
		st.Release = &rel
	}
	if err := q.QueryRowContext(ctx, `SELECT count(*), COALESCE(sum(size), 0) FROM (`+asmLegacyTruncatedOriginalsSQL("$1")+`) p`, scheduleID).
		Scan(&st.Artifacts, &st.Bytes); err != nil {
		return st, err
	}
	st.Protected = st.Imported && st.RunsTruncated > 0 && st.Release == nil
	st.Exhausted = st.Protected && st.Artifacts > int64(st.Limit)
	return st, nil
}

// ASMLegacyTruncatedProtections returns the state of every schedule whose protection is in force, in id order.
func (d *DB) ASMLegacyTruncatedProtections(ctx context.Context) ([]ASMLegacyTruncatedProtection, error) {
	rows, err := d.QueryContext(ctx, `SELECT i.schedule_id FROM asm_legacy_imports i
WHERE COALESCE((i.counts->>'runs_truncated')::bigint, 0) > 0
  AND NOT EXISTS (SELECT 1 FROM settings st WHERE st.key = $1 || i.schedule_id::text)
ORDER BY i.schedule_id`, asmLegacyProtectionReleaseKey)
	if err != nil {
		return nil, err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]ASMLegacyTruncatedProtection, 0, len(ids))
	for _, id := range ids {
		st, err := d.ASMLegacyTruncatedProtectionState(ctx, id)
		if errors.Is(err, ErrASMNotFound) {
			continue // deleted meanwhile
		} else if err != nil {
			return nil, err
		}
		out = append(out, st)
	}
	return out, nil
}

// ReleaseASMLegacyTruncatedProtection releases the protection of a schedule: the explicit admin action of decision Q-R.
// operator is the authenticated account that releases it and must not be empty. It records the release (operator,
// time, what was protected) in one transaction, under a lock on the schedule's marker, and returns the state after
// the release (not protected, Release set; on a refusal, the state as read). ErrASMNotFound, ErrASMLegacyProtectionNotApplicable, ErrASMLegacyProtectionReleased.
func (d *DB) ReleaseASMLegacyTruncatedProtection(ctx context.Context, scheduleID int64, operator string) (st ASMLegacyTruncatedProtection, err error) {
	operator = strings.TrimSpace(operator)
	if operator == "" {
		return st, errors.New("asm legacy protection: the release needs an authenticated operator")
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return st, err
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()
	// Lock the marker row (if any) so two releases serialize.
	if _, err = tx.ExecContext(ctx, `SELECT 1 FROM asm_legacy_imports WHERE schedule_id = $1 FOR UPDATE`, scheduleID); err != nil {
		return st, err
	}
	if st, err = asmLegacyTruncatedProtectionState(ctx, tx, scheduleID); err != nil {
		return st, err
	}
	switch {
	case st.Release != nil:
		err = ErrASMLegacyProtectionReleased
		return st, err
	case !st.Protected:
		err = ErrASMLegacyProtectionNotApplicable
		return st, err
	}
	rel := ASMLegacyProtectionRelease{ReleasedBy: operator, ReleasedAt: time.Now().UTC().Truncate(time.Microsecond),
		RunsTruncated: st.RunsTruncated, Artifacts: st.Artifacts, Bytes: st.Bytes}
	raw, err := json.Marshal(rel)
	if err != nil {
		return st, err
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO settings(key, value) VALUES ($1, $2) ON CONFLICT (key) DO NOTHING`,
		asmLegacyProtectionReleaseKey+strconv.FormatInt(scheduleID, 10), string(raw))
	if err != nil {
		return st, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		err = ErrASMLegacyProtectionReleased
		return st, err
	}
	if err = tx.Commit(); err != nil {
		return st, err
	}
	// The state after the release: nothing is protected any more (the protected set is empty once the release key
	// exists), and the record says what was protected.
	st.Release = &rel
	st.Protected, st.Exhausted, st.Artifacts, st.Bytes = false, false, 0, 0
	return st, nil
}
