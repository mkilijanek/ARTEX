package db

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/mkilijanek/artex/asm"
)

// One-time import of the legacy ASM history into the durable model (migration 5020, issue #386 [ASM-CORE-M3], parent
// #246 step 4, ADR 0022 C7).
//
// Before #383/#384 the history of a schedule lived only in the assets.json artifact of each run. ImportASMLegacyHistory
// reads those artifacts and writes what they state about the run into asm_assets, asm_endpoints and asm_observations,
// with source legacy_import. Contract:
//
//   - Once per schedule. The marker (asm_legacy_imports) is written in the transaction that writes the imported rows,
//     under the schedule's inventory lock, after re-reading it under that lock: concurrent starts serialize, and a
//     schedule with a marker is a no-op. A failure (a database error, an artifact that is not valid assets.json) rolls
//     the whole schedule back, leaves no marker and no imported row, and the next start tries again.
//   - An incomplete or corrupt artifact refuses the import (owner decision of 2026-12-25 on #386, option B). A legacy
//     run the import reads whose assets.json was cut at its cap (asm_run_artifacts.truncated) fails the schedule with
//     ErrASMLegacyArtifactTruncated; an empty or whitespace-only one, or one that is not a valid assets.json, with
//     ErrASMLegacyArtifactInvalid; a well-formed one with a field this release does not know with
//     ErrASMLegacyArtifactSchemaIncompatible (decisions Q3 and C of the #675 round). All wrap ErrASMLegacyImportRefused
//     and name the run, never the artifact's bytes. An explicit [] is a valid, empty artifact. The refusal leaves no
//     marker, no imported row and no change to the runs, their artifacts or the baseline, and every start refuses
//     again with the same reason. It is not a documented limit: the bounds below, a candidate or a fact the inventory
//     does not accept are counted and imported as before.
//   - Preflight first (decision B). Before it takes the inventory lock or writes anything, the import walks its
//     selection (the runs it will read, up to the bounds below) without a transaction: the truncated flag of each run
//     before its content, then the content. A refusal is found there, so a refused schedule costs reads only, holds no
//     lock and does not delay the live writes of the schedule or the other schedules of the pass. The transaction then
//     takes the lock, lists the runs again and repeats every check while it imports, so a change between the preflight
//     and the lock (an artifact replaced, a run deleted) is refused or imported consistently.
//   - Retention protects the selection while the import is pending (decision A, PruneASMArtifacts): the assets.json of
//     the newest MaxRuns legacy runs of a schedule without a marker is not pruned. Every run v0.9.0m starts has a
//     coverage marker and is never legacy, so the protected set does not grow with new runs; it is released when the
//     marker is written. A schedule v0.8.9m imported with runs_truncated > 0 keeps the assets.json of all its legacy
//     runs after that, until an admin releases them (decision Q-R, db/asm_legacy_truncated_protection.go).
//   - A valid JSON null as assets.json is the empty list (decision Q-N); nothing else is normalized.
//   - Only legacy runs. A run with a coverage marker (asm_run_coverage_totals) or with an observation of any other
//     source was written by the durable path (#381, #384) and is skipped; so is a run that has not ended (queued,
//     running: recovery finalizes it first) and a run without an assets.json (a skipped run). Every skip is counted in
//     the report, by reason. A truncated artifact of a run skipped for one of these reasons, or of a run past MaxRuns or
//     after the MaxObservations stop (never read), does not refuse the import. The run at which the stop is decided is
//     read and checked first (its observations decide the stop), so its artifact does refuse, although the run is then
//     counted over the cap.
//   - Nothing manufactured (ADR 0022 C7). An entry of a run's assets.json is an observation of that run only when the
//     run's diff stamped it: missed_runs 0 and last_seen not before the run's start (a carried-over baseline entry keeps
//     an older last_seen and is not imported for this run; it is imported from the run that saw it). observed_at is
//     that last_seen, the artifact's own time; the asset's first_seen is lowered to the artifact's first_seen, never
//     raised. No coverage row and no coverage marker is written, so an imported run keeps coverage version 0 and an
//     imported fact never qualifies an absence in the coverage diff. The evidence reference is empty: the artifact has
//     none.
//   - What #384 would have written, and nothing the artifact does not pin down. Only owned assets (no candidate,
//     third-party or externally hosted host). The ips of a host name are its dns_a and dns_aaaa. A port needs the
//     address it was seen on, which the artifact names only for an IP literal (the address the guard pins), so only an
//     IP literal's ports become port_open rows; the ports of a host name, the tls and the http of every asset (no port,
//     no scheme in the artifact) are counted as unattributed. A port's service name becomes service_hint (inferred): the
//     artifact does not say whether a banner named it. Versions, certificate text, titles and headers are raw values
//     the durable model never stores (ADR 0022 C7, the gap list of server/asm_projection.go).
//   - Bounded. At most MaxRuns runs per schedule (the newest; older ones are counted over the cap), at most
//     MaxAssetsPerRun imported assets per run (in host order) and at most MaxObservations observations per schedule (a
//     run that would pass it is not imported, nor any older one). A bound that bites sets over_cap and its counter.

// ASMLegacyImportSource is the source of every imported observation.
const ASMLegacyImportSource = "legacy_import"

// The refusals of the import of a schedule (#386 option B): the schedule is not imported, gets no marker and is
// refused again at every start. The error names the schedule, the run and the reason (artifact_truncated,
// artifact_schema_incompatible, artifact_invalid) and never quotes the artifact's bytes.
var (
	ErrASMLegacyImportRefused     = errors.New("asm legacy import refused")
	ErrASMLegacyArtifactTruncated = fmt.Errorf("%w: reason=artifact_truncated: the assets.json was cut at its cap and is incomplete", ErrASMLegacyImportRefused)
	ErrASMLegacyArtifactInvalid   = fmt.Errorf("%w: reason=artifact_invalid: the assets.json is not a valid artifact", ErrASMLegacyImportRefused)
	// ErrASMLegacyArtifactSchemaIncompatible (owner decision C of 2026-12-25 on #386): the assets.json is well-formed
	// and decodes as a list of assets, but carries a field this release does not know. No field of assets.json was
	// removed or renamed from v0.8.5m (the first release with ASM) to v0.8.9m, so this is schema drift (a document of
	// another build), not corruption. Anything else that does not parse stays ErrASMLegacyArtifactInvalid.
	ErrASMLegacyArtifactSchemaIncompatible = fmt.Errorf("%w: reason=artifact_schema_incompatible: the assets.json is well-formed but has a field this release does not know", ErrASMLegacyImportRefused)
)

// ASMLegacyImportLimits bounds the import of one schedule.
type ASMLegacyImportLimits struct {
	MaxRuns         int
	MaxAssetsPerRun int
	MaxObservations int
}

// DefaultASMLegacyImportLimits are the bounds of the import at startup. MaxObservations also bounds how long the import
// holds the schedule's inventory lock (about 30 s per 10000 observations measured on a loaded local PostgreSQL 16).
var DefaultASMLegacyImportLimits = ASMLegacyImportLimits{MaxRuns: 500, MaxAssetsPerRun: 5000, MaxObservations: 20000}

// ASMLegacyImportCounts is the report of the import of one schedule, stored in the marker (asm_legacy_imports.counts).
type ASMLegacyImportCounts struct {
	RunsImported        int `json:"runs_imported"`
	RunsDurable         int `json:"runs_durable"`          // written by the durable path: not legacy
	RunsUnfinished      int `json:"runs_unfinished"`       // queued or running
	RunsWithoutArtifact int `json:"runs_without_artifact"` // no assets.json (a skipped run)
	RunsTruncated       int `json:"runs_truncated"`        // markers of v0.8.9m only: a truncated artifact now refuses the import
	RunsOverCap         int `json:"runs_over_cap"`
	AssetsImported      int `json:"assets_imported"`
	AssetsCarriedOver   int `json:"assets_carried_over"` // in the artifact, not observed by that run
	AssetsNotOwned      int `json:"assets_not_owned"`
	AssetsWithoutFacts  int `json:"assets_without_facts"` // nothing the artifact pins down to store
	AssetsOverCap       int `json:"assets_over_cap"`
	FactsUnattributed   int `json:"facts_unattributed"` // a port of a host name, a tls or http block: no endpoint
	FactsRejected       int `json:"facts_rejected"`     // a value the inventory does not accept
	Observations        int `json:"observations"`
}

// ASMLegacyImportReport is the outcome of ImportASMLegacyHistory for one schedule.
type ASMLegacyImportReport struct {
	ScheduleID int64
	// AlreadyImported: the schedule had its marker; this call wrote nothing and Counts are those of the marker.
	AlreadyImported bool
	OverCap         bool
	Counts          ASMLegacyImportCounts
}

// ASMLegacyImportPending returns the ids of the schedules without an import marker, in id order.
func (d *DB) ASMLegacyImportPending(ctx context.Context) ([]int64, error) {
	rows, err := d.QueryContext(ctx, `SELECT s.id FROM asm_schedules s
WHERE NOT EXISTS (SELECT 1 FROM asm_legacy_imports i WHERE i.schedule_id = s.id) ORDER BY s.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

type asmLegacyRun struct {
	id           int64
	started      time.Time
	sha256       string
	truncated    bool // its assets.json was cut at its cap
	imported     bool
	observations int
}

// ImportASMLegacyHistory imports the legacy history of one schedule, once (see the contract above). ErrASMNotFound
// when the schedule does not exist.
func (d *DB) ImportASMLegacyHistory(ctx context.Context, scheduleID int64, lim ASMLegacyImportLimits) (rep ASMLegacyImportReport, err error) {
	rep.ScheduleID = scheduleID
	if lim.MaxRuns <= 0 || lim.MaxAssetsPerRun <= 0 || lim.MaxObservations <= 0 {
		return rep, errors.New("asm legacy import: the limits must be positive")
	}
	// The preflight (decision B): no transaction, no lock, no write. A schedule that already has its marker skips it
	// and reports the marker under the lock below (a v0.8.9m marker with runs_truncated > 0 is kept, decision Q1).
	if err = d.asmLegacyPreflight(ctx, scheduleID, lim); err != nil {
		return rep, err
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return rep, err
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()
	if err = lockASMInventory(ctx, tx, scheduleID); err != nil {
		return rep, err
	}
	var one int
	if err = tx.QueryRowContext(ctx, `SELECT 1 FROM asm_schedules WHERE id = $1`, scheduleID).Scan(&one); errors.Is(err, sql.ErrNoRows) {
		err = ErrASMNotFound
		return rep, err
	} else if err != nil {
		return rep, err
	}
	var counts []byte
	switch qerr := tx.QueryRowContext(ctx, `SELECT counts, over_cap FROM asm_legacy_imports WHERE schedule_id = $1`, scheduleID).Scan(&counts, &rep.OverCap); {
	case qerr == nil:
		rep.AlreadyImported = true
		if err = json.Unmarshal(counts, &rep.Counts); err != nil {
			return rep, err
		}
		err = tx.Commit()
		return rep, err
	case !errors.Is(qerr, sql.ErrNoRows):
		err = qerr
		return rep, err
	}

	runs, err := asmLegacyRuns(ctx, tx, scheduleID, &rep.Counts)
	if err != nil {
		return rep, err
	}
	// Newest first: the caps keep the most recent history.
	if len(runs) > lim.MaxRuns {
		rep.Counts.RunsOverCap += len(runs) - lim.MaxRuns
		runs = runs[:lim.MaxRuns]
	}
	over, err := asmLegacyWalk(ctx, tx, scheduleID, runs, lim, func(r *asmLegacyRun, assets []asmLegacyAsset, n int, rc *ASMLegacyImportCounts) error {
		for _, a := range assets {
			for _, p := range a.obs {
				if _, err := recordASMObservationTx(ctx, tx, p); err != nil {
					return fmt.Errorf("asm legacy import: schedule %d run %d: %w", scheduleID, r.id, err)
				}
			}
			// The artifact's first_seen is the legacy record of when the asset was first seen (runs before it may be
			// gone): it may lower the row's first_seen, never raise it.
			if !a.firstSeen.IsZero() {
				if _, err := tx.ExecContext(ctx, `UPDATE asm_assets SET first_seen = LEAST(first_seen, $3) WHERE schedule_id = $1 AND asset_key = $2`,
					scheduleID, a.key, a.firstSeen); err != nil {
					return err
				}
			}
		}
		rep.Counts.AssetsImported += len(assets)
		rep.Counts.AssetsCarriedOver += rc.AssetsCarriedOver
		rep.Counts.AssetsNotOwned += rc.AssetsNotOwned
		rep.Counts.AssetsWithoutFacts += rc.AssetsWithoutFacts
		rep.Counts.AssetsOverCap += rc.AssetsOverCap
		rep.Counts.FactsUnattributed += rc.FactsUnattributed
		rep.Counts.FactsRejected += rc.FactsRejected
		rep.Counts.Observations += n
		rep.Counts.RunsImported++
		r.imported, r.observations = true, n
		return nil
	})
	if err != nil {
		return rep, err
	}
	rep.Counts.RunsOverCap += over
	rep.OverCap = rep.Counts.RunsOverCap > 0 || rep.Counts.AssetsOverCap > 0
	if counts, err = json.Marshal(rep.Counts); err != nil {
		return rep, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO asm_legacy_imports (schedule_id, counts, over_cap) VALUES ($1, $2::jsonb, $3)`,
		scheduleID, string(counts), rep.OverCap); err != nil {
		return rep, err
	}
	for _, r := range runs {
		if !r.imported {
			continue
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO asm_legacy_import_runs (schedule_id, run_id, artifact_sha256, observations) VALUES ($1, $2, $3, $4)`,
			scheduleID, r.id, r.sha256, r.observations); err != nil {
			return rep, err
		}
	}
	err = tx.Commit()
	return rep, err
}

// asmLegacySelectionSQL is the import's selection as SQL, for the retention (decision A): the runs (id, and the size of
// their assets.json) the import of a schedule without a marker may read, newest first: the newest
// DefaultASMLegacyImportLimits.MaxRuns legacy runs. It is the run bound of the import, so a superset of what the import
// reads when its observation stop bites (the stop depends on the content; the runs past it are kept too, so the
// import's over_cap counts stay what they were). Legacy is what asmLegacyRuns keeps: ended (not queued or running),
// no coverage marker, no observation of another source, an assets.json. It is empty once the schedule has its marker.
// sched is the placeholder of the schedule id. TestASMLegacyRetentionProtectsExactlyTheSelection pins it to
// asmLegacyRuns.
func asmLegacySelectionSQL(sched string) string {
	return fmt.Sprintf(`SELECT r.id, la.size FROM asm_runs r JOIN asm_run_artifacts la ON la.run_id = r.id AND la.name = 'assets.json'
  WHERE r.schedule_id = %[1]s AND r.status NOT IN ('%[2]s', '%[3]s')
    AND NOT EXISTS (SELECT 1 FROM asm_legacy_imports i WHERE i.schedule_id = %[1]s)
    AND NOT EXISTS (SELECT 1 FROM asm_run_coverage_totals t WHERE t.run_id = r.id)
    AND NOT EXISTS (SELECT 1 FROM asm_observations o WHERE o.schedule_id = r.schedule_id AND o.run_id = r.id AND o.source <> '%[4]s')
  ORDER BY r.id DESC LIMIT %[5]d`, sched, ASMRunQueued, ASMRunRunning, ASMLegacyImportSource, DefaultASMLegacyImportLimits.MaxRuns)
}

// ASMLegacyImportProtection reports what the retention keeps for the pending legacy import of a schedule (decision A):
// the number of protected assets.json artifacts and their bytes. 0, 0 once the schedule has its marker.
func (d *DB) ASMLegacyImportProtection(ctx context.Context, scheduleID int64) (artifacts int, size int64, err error) {
	err = d.QueryRowContext(ctx, `SELECT count(*), COALESCE(sum(size), 0) FROM (`+asmLegacySelectionSQL("$1")+`) p`, scheduleID).Scan(&artifacts, &size)
	return artifacts, size, err
}

// asmLegacyQuerier is a *sql.Tx (the import) or the pool (the preflight).
type asmLegacyQuerier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// asmLegacyPreflight checks the import's selection of the schedule before any lock or write (decision B): nil when the
// import may go ahead (or the schedule has its marker, or does not exist: the locked path reports those), the
// refusal otherwise. It reads the same selection, in the same order and with the same stop, as the import.
func (d *DB) asmLegacyPreflight(ctx context.Context, scheduleID int64, lim ASMLegacyImportLimits) error {
	var marked bool
	if err := d.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM asm_legacy_imports WHERE schedule_id = $1)`, scheduleID).Scan(&marked); err != nil || marked {
		return err
	}
	var scratch ASMLegacyImportCounts
	runs, err := asmLegacyRuns(ctx, d, scheduleID, &scratch)
	if err != nil {
		return err
	}
	if len(runs) > lim.MaxRuns {
		runs = runs[:lim.MaxRuns]
	}
	_, err = asmLegacyWalk(ctx, d, scheduleID, runs, lim, nil)
	return err
}

// asmLegacyWalk reads the selected runs newest first, refuses a truncated, empty, invalid or schema-incompatible
// artifact (the flag is checked before the content is read, so a refusal does not load up to the cap of a cut
// artifact), and hands each run's observations to visit until the next run would pass MaxObservations. It returns the
// number of runs left over by that stop, counting the run that would pass it: that run was read and checked (a refusal
// there refuses the import), only not imported. visit nil only checks (the preflight).
func asmLegacyWalk(ctx context.Context, q asmLegacyQuerier, scheduleID int64, runs []asmLegacyRun, lim ASMLegacyImportLimits,
	visit func(r *asmLegacyRun, assets []asmLegacyAsset, n int, rc *ASMLegacyImportCounts) error) (overCap int, err error) {
	total := 0
	for i := range runs {
		r := &runs[i]
		// A cut artifact is refused even when the cut happens to leave valid JSON: it is not the whole run.
		if r.truncated {
			return 0, fmt.Errorf("asm legacy import: schedule %d run %d: %w", scheduleID, r.id, ErrASMLegacyArtifactTruncated)
		}
		var content []byte
		if err := q.QueryRowContext(ctx, `SELECT content FROM asm_run_artifacts WHERE run_id = $1 AND name = 'assets.json'`, r.id).Scan(&content); err != nil {
			return 0, fmt.Errorf("asm legacy import: schedule %d run %d: reading assets.json: %w", scheduleID, r.id, err)
		}
		snap, err := asmLegacyCheckArtifact(content)
		if err != nil {
			return 0, fmt.Errorf("asm legacy import: schedule %d run %d: %w", scheduleID, r.id, err)
		}
		// The run's own counters are added only when the run is imported, so a run over the cap is counted once.
		var rc ASMLegacyImportCounts
		assets, n := asmLegacyObservations(scheduleID, r, snap.Assets, lim.MaxAssetsPerRun, &rc)
		if total+n > lim.MaxObservations {
			return len(runs) - i, nil
		}
		if visit != nil {
			if err := visit(r, assets, n, &rc); err != nil {
				return 0, err
			}
		}
		total += n
	}
	return 0, nil
}

// asmLegacyCheckArtifact parses a legacy assets.json for the import, stricter than asm.ParseSnapshot, which reads an
// empty input as an empty list (a first run's baseline): here empty and whitespace-only content is refused as
// artifact_invalid (decision Q3, scoped to the legacy importer); the legacy writer always wrote at least []. The
// returned error carries the reason and a description that quotes no byte of the artifact (decision C): no key, no
// value, no character, at most an offset and the name of a field of this release's model.
func asmLegacyCheckArtifact(content []byte) (asm.Snapshot, error) {
	trimmed := bytes.TrimSpace(content)
	if len(trimmed) == 0 {
		return asm.Snapshot{}, fmt.Errorf("%w (empty or whitespace only)", ErrASMLegacyArtifactInvalid)
	}
	// The whole document must be one valid JSON value. asm.ParseSnapshot's decoder stops after the first value and only
	// rejects trailing data that starts another value, so a stray ']' or '}' after it (null], []], [{...}]]) would pass;
	// ParseSnapshot is shared with the baseline reads and is not changed here.
	if !json.Valid(trimmed) {
		var v any
		return asm.Snapshot{}, fmt.Errorf("%w (%s)", ErrASMLegacyArtifactInvalid, asmLegacyParseFault(json.Unmarshal(trimmed, &v)))
	}
	// A valid JSON null is the empty list (owner decision Q-N of 2026-12-26 on #675): it is normalized to [] explicitly
	// rather than relying on the decoder leaving the list nil. Only the top-level literal null: anything else that is not
	// a list of assets (an object, a string, a number, a boolean, trailing data after null, a null entry) is refused below.
	if bytes.Equal(trimmed, []byte("null")) {
		return asm.Snapshot{Assets: []asm.Asset{}}, nil
	}
	snap, perr := asm.ParseSnapshot(content, nil)
	if perr == nil {
		// A null entry of the list decodes to an empty asset: it is not an asset the legacy writer wrote, so it is
		// refused like any other invalid artifact instead of being normalized away.
		if bytes.Contains(trimmed, []byte("null")) {
			var raw []json.RawMessage
			if json.Unmarshal(trimmed, &raw) == nil {
				for _, e := range raw {
					if bytes.Equal(bytes.TrimSpace(e), []byte("null")) {
						return asm.Snapshot{}, fmt.Errorf("%w (a null entry in the list)", ErrASMLegacyArtifactInvalid)
					}
				}
			}
		}
		return snap, nil
	}
	// Schema drift is identified structurally: the document is well-formed JSON and decodes as a list of assets when
	// unknown fields are allowed, so the only thing the strict reader refused is a field it does not know.
	var lenient []asm.Asset
	if json.Valid(content) && json.Unmarshal(content, &lenient) == nil {
		return asm.Snapshot{}, ErrASMLegacyArtifactSchemaIncompatible
	}
	return asm.Snapshot{}, fmt.Errorf("%w (%s)", ErrASMLegacyArtifactInvalid, asmLegacyParseFault(perr))
}

// asmLegacyParseFault describes why a legacy assets.json does not parse without quoting it: the json error texts
// quote the offending character or key, so only their kind, an offset and a field of the model are kept.
func asmLegacyParseFault(err error) string {
	var syn *json.SyntaxError
	var typ *json.UnmarshalTypeError
	switch {
	case errors.As(err, &syn):
		return fmt.Sprintf("syntax error at offset %d", syn.Offset)
	case errors.As(err, &typ):
		field := typ.Field
		if field == "" {
			field = "the document"
		}
		kind, _, _ := strings.Cut(typ.Value, " ") // "number -5": the kind only, not the value
		return fmt.Sprintf("a %s at offset %d where %s expects %s", kind, typ.Offset, field, typ.Type)
	case errors.Is(err, io.ErrUnexpectedEOF):
		return "unexpected end of the document"
	case strings.Contains(err.Error(), "trailing data"):
		return "trailing data after the document"
	default:
		return "not a valid assets.json"
	}
}

// asmLegacyRuns lists the runs of the schedule newest first, counts the ones that are not legacy history and returns
// the others.
func asmLegacyRuns(ctx context.Context, tx asmLegacyQuerier, scheduleID int64, c *ASMLegacyImportCounts) ([]asmLegacyRun, error) {
	rows, err := tx.QueryContext(ctx, `SELECT r.id, r.status, r.started_at,
  EXISTS (SELECT 1 FROM asm_run_coverage_totals t WHERE t.run_id = r.id),
  EXISTS (SELECT 1 FROM asm_observations o WHERE o.schedule_id = r.schedule_id AND o.run_id = r.id AND o.source <> $2),
  a.sha256, COALESCE(a.truncated, false)
FROM asm_runs r LEFT JOIN asm_run_artifacts a ON a.run_id = r.id AND a.name = 'assets.json'
WHERE r.schedule_id = $1 ORDER BY r.id DESC`, scheduleID, ASMLegacyImportSource)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []asmLegacyRun
	for rows.Next() {
		var r asmLegacyRun
		var status string
		var marked, durable, truncated bool
		var sum sql.NullString
		if err := rows.Scan(&r.id, &status, &r.started, &marked, &durable, &sum, &truncated); err != nil {
			return nil, err
		}
		switch {
		case marked || durable:
			c.RunsDurable++
		case status == ASMRunQueued || status == ASMRunRunning:
			c.RunsUnfinished++
		case !sum.Valid:
			c.RunsWithoutArtifact++
		default:
			r.sha256, r.started, r.truncated = sum.String, r.started.UTC(), truncated
			out = append(out, r)
		}
	}
	return out, rows.Err()
}

type asmLegacyAsset struct {
	key       string
	firstSeen time.Time
	obs       []*asmPrepared
}

// asmLegacyObservations turns the entries of one run's assets.json into the prepared observations that run made, per
// asset, with their number, and counts what it leaves out. The entries are taken in host order, so the per-run cap is
// deterministic.
func asmLegacyObservations(scheduleID int64, r *asmLegacyRun, entries []asm.Asset, maxAssets int, c *ASMLegacyImportCounts) (out []asmLegacyAsset, n int) {
	entries = slices.Clone(entries)
	slices.SortStableFunc(entries, func(a, b asm.Asset) int { return strings.Compare(a.Key(), b.Key()) })
	for _, a := range entries {
		if a.Ownership != asm.OwnershipOwned || a.ThirdParty || a.ExternalHosting {
			c.AssetsNotOwned++
			continue
		}
		if a.MissedRuns > 0 || a.LastSeen.IsZero() || a.LastSeen.Before(r.started) {
			c.AssetsCarriedOver++
			continue
		}
		if len(out) >= maxAssets {
			c.AssetsOverCap++
			continue
		}
		at := a.LastSeen.UTC()
		asset := ASMAssetInput{Host: a.Key(), Ownership: asm.OwnershipOwned}
		base := ASMObservationInput{ScheduleID: scheduleID, RunID: r.id, Asset: asset, Source: ASMLegacyImportSource, ObservedAt: at}
		var obs []*asmPrepared
		add := func(in ASMObservationInput) {
			p, err := prepareASMObservation(in)
			if err != nil {
				c.FactsRejected++
				return
			}
			obs = append(obs, p)
		}
		_, lit, ok := asm.NormalizeHost(a.Host)
		if !ok {
			c.FactsRejected++
			continue
		}
		if !lit.IsValid() {
			var v4, v6 []string
			for _, s := range a.IPs {
				ip, err := netip.ParseAddr(s)
				switch {
				case err != nil || ip.Zone() != "":
					c.FactsRejected++
				case ip.Unmap().Is4():
					v4 = append(v4, ip.Unmap().String())
				default:
					v6 = append(v6, ip.String())
				}
			}
			for _, f := range []struct {
				kind  string
				addrs []string
			}{{"dns_a", v4}, {"dns_aaaa", v6}} {
				if len(f.addrs) > 0 {
					in := base
					in.Kind, in.Fields = f.kind, map[string]any{"addrs": f.addrs}
					add(in)
				}
			}
			c.FactsUnattributed += len(a.Ports)
		} else {
			seen := map[string]bool{}
			for _, p := range a.Ports {
				ep := &ASMEndpointInput{IP: lit, Port: p.Port, Transport: strings.ToLower(p.Proto)}
				if ep.Transport == "" {
					ep.Transport = "tcp"
				}
				k := fmt.Sprintf("%d/%s", p.Port, ep.Transport)
				if seen[k] {
					c.FactsRejected++ // a second entry of one port: the first is the run's
					continue
				}
				seen[k] = true
				in := base
				in.Endpoint, in.Kind, in.Fields = ep, "port_open", map[string]any{}
				before := len(obs)
				add(in)
				if p.Service != "" && len(obs) > before {
					in.Kind, in.Fields = "service_hint", map[string]any{"name": p.Service}
					add(in)
				}
			}
		}
		if a.TLS != nil {
			c.FactsUnattributed++
		}
		if a.HTTP != nil {
			c.FactsUnattributed++
		}
		if len(obs) == 0 {
			c.AssetsWithoutFacts++
			continue
		}
		la := asmLegacyAsset{key: obs[0].assetKey, obs: obs}
		if fs := a.FirstSeen.UTC().Truncate(time.Microsecond); !fs.IsZero() && !fs.After(at) {
			la.firstSeen = fs
		}
		out = append(out, la)
		n += len(obs)
	}
	return out, n
}

// ASMLegacyImportRun is the provenance of one imported run.
type ASMLegacyImportRun struct {
	RunID          int64
	Source         string
	Coverage       string
	ArtifactSHA256 string
	Observations   int
}

// ASMLegacyImportRuns returns the provenance rows of the imported runs of a schedule, in run order.
func (d *DB) ASMLegacyImportRuns(ctx context.Context, scheduleID int64) ([]ASMLegacyImportRun, error) {
	rows, err := d.QueryContext(ctx, `SELECT run_id, source, coverage, artifact_sha256, observations FROM asm_legacy_import_runs
WHERE schedule_id = $1 ORDER BY run_id`, scheduleID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ASMLegacyImportRun
	for rows.Next() {
		var r ASMLegacyImportRun
		if err := rows.Scan(&r.RunID, &r.Source, &r.Coverage, &r.ArtifactSHA256, &r.Observations); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
