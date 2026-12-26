package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/mkilijanek/artex/asm"
)

// Durable unverified candidates (migration 5025, issue #386, ADR 0022 section 2.4 "C7 bounds and non-retained values").
//
// A candidate (a host the guard did not prove owned) is unverified metadata in its own tables, never in the verified
// inventory of 5015: the host, its addresses, its classification, the source, the run and the time. It is written once
// per run, at finalize, in the run's transaction (ASMRunTx.RecordCandidates), with the run's notice of what was offered,
// recorded, truncated, unstorable or refused; the per-schedule bounds are kept by pruning in the same transaction. The
// layer stores what the caller selected (asm.SelectCandidates); it makes no scope or ownership decision.

// ASMCandidateLimits are the bounds of the candidate records: per run, and per schedule for observations and assets.
type ASMCandidateLimits struct {
	PerRun       int
	Observations int
	Assets       int
}

// DefaultASMCandidateLimits are the owner's fixed bounds (2,000 per run; 20,000 observations and 20,000 assets per
// schedule), independent of the schedule's retention_runs.
var DefaultASMCandidateLimits = ASMCandidateLimits{PerRun: asm.MaxCandidatesPerRun,
	Observations: asm.MaxCandidateObservationsPerSchedule, Assets: asm.MaxCandidateAssetsPerSchedule}

// validate refuses limits above the owner's bounds, and limits under which pruning could not keep the bound without
// deleting a protected row: the run being written and the baseline run hold at most two runs' records, and every linked
// asset has an observation.
func (l ASMCandidateLimits) validate() error {
	if l.PerRun < 1 || l.PerRun > asm.MaxCandidatesPerRun || l.Observations < 2*l.PerRun ||
		l.Observations > asm.MaxCandidateObservationsPerSchedule || l.Assets < l.Observations || l.Assets > asm.MaxCandidateAssetsPerSchedule {
		return fmt.Errorf("asm candidates: invalid limits %+v", l)
	}
	return nil
}

// ASMCandidateInput is one candidate of a run: the host, its resolved addresses (at most 64, no zone) and the server's
// classification, as the run's buffer has them, and when the run recorded it.
type ASMCandidateInput struct {
	Host            string
	IPs             []string
	ThirdParty      bool
	ExternalHosting bool
	ObservedAt      time.Time
}

// ASMCandidateRecord is what one run stores: the selected candidates and the counts of its selection.
// len(Candidates)+Truncated+Unstorable is Offered; a refused record has no candidate.
type ASMCandidateRecord struct {
	Source     string
	Candidates []ASMCandidateInput
	Offered    int
	Truncated  int
	Unstorable int
	Refused    bool
}

// ASMCandidateReport is the outcome of a write: the candidates recorded and the rows pruning removed.
type ASMCandidateReport struct {
	Recorded           int
	PrunedObservations int
	PrunedAssets       int
}

// ASMCandidateNotice is the stored notice of one run's candidate record.
type ASMCandidateNotice struct {
	Offered    int
	Recorded   int
	Truncated  int
	Unstorable int
	Refused    bool
}

// Complete reports whether the run stored every candidate it offered. A run without a notice has unknown candidates.
func (n ASMCandidateNotice) Complete() bool {
	return !n.Refused && n.Truncated == 0 && n.Unstorable == 0
}

// ASMRunCandidate is one stored candidate of a run, with the schedule-wide first and last time of its asset row.
type ASMRunCandidate struct {
	Host            string
	IPs             []string
	ThirdParty      bool
	ExternalHosting bool
	Source          string
	ObservedAt      time.Time
	AssetFirstSeen  time.Time
	AssetLastSeen   time.Time
}

// asmCandidateLockClass is the first key of the advisory lock that serializes the candidate writes of one schedule
// ("ASMC"). It is not the inventory lock: no other writer takes it, so the finalize transaction that holds the run row
// never waits for an observation write that waits for that row.
const asmCandidateLockClass = 0x41534d43

// asmCandidateMaxAddrs bounds the addresses of one candidate (the migration's CHECK has the same number).
const asmCandidateMaxAddrs = 64

type asmCandidateRow struct {
	Key   string   `json:"k"`
	Host  string   `json:"h"`
	At    string   `json:"t"`
	Addrs []string `json:"a"`
	TP    bool     `json:"tp"`
	EH    bool     `json:"eh"`
}

// prepareASMCandidates validates the record completely before any database access and returns its rows.
func prepareASMCandidates(scheduleID int64, rec ASMCandidateRecord, lim ASMCandidateLimits) ([]asmCandidateRow, error) {
	bad := func(what string) error { return fmt.Errorf("%w: candidate %s", ErrASMObservationInvalid, what) }
	if err := lim.validate(); err != nil {
		return nil, err
	}
	n := len(rec.Candidates)
	switch {
	case rec.Offered < 0 || rec.Truncated < 0 || rec.Unstorable < 0:
		return nil, bad("counts")
	case n > lim.PerRun:
		return nil, bad(fmt.Sprintf("record: %d candidates over the per-run cap of %d", n, lim.PerRun))
	case n+rec.Truncated+rec.Unstorable != rec.Offered:
		return nil, bad("counts: recorded, truncated and unstorable do not add up to offered")
	case rec.Refused && n > 0:
		return nil, bad("record: refused with candidates")
	case !asmSourceRE.MatchString(rec.Source):
		return nil, bad("source")
	}
	rows := make([]asmCandidateRow, 0, n)
	seen := map[string]bool{}
	for _, c := range rec.Candidates {
		key, err := asm.AssetKey(scheduleID, c.Host)
		if err != nil {
			return nil, bad("host")
		}
		h, _, _ := asm.NormalizeHost(c.Host)
		if len(h) > 255 || seen[key] {
			return nil, bad("host")
		}
		seen[key] = true
		if c.ObservedAt.IsZero() {
			return nil, bad("observed_at")
		}
		if len(c.IPs) > asmCandidateMaxAddrs {
			return nil, bad("addresses")
		}
		addrs := make([]string, 0, len(c.IPs))
		for _, s := range c.IPs {
			a, err := netip.ParseAddr(s)
			if err != nil || a.Zone() != "" {
				return nil, bad("address")
			}
			addrs = append(addrs, a.Unmap().String())
		}
		rows = append(rows, asmCandidateRow{Key: key, Host: h, At: c.ObservedAt.UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano),
			Addrs: addrs, TP: c.ThirdParty, EH: c.ExternalHosting})
	}
	return rows, nil
}

// RecordCandidates stores the run's candidate record and its notice in the run's transaction, then prunes the
// schedule's candidate history to the limits: the oldest observations first (by observation time, run and key), never
// those of this run or of the schedule's newest complete run other than this one (the baseline), then the candidate
// assets no observation links, least recently seen first. It touches no verified row and no coverage row. A run's
// record is written once; on any error nothing of it is written (the caller rolls the transaction back).
func (t *ASMRunTx) RecordCandidates(rec ASMCandidateRecord, lim ASMCandidateLimits) (ASMCandidateReport, error) {
	sid, ctx, tx := t.Run.ScheduleID, t.ctx, t.tx
	// Only the run's finalize writes its record, before it ends the run in the same transaction (#386, owner decision 5).
	if t.Run.Status != ASMRunRunning {
		return ASMCandidateReport{}, fmt.Errorf("%w (run %d is %s)", ErrASMRunNotRunning, t.Run.ID, t.Run.Status)
	}
	rows, err := prepareASMCandidates(sid, rec, lim)
	if err != nil {
		return ASMCandidateReport{}, err
	}
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1, $2)`, int32(asmCandidateLockClass), int32(sid)); err != nil {
		return ASMCandidateReport{}, err
	}
	doc, err := json.Marshal(rows)
	if err != nil {
		return ASMCandidateReport{}, err
	}
	if len(rows) > 0 {
		if _, err := tx.ExecContext(ctx, `INSERT INTO asm_candidate_assets AS a (schedule_id, asset_key, host, first_seen, last_seen)
SELECT $1, x.k, x.h, x.t, x.t FROM jsonb_to_recordset($2::jsonb) AS x(k text, h text, t timestamptz)
ON CONFLICT (schedule_id, asset_key) DO UPDATE SET
  first_seen = LEAST(a.first_seen, EXCLUDED.first_seen),
  last_seen  = GREATEST(a.last_seen, EXCLUDED.last_seen)`, sid, string(doc)); err != nil {
			return ASMCandidateReport{}, mapASMInventoryError(err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO asm_candidate_observations (schedule_id, run_id, asset_key, source, addrs, third_party, external_hosting, observed_at)
SELECT $1, $2, x.k, $3, x.a, x.tp, x.eh, x.t FROM jsonb_to_recordset($4::jsonb) AS x(k text, a jsonb, tp boolean, eh boolean, t timestamptz)`,
			sid, t.Run.ID, rec.Source, string(doc)); err != nil {
			return ASMCandidateReport{}, mapASMInventoryError(err)
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO asm_candidate_runs (run_id, schedule_id, offered, recorded, truncated, unstorable, refused)
VALUES ($1, $2, $3, $4, $5, $6, $7)`, t.Run.ID, sid, rec.Offered, len(rows), rec.Truncated, rec.Unstorable, rec.Refused); err != nil {
		return ASMCandidateReport{}, mapASMInventoryError(err)
	}
	rep := ASMCandidateReport{Recorded: len(rows)}
	if rep.PrunedObservations, rep.PrunedAssets, err = pruneASMCandidates(ctx, tx, sid, t.Run.ID, lim); err != nil {
		return ASMCandidateReport{}, err
	}
	return rep, nil
}

// pruneASMCandidates keeps the schedule's candidate history within lim (see RecordCandidates) and fails when it cannot.
func pruneASMCandidates(ctx context.Context, tx *sql.Tx, sid, runID int64, lim ASMCandidateLimits) (obs, assets int, err error) {
	res, err := tx.ExecContext(ctx, `WITH keep AS (
  SELECT $2::bigint AS run_id
  UNION ALL
  (SELECT id FROM asm_runs WHERE schedule_id = $1 AND id <> $2 AND status = $4 AND complete ORDER BY id DESC LIMIT 1)
), victims AS (
  SELECT run_id, asset_key FROM asm_candidate_observations
  WHERE schedule_id = $1 AND run_id NOT IN (SELECT run_id FROM keep)
  ORDER BY observed_at, run_id, asset_key COLLATE "C"
  LIMIT GREATEST((SELECT count(*) FROM asm_candidate_observations WHERE schedule_id = $1) - $3, 0)
)
DELETE FROM asm_candidate_observations o USING victims v WHERE o.schedule_id = $1 AND o.run_id = v.run_id AND o.asset_key = v.asset_key`,
		sid, runID, lim.Observations, ASMRunComplete)
	if err != nil {
		return 0, 0, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, 0, err
	}
	obs = int(n)
	res, err = tx.ExecContext(ctx, `WITH victims AS (
  SELECT asset_key FROM asm_candidate_assets a
  WHERE schedule_id = $1 AND NOT EXISTS (SELECT 1 FROM asm_candidate_observations o WHERE o.schedule_id = a.schedule_id AND o.asset_key = a.asset_key)
  ORDER BY last_seen, asset_key COLLATE "C"
  LIMIT GREATEST((SELECT count(*) FROM asm_candidate_assets WHERE schedule_id = $1) - $2, 0)
)
DELETE FROM asm_candidate_assets a USING victims v WHERE a.schedule_id = $1 AND a.asset_key = v.asset_key`, sid, lim.Assets)
	if err != nil {
		return 0, 0, err
	}
	if n, err = res.RowsAffected(); err != nil {
		return 0, 0, err
	}
	assets = int(n)
	var nObs, nAssets int
	if err := tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM asm_candidate_observations WHERE schedule_id = $1),
  (SELECT count(*) FROM asm_candidate_assets WHERE schedule_id = $1)`, sid).Scan(&nObs, &nAssets); err != nil {
		return 0, 0, err
	}
	if nObs > lim.Observations || nAssets > lim.Assets {
		return 0, 0, fmt.Errorf("asm candidates: %d observations and %d assets after pruning, over the bounds %+v", nObs, nAssets, lim)
	}
	return obs, assets, nil
}

// ListASMRunCandidates returns the stored candidates of one run of a schedule, by host, and the run's notice; the
// notice is nil when the run stored no record (its candidates are unknown). A run of another schedule has neither.
func (d *DB) ListASMRunCandidates(ctx context.Context, scheduleID, runID int64) ([]ASMRunCandidate, *ASMCandidateNotice, error) {
	return listASMRunCandidates(ctx, d, scheduleID, runID)
}

// RunCandidates is ListASMRunCandidates of the locked run, read in its transaction, so it includes the record this
// transaction stored (RecordCandidates) before it commits (server asmFinalize, #386).
func (t *ASMRunTx) RunCandidates() ([]ASMRunCandidate, *ASMCandidateNotice, error) {
	return listASMRunCandidates(t.ctx, t.tx, t.Run.ScheduleID, t.Run.ID)
}

func listASMRunCandidates(ctx context.Context, q asmQuerier, scheduleID, runID int64) ([]ASMRunCandidate, *ASMCandidateNotice, error) {
	var n ASMCandidateNotice
	notice := &n
	switch err := q.QueryRowContext(ctx, `SELECT offered, recorded, truncated, unstorable, refused FROM asm_candidate_runs
WHERE run_id = $1 AND schedule_id = $2`, runID, scheduleID).Scan(&n.Offered, &n.Recorded, &n.Truncated, &n.Unstorable, &n.Refused); {
	case errors.Is(err, sql.ErrNoRows):
		notice = nil
	case err != nil:
		return nil, nil, err
	}
	rows, err := q.QueryContext(ctx, `SELECT a.host, o.addrs::text, o.third_party, o.external_hosting, o.source, o.observed_at, a.first_seen, a.last_seen
FROM asm_candidate_observations o
JOIN asm_candidate_assets a ON a.schedule_id = o.schedule_id AND a.asset_key = o.asset_key
WHERE o.schedule_id = $1 AND o.run_id = $2
ORDER BY a.host COLLATE "C"`, scheduleID, runID)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var out []ASMRunCandidate
	for rows.Next() {
		var c ASMRunCandidate
		var addrs string
		if err := rows.Scan(&c.Host, &addrs, &c.ThirdParty, &c.ExternalHosting, &c.Source, &c.ObservedAt, &c.AssetFirstSeen, &c.AssetLastSeen); err != nil {
			return nil, nil, err
		}
		if err := json.Unmarshal([]byte(addrs), &c.IPs); err != nil {
			return nil, nil, err
		}
		c.ObservedAt, c.AssetFirstSeen, c.AssetLastSeen = c.ObservedAt.UTC(), c.AssetFirstSeen.UTC(), c.AssetLastSeen.UTC()
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	return out, notice, nil
}
