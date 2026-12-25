package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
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
//     ErrASMLegacyArtifactTruncated, and one that is not a valid assets.json with ErrASMLegacyArtifactInvalid; both
//     wrap ErrASMLegacyImportRefused and name the run. Like any failure the refusal rolls the schedule back: no marker,
//     no imported row, no change to the runs, their artifacts or the baseline, and every start refuses again (with the
//     same reason) until the artifact is replaced. It is not a documented limit: the bounds below, a candidate or a fact
//     the inventory does not accept are counted and imported as before.
//   - Only legacy runs. A run with a coverage marker (asm_run_coverage_totals) or with an observation of any other
//     source was written by the durable path (#381, #384) and is skipped; so is a run that has not ended (queued,
//     running: recovery finalizes it first) and a run without an assets.json (a skipped run). Every skip is counted in
//     the report, by reason. A truncated artifact of a run skipped for one of these reasons, or of a run past MaxRuns or
//     the MaxObservations stop (never read), does not refuse the import.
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
// refused again at every start until the artifact is replaced. The error names the schedule, the run and the reason
// (artifact_truncated, artifact_invalid).
var (
	ErrASMLegacyImportRefused     = errors.New("asm legacy import refused")
	ErrASMLegacyArtifactTruncated = fmt.Errorf("%w: reason=artifact_truncated: the assets.json was cut at its cap and is incomplete", ErrASMLegacyImportRefused)
	ErrASMLegacyArtifactInvalid   = fmt.Errorf("%w: reason=artifact_invalid: the assets.json is not a valid artifact", ErrASMLegacyImportRefused)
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
	for i := range runs {
		r := &runs[i]
		// A cut artifact is refused even when the cut happens to leave valid JSON: it is not the whole run. The flag is
		// checked before the content is read, so a refusal does not load up to the cap of a cut artifact.
		if r.truncated {
			err = fmt.Errorf("asm legacy import: schedule %d run %d: %w", scheduleID, r.id, ErrASMLegacyArtifactTruncated)
			return rep, err
		}
		var content []byte
		if err = tx.QueryRowContext(ctx, `SELECT content FROM asm_run_artifacts WHERE run_id = $1 AND name = 'assets.json'`, r.id).Scan(&content); err != nil {
			return rep, err
		}
		snap, perr := asm.ParseSnapshot(content, nil)
		if perr != nil {
			err = fmt.Errorf("asm legacy import: schedule %d run %d: %w: %w", scheduleID, r.id, ErrASMLegacyArtifactInvalid, perr)
			return rep, err
		}
		// The run's own counters are added only when the run is imported, so a run over the cap is counted once.
		var rc ASMLegacyImportCounts
		assets, n := asmLegacyObservations(scheduleID, r, snap.Assets, lim.MaxAssetsPerRun, &rc)
		if rep.Counts.Observations+n > lim.MaxObservations {
			rep.Counts.RunsOverCap += len(runs) - i
			break
		}
		for _, a := range assets {
			for _, p := range a.obs {
				if _, err = recordASMObservationTx(ctx, tx, p); err != nil {
					err = fmt.Errorf("asm legacy import: schedule %d run %d: %w", scheduleID, r.id, err)
					return rep, err
				}
			}
			// The artifact's first_seen is the legacy record of when the asset was first seen (runs before it may be
			// gone): it may lower the row's first_seen, never raise it.
			if !a.firstSeen.IsZero() {
				if _, err = tx.ExecContext(ctx, `UPDATE asm_assets SET first_seen = LEAST(first_seen, $3) WHERE schedule_id = $1 AND asset_key = $2`,
					scheduleID, a.key, a.firstSeen); err != nil {
					return rep, err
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
	}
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

// asmLegacyRuns lists the runs of the schedule newest first, counts the ones that are not legacy history and returns
// the others.
func asmLegacyRuns(ctx context.Context, tx *sql.Tx, scheduleID int64, c *ASMLegacyImportCounts) ([]asmLegacyRun, error) {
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
