package db

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"time"
)

// Listed owned IP literals (migration 5026, issue #386, ADR 0022 section 2.4 "C7 listed record for an owned IP
// literal", owner decisions of 2026-12-23).
//
// A listed row is scope membership only: an owned address a run listed, with the listing time. It is not an observation
// and the verified inventory of 5015 never reads it. A run writes its rows once, at finalize, in its transaction
// (ASMRunTx.RecordListed). The layer stores what the caller listed; it makes no scope or ownership decision.

// ASMListedMaxPerRun is the most addresses one run lists: the per-run asset cap of the server (asmMaxRunAssets), since a
// listed address is one recorded asset of the run.
const ASMListedMaxPerRun = 5000

// ASMListedInput is one address a run listed and when it listed it.
type ASMListedInput struct {
	Address  string
	ListedAt time.Time
}

// ASMRunListed is one stored listed address of a run.
type ASMRunListed struct {
	Address  string
	Source   string
	ListedAt time.Time
}

type asmListedRow struct {
	Addr string `json:"a"`
	At   string `json:"t"`
}

// prepareASMListed validates the run's listing completely before any database access and returns its rows: an address
// that parses (no zone), at most ASMListedMaxPerRun, no duplicate, a listing time.
func prepareASMListed(source string, in []ASMListedInput) ([]asmListedRow, error) {
	bad := func(what string) error { return fmt.Errorf("%w: listed %s", ErrASMObservationInvalid, what) }
	switch {
	case len(in) > ASMListedMaxPerRun:
		return nil, bad(fmt.Sprintf("record: %d addresses over the per-run cap of %d", len(in), ASMListedMaxPerRun))
	case !asmSourceRE.MatchString(source):
		return nil, bad("source")
	}
	rows := make([]asmListedRow, 0, len(in))
	seen := map[string]bool{}
	for _, l := range in {
		a, err := netip.ParseAddr(l.Address)
		if err != nil || a.Zone() != "" {
			return nil, bad("address")
		}
		s := a.Unmap().String()
		if seen[s] {
			return nil, bad("address: listed twice")
		}
		seen[s] = true
		if l.ListedAt.IsZero() {
			return nil, bad("listed_at")
		}
		rows = append(rows, asmListedRow{Addr: s, At: l.ListedAt.UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano)})
	}
	return rows, nil
}

// RecordListed stores the addresses the run listed, in the run's transaction. It touches no verified row, no coverage row
// and no candidate row. A run's listing is written once; on any error nothing of it is written (the caller rolls the
// transaction back).
func (t *ASMRunTx) RecordListed(source string, in []ASMListedInput) (int, error) {
	rows, err := prepareASMListed(source, in)
	if err != nil || len(rows) == 0 {
		return 0, err
	}
	doc, err := json.Marshal(rows)
	if err != nil {
		return 0, err
	}
	if _, err := t.tx.ExecContext(t.ctx, `INSERT INTO asm_listed_addresses (schedule_id, run_id, address, source, listed_at)
SELECT $1, $2, x.a, $3, x.t FROM jsonb_to_recordset($4::jsonb) AS x(a text, t timestamptz)`,
		t.Run.ScheduleID, t.Run.ID, source, string(doc)); err != nil {
		return 0, mapASMInventoryError(err)
	}
	return len(rows), nil
}

// ListASMRunListed returns the addresses run runID of schedule scheduleID listed, by address. A run of another schedule
// has none.
func (d *DB) ListASMRunListed(ctx context.Context, scheduleID, runID int64) ([]ASMRunListed, error) {
	return listASMRunListed(ctx, d, scheduleID, runID)
}

// RunListed is ListASMRunListed of the locked run, read in its transaction, so it includes the listing this transaction
// stored (RecordListed) before it commits (server asmFinalize, #386).
func (t *ASMRunTx) RunListed() ([]ASMRunListed, error) {
	return listASMRunListed(t.ctx, t.tx, t.Run.ScheduleID, t.Run.ID)
}

func listASMRunListed(ctx context.Context, q asmQuerier, scheduleID, runID int64) ([]ASMRunListed, error) {
	rows, err := q.QueryContext(ctx, `SELECT address, source, listed_at FROM asm_listed_addresses
WHERE schedule_id = $1 AND run_id = $2 ORDER BY address COLLATE "C"`, scheduleID, runID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ASMRunListed
	for rows.Next() {
		var l ASMRunListed
		if err := rows.Scan(&l.Address, &l.Source, &l.ListedAt); err != nil {
			return nil, err
		}
		l.ListedAt = l.ListedAt.UTC()
		out = append(out, l)
	}
	return out, rows.Err()
}
