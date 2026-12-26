package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sync/atomic"
	"time"

	"github.com/mkilijanek/artex/db"
)

// The one-time import of the legacy ASM history into the durable model, on upgrade (#386 [ASM-CORE-M3], ADR 0022 C7,
// migration 5020; the import itself is db.ImportASMLegacyHistory).
//
// It runs at every start for the schedules that have no import marker yet: after an upgrade that is every schedule, and
// later only a schedule created since the previous start (whose runs are all durable, so its import writes its marker
// and nothing else). Each schedule is one transaction: a schedule that fails is logged, left without a marker and
// retried at the next start; the others go on. A schedule not reached before asmLegacyImportBudget is left for the next
// start too.
//
// A schedule whose import is refused (a truncated, empty, invalid or schema-incompatible legacy assets.json,
// db.ErrASMLegacyImportRefused, owner decisions of 2026-12-25 on #386) is logged with the run, the reason and what the
// retention keeps for it, and stays pending: it is never reported or marked as imported. The refusal is found by the
// import's preflight, before it takes the schedule's inventory lock or writes anything, so a refused schedule costs
// reads only, at every start, and neither blocks the live writes of its schedule nor starves the schedules after it.
// The retention keeps the assets.json its import reads (db.PruneASMArtifacts) until the operator resolves it
// (docs/schema-upgrade.md, "Refused artifacts").
//
// The import skips every run the durable path wrote, so it may run while the scheduler starts runs, but an import that
// passed its preflight holds the schedule's inventory lock for its whole transaction (up to about a minute at the
// default bound of 20000 observations): a live observation write of the same schedule waits for it, and one that waits
// longer than asmWriteTimeout is counted in observation_write_failures of its run. That happens once per schedule, at
// the first start after the upgrade, or again at a later start when that import failed for another reason (a database
// error, an interrupted start).

// asmLegacyImportBudget bounds the time the import takes at one start.
const asmLegacyImportBudget = 10 * time.Minute

// asmLegacyImportAtStart says whether New starts the import. The server test suite shares one database between its
// tests, so its TestMain turns it off and the import tests call asmImportLegacySchedules for their own schedules.
var asmLegacyImportAtStart atomic.Bool

func init() { asmLegacyImportAtStart.Store(true) }

// asmLegacyImportResult is the outcome of one pass over the pending schedules.
type asmLegacyImportResult struct {
	Imported []db.ASMLegacyImportReport // schedules imported by this pass
	Failed   map[int64]error            // schedules left for the next start
}

// asmImportLegacyHistory imports the legacy history of every schedule without a marker, with the default bounds.
func (s *Server) asmImportLegacyHistory(ctx context.Context) asmLegacyImportResult {
	return s.asmImportLegacyHistoryWith(ctx, db.DefaultASMLegacyImportLimits)
}

func (s *Server) asmImportLegacyHistoryWith(ctx context.Context, lim db.ASMLegacyImportLimits) asmLegacyImportResult {
	if s.m == nil || s.m.pg == nil {
		return asmLegacyImportResult{Failed: map[int64]error{}}
	}
	ctx, cancel := context.WithTimeout(ctx, asmLegacyImportBudget)
	defer cancel()
	s.asmLogTruncatedOriginalsProtection(ctx)
	pending, err := s.m.pg.ASMLegacyImportPending(ctx)
	if err != nil {
		log.Printf("[asm] legacy import: listing the schedules: %v; retried at the next start", err)
		return asmLegacyImportResult{Failed: map[int64]error{}}
	}
	return s.asmImportLegacySchedules(ctx, lim, pending)
}

// asmImportLegacySchedules imports the schedules of pending, one transaction each; a failure is logged and the next
// schedule is imported.
func (s *Server) asmImportLegacySchedules(ctx context.Context, lim db.ASMLegacyImportLimits, pending []int64) asmLegacyImportResult {
	res := asmLegacyImportResult{Failed: map[int64]error{}}
	for _, id := range pending {
		if ctx.Err() != nil {
			res.Failed[id] = ctx.Err()
			continue
		}
		rep, err := s.m.pg.ImportASMLegacyHistory(ctx, id, lim)
		switch {
		case errors.Is(err, db.ErrASMLegacyImportRefused):
			// A refused artifact (#386 option B): nothing of the schedule is imported or changed, it stays pending and is
			// refused again at every start. The error names the run and the reason, never the artifact's bytes.
			res.Failed[id] = err
			kept := "unknown"
			if n, b, perr := s.m.pg.ASMLegacyImportProtection(ctx, id); perr == nil {
				kept = fmt.Sprintf("%d assets.json, %d bytes", n, b)
			}
			log.Printf("[asm] legacy import: schedule=%d refused, nothing imported, still pending (not imported), refused again at every start; retention keeps the legacy artifacts it reads (%s); see docs/schema-upgrade.md \"Refused artifacts\": %v", id, kept, err)
		case err != nil:
			res.Failed[id] = err
			log.Printf("[asm] legacy import: schedule=%d not imported, retried at the next start: %v", id, err)
		case rep.AlreadyImported:
			// another instance imported it first
		default:
			res.Imported = append(res.Imported, rep)
			c := rep.Counts
			if c.RunsImported > 0 || rep.OverCap {
				log.Printf("[asm] legacy import: schedule=%d runs=%d observations=%d assets=%d over_cap=%v (runs over cap %d, assets over cap %d, facts unattributed %d, rejected %d)",
					id, c.RunsImported, c.Observations, c.AssetsImported, rep.OverCap, c.RunsOverCap, c.AssetsOverCap, c.FactsUnattributed, c.FactsRejected)
			}
		}
	}
	if len(res.Failed) > 0 {
		log.Printf("[asm] legacy import: %d of %d schedules not imported; retried at the next start", len(res.Failed), len(pending))
	}
	return res
}
