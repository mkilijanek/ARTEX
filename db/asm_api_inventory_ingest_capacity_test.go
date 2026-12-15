package db

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
)

// Issue #426: where the time of a maximum-size ingest (2000 operations x 10 parameters) goes, at 50 % and 100 % of the
// schedule limits, split by phase. Same gate as TestAPIInventoryCapacity (ARTEX_API_CAPACITY=1; a skip is not a pass);
// it asserts only that the fixture ingests succeed. Results go to ARTEX_API_CAPACITY_PHASES_OUT (default
// api-inventory-capacity-phases.json). The server must load pg_stat_statements; PostgreSQL 16 column names are used.
//
// Two shapes, each in its own temporary database:
//   - observation: the #424 fixture (apiShapeRevision), so the numbers compare with docs/perf/api-inventory-capacity.md;
//   - specification: the shape of an offline import (documented, declared templates, partial coverage, two schema claims
//     per parameter, the 40,000-claim maximum); its re-observation is a new document with the same members and other
//     claim values, compared with the previous revision of the source like a second import.
//
// Per level and shape: first insert (2,000 new operations; the rows are deleted again after each sample, so the occupancy
// does not drift), re-observation (a new revision id of known members) and exact replay. Every sample records the phases
// through the fault hook of ingestAPIRevision (which returns nil, so production behaviour is unchanged), the WAL it wrote,
// and whether it would have missed the 10 s import deadline. A sample over the deadline is counted, never discarded.

const apiCapImportDeadline = 10 * time.Second

type apiCapPhases struct {
	prepare, toInventory, toClaims, toOpClaims, toCommit, commit, total apiCapDur
	walBytes, checkpointsReq                                            []int64
	overDeadline                                                        int
}

func (p *apiCapPhases) summary() map[string]any {
	var wal int64
	for _, w := range p.walBytes {
		wal += w
	}
	mean := int64(0)
	if len(p.walBytes) > 0 {
		mean = wal / int64(len(p.walBytes))
	}
	raw := make([]float64, len(p.total))
	for i, d := range p.total {
		raw[i] = float64(d.Microseconds()) / 1000
	}
	return map[string]any{
		"raw_total_ms":                 raw,
		"raw_wal_bytes":                p.walBytes,
		"raw_checkpoints_req_delta":    p.checkpointsReq,
		"total":                        p.total.summary(),
		"prepare_go":                   p.prepare.summary(),
		"begin_to_after_inventory":     p.toInventory.summary(),
		"inventory_to_after_claims":    p.toClaims.summary(),
		"claims_to_after_op_claims":    p.toOpClaims.summary(),
		"op_claims_to_before_commit":   p.toCommit.summary(),
		"before_commit_to_end":         p.commit.summary(),
		"wal_bytes_mean":               mean,
		"over_10s_deadline":            p.overDeadline,
		"over_10s_deadline_rate":       float64(p.overDeadline) / float64(max(1, len(p.total))),
		"phase_note":                   "begin_to_after_inventory = locks, digest, ledger lookup, baseline load and diff, origin/operation/parameter upserts and the limit count; inventory_to_after_claims = ledger row, operation and parameter observations, changes, schema claim diff and claims; before_commit_to_end = retention (no-op here) and COMMIT, which runs the deferred foreign key checks",
		"prepare_go_is_inside_total":   true,
		"wal_from_pg_current_wal_lsn":  true,
		"deadline_compared_against_ms": apiCapImportDeadline.Milliseconds(),
	}
}

// apiCapIngestPhases ingests in once and records its phases. want says whether the result is the expected one.
func apiCapIngestPhases(t *testing.T, d *DB, in APIRevisionInput, ph *apiCapPhases, want func(APIIngestResult, error) bool) {
	t.Helper()
	ctx := context.Background()
	var lsn0, lsn1 string
	if err := d.QueryRow(`SELECT pg_current_wal_lsn()::text`).Scan(&lsn0); err != nil {
		t.Fatal(err)
	}
	cp0 := apiCapCheckpoints(t, d)["checkpoints_req"]
	marks := map[string]time.Time{}
	opt := apiIngestOptions{fault: func(stage string) error {
		marks[stage] = time.Now()
		return nil
	}}
	p0 := time.Now()
	if _, err := prepareAPIRevision(in); err != nil {
		t.Fatal(err)
	}
	prep := time.Since(p0)
	start := time.Now()
	res, err := d.ingestAPIRevision(ctx, in, opt)
	end := time.Now()
	if !want(res, err) {
		t.Fatalf("ingest %s/%s: unexpected result %+v, %v", in.SourceID, in.RevisionID, res, err)
	}
	if err := d.QueryRow(`SELECT pg_current_wal_lsn()::text`).Scan(&lsn1); err != nil {
		t.Fatal(err)
	}
	var wal int64
	if err := d.QueryRow(`SELECT pg_wal_lsn_diff($1::pg_lsn, $2::pg_lsn)::bigint`, lsn1, lsn0).Scan(&wal); err != nil {
		t.Fatal(err)
	}
	total := end.Sub(start)
	ph.total = append(ph.total, total)
	ph.prepare = append(ph.prepare, prep)
	ph.walBytes = append(ph.walBytes, wal)
	ph.checkpointsReq = append(ph.checkpointsReq, apiCapCheckpoints(t, d)["checkpoints_req"]-cp0)
	if total > apiCapImportDeadline {
		ph.overDeadline++
	}
	if res.Replay {
		return // no stage runs on a replay
	}
	ph.toInventory = append(ph.toInventory, marks["after_inventory"].Sub(start))
	ph.toClaims = append(ph.toClaims, marks["after_claims"].Sub(marks["after_inventory"]))
	ph.toOpClaims = append(ph.toOpClaims, marks["after_operation_claims"].Sub(marks["after_claims"]))
	ph.toCommit = append(ph.toCommit, marks["before_commit"].Sub(marks["after_operation_claims"]))
	ph.commit = append(ph.commit, end.Sub(marks["before_commit"]))
}

// apiCapSpecRevision is the offline import shape: opCount declared GET templates /v1/o<i> of one origin with paramCount
// required query parameters each, every parameter with a type claim (string or integer by bit j of variant) and a
// requiredness claim, both of confidence high. Coverage is partial, like every import (#323 G2).
func apiCapSpecRevision(sid int64, source, revision string, opFrom, opCount, paramCount, variant int) APIRevisionInput {
	in := APIRevisionInput{ScheduleID: sid, SourceID: source, SourceKind: "specification", RevisionID: revision, ScopeRevision: "scope1",
		ParserRevision: "offline-openapi-2", PolicyRevision: "asm-offline-openapi-import-v1", Coverage: "partial", ObservedAt: apiT0}
	origin := asm.APIOriginIdentity{ScheduleID: sid, Scheme: "https", Host: "api.example.test", BasePath: "/"}
	org, err := asm.NewAPIOrigin(origin)
	if err != nil {
		panic(err)
	}
	for i := opFrom; i < opFrom+opCount; i++ {
		id := asm.APIOperationIdentity{ScheduleID: sid, ServiceID: org.ID, Method: "GET", Kind: asm.APIDeclaredTemplate, SafePath: fmt.Sprintf("/v1/o%d", i)}
		key, err := asm.APIOperationKey(id)
		if err != nil {
			panic(err)
		}
		in.Operations = append(in.Operations, APIIngestOperation{Identity: id, Origin: &origin, EvidenceRef: revision})
		for j := 0; j < paramCount; j++ {
			typ := "string"
			if variant>>j&1 == 1 {
				typ = "integer"
			}
			in.Parameters = append(in.Parameters, APIIngestParameter{Identity: asm.APIParameterIdentity{ScheduleID: sid, OperationID: key,
				Direction: "request", Location: "query", Name: fmt.Sprintf("p%d", j)}, EvidenceRef: revision,
				Claims: []APIIngestClaim{{Kind: asm.APISchemaKindType, Value: typ, Confidence: "high"},
					{Kind: asm.APISchemaKindRequiredness, Value: asm.APISchemaRequired, Confidence: "high"}}})
		}
	}
	return in
}

type apiCapShape struct {
	name string
	// fill builds a partial fill revision of n operations from opFrom.
	fill func(sid int64, rev string, opFrom, n int) APIRevisionInput
	// first builds the first-insert revision of sample k (operations that are not stored).
	first func(sid int64, k int) APIRevisionInput
	// reobs builds re-observation k of operations 0..1999 under a new revision id.
	reobs func(sid int64, pct, k int) APIRevisionInput
}

var apiCapShapes = []apiCapShape{
	{
		name: "observation_424",
		fill: func(sid int64, rev string, opFrom, n int) APIRevisionInput {
			return apiShapeRevision(sid, "scan", rev, opFrom, n, 0, 10)
		},
		first: func(sid int64, k int) APIRevisionInput {
			return apiShapeRevision(sid, fmt.Sprintf("first%d", k), "r1", 1_000_000+k*apiMaxOperationsPerRevision, apiMaxOperationsPerRevision, 0, 10)
		},
		reobs: func(sid int64, pct, k int) APIRevisionInput {
			in := apiShapeRevision(sid, "probe-max", fmt.Sprintf("l%d-%d", pct, k), 0, apiMaxOperationsPerRevision, 0, 10)
			in.Coverage = "complete"
			in.ObservedAt = apiT0.Add(time.Duration(pct)*time.Hour + time.Duration(k)*time.Second)
			return in
		},
	},
	{
		name: "specification_import",
		fill: func(sid int64, rev string, opFrom, n int) APIRevisionInput {
			return apiCapSpecRevision(sid, "import-fill", rev, opFrom, n, 10, 0)
		},
		first: func(sid int64, k int) APIRevisionInput {
			return apiCapSpecRevision(sid, fmt.Sprintf("import-first%d", k), "r1", 1_000_000+k*apiMaxOperationsPerRevision, apiMaxOperationsPerRevision, 10, 0)
		},
		reobs: func(sid int64, pct, k int) APIRevisionInput {
			// The probe source holds only this document: its baseline is its previous revision (#323 G2), whose members are
			// the same, and the variant differs from it, so every sample records claim changes against its predecessor, like
			// a second import of an edited document.
			in := apiCapSpecRevision(sid, "import-probe", fmt.Sprintf("l%d-%d", pct, k), 0, apiMaxOperationsPerRevision, 10, pct*64+k+1)
			in.ObservedAt = apiT0.Add(time.Duration(pct)*time.Hour + time.Duration(k)*time.Second)
			return in
		},
	},
}

// apiCapForget deletes a first-insert sample again: its source (which cascades to the ledger, the observations and the
// claims) and its operations and parameters, which exist only in that revision.
func apiCapForget(t *testing.T, d *DB, in APIRevisionInput) {
	t.Helper()
	ids := make([]string, len(in.Operations))
	for i, o := range in.Operations {
		k, err := asm.APIOperationKey(o.Identity)
		if err != nil {
			t.Fatal(err)
		}
		ids[i] = k
	}
	if _, err := d.Exec(`DELETE FROM asm_api_sources WHERE schedule_id = $1 AND source_id = $2`, in.ScheduleID, in.SourceID); err != nil {
		t.Fatal(err)
	}
	for _, tbl := range []string{"asm_api_parameters", "asm_api_operations"} {
		if _, err := d.Exec(`DELETE FROM `+tbl+` WHERE schedule_id = $1 AND operation_id = ANY($2::text[])`, in.ScheduleID, pqStringArray(ids)); err != nil {
			t.Fatal(err)
		}
	}
}

// apiCapStatementsIO is apiCapStatements with the I/O and WAL columns of pg_stat_statements (PostgreSQL 16 names), so a
// statement's time can be told apart as buffer reads, writes or CPU. DELETE statements are left out: the ingest without
// retention deletes nothing, and they are the benchmark's own cleanup of first-insert samples and its cascades.
func apiCapStatementsIO(t *testing.T, d *DB) []map[string]any {
	t.Helper()
	r, err := d.Query(`SELECT calls, total_exec_time, shared_blks_hit, shared_blks_read, shared_blks_dirtied, shared_blks_written,
  blk_read_time, blk_write_time, wal_records, wal_fpi, wal_bytes::bigint, regexp_replace(query, '\s+', ' ', 'g')
FROM pg_stat_statements WHERE dbid = (SELECT oid FROM pg_database WHERE datname = current_database())
  AND query NOT LIKE '%pg_stat_statements%' AND query NOT LIKE 'DELETE FROM%' ORDER BY total_exec_time DESC LIMIT 12`)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	var out []map[string]any
	for r.Next() {
		var calls, hit, read, dirtied, written, walRec, walFPI, walBytes int64
		var total, rt, wt float64
		var q string
		if err := r.Scan(&calls, &total, &hit, &read, &dirtied, &written, &rt, &wt, &walRec, &walFPI, &walBytes, &q); err != nil {
			t.Fatal(err)
		}
		if len(q) > 140 {
			q = q[:140]
		}
		out = append(out, map[string]any{"calls": calls, "total_ms": total, "blks_hit": hit, "blks_read": read, "blks_dirtied": dirtied,
			"blks_written": written, "blk_read_ms": rt, "blk_write_ms": wt, "wal_records": walRec, "wal_fpi": walFPI, "wal_bytes": walBytes, "query": q})
	}
	if err := r.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func apiCapCheckpoints(t *testing.T, d *DB) map[string]int64 {
	t.Helper()
	var timed, req, buffers int64
	if err := d.QueryRow(`SELECT checkpoints_timed, checkpoints_req, buffers_checkpoint FROM pg_stat_bgwriter`).Scan(&timed, &req, &buffers); err != nil {
		t.Fatal(err)
	}
	return map[string]int64{"checkpoints_timed": timed, "checkpoints_req": req, "buffers_checkpoint": buffers}
}

func TestAPIInventoryCapacityIngestPhases(t *testing.T) {
	if os.Getenv("ARTEX_API_CAPACITY") != "1" {
		t.Skip("capacity measurement runs only with ARTEX_API_CAPACITY=1")
	}
	out := os.Getenv("ARTEX_API_CAPACITY_PHASES_OUT")
	if out == "" {
		out = "api-inventory-capacity-phases.json"
	}
	firstN, reobsN, replayN := 10, 20, 20
	results := map[string]any{"started_at": time.Now().UTC().Format(time.RFC3339), "load_start": apiCapLoad(),
		"samples": map[string]int{"first_insert": firstN, "reobservation": reobsN, "replay": replayN}}
	write := func() {
		b, err := json.MarshalIndent(results, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(out, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	defer write()
	// ARTEX_API_CAPACITY_SHAPE runs one shape; ARTEX_API_CAPACITY_LEVEL measures one level (the fill still runs).
	only, onlyLevel := os.Getenv("ARTEX_API_CAPACITY_SHAPE"), os.Getenv("ARTEX_API_CAPACITY_LEVEL")
	for _, sh := range apiCapShapes {
		if only != "" && only != sh.name {
			continue
		}
		d := apiTestDB(t, "apicapph")
		results["variant"] = apiCapVariant(t, d)
		ctx := context.Background()
		if _, err := d.Exec(`CREATE EXTENSION IF NOT EXISTS pg_stat_statements`); err != nil {
			t.Fatal(err)
		}
		sid := apiTestSchedule(t, d, "capphases-"+sh.name)
		var levels []map[string]any
		filled, rev := 0, 0
		fillTo := func(target int) apiCapDur {
			var ds apiCapDur
			for filled < target {
				n := min(apiMaxOperationsPerRevision, target-filled)
				start := time.Now()
				if _, err := d.IngestAPIRevision(ctx, sh.fill(sid, fmt.Sprintf("f%d", rev), filled, n)); err != nil {
					t.Fatalf("%s fill %d: %v", sh.name, rev, err)
				}
				if n == apiMaxOperationsPerRevision {
					ds = append(ds, time.Since(start))
				}
				filled += n
				rev++
			}
			return ds
		}
		for _, pct := range []int{50, 100} {
			target := apiMaxOperationsPerSchedule * pct / 100
			lv := map[string]any{"level_pct": pct, "load_before": apiCapLoad(), "pg": apiCapPGInfo(t, d)}
			// First insert: at 100 % the schedule has room for no new operation, so those samples run at 100 % minus one
			// maximum revision and fill the schedule to exactly 100 %.
			firstAt := target
			if pct == 100 {
				firstAt = target - apiMaxOperationsPerRevision
			}
			if onlyLevel == "50" && pct == 100 {
				break // do not fill a level that is not measured
			}
			if onlyLevel != "" && onlyLevel != fmt.Sprint(pct) {
				fillTo(target)
				if pct == 50 {
					if _, err := d.IngestAPIRevision(ctx, sh.reobs(sid, 0, 0)); err != nil {
						t.Fatal(err)
					}
				}
				continue
			}
			lv["fill_full_size_revisions"] = fillTo(firstAt).summary()
			lv["first_insert_occupancy_operations"] = firstAt
			apiCapStatReset(t, d)
			cp0 := apiCapCheckpoints(t, d)
			var first apiCapPhases
			for k := 0; k < firstN; k++ {
				in := sh.first(sid, pct*100+k)
				apiCapIngestPhases(t, d, in, &first, apiCapOK)
				apiCapForget(t, d, in)
			}
			lv["first_insert"] = map[string]any{"phases": first.summary(), "statements": apiCapStatementsIO(t, d),
				"checkpoints_before": cp0, "checkpoints_after": apiCapCheckpoints(t, d)}
			lv["fill_full_size_revisions_2"] = fillTo(target).summary()
			lv["operations"], lv["parameters"] = filled, filled*10

			if pct == 50 {
				// One untimed revision of the probe source first, so every timed sample has a predecessor to compare with.
				if _, err := d.IngestAPIRevision(ctx, sh.reobs(sid, 0, 0)); err != nil {
					t.Fatal(err)
				}
			}
			apiCapStatReset(t, d)
			cp0 = apiCapCheckpoints(t, d)
			var reobs apiCapPhases
			var last APIRevisionInput
			for k := 0; k < reobsN; k++ {
				last = sh.reobs(sid, pct, k)
				apiCapIngestPhases(t, d, last, &reobs, apiCapOK)
			}
			lv["reobservation"] = map[string]any{"phases": reobs.summary(), "statements": apiCapStatementsIO(t, d),
				"checkpoints_before": cp0, "checkpoints_after": apiCapCheckpoints(t, d)}

			apiCapStatReset(t, d)
			var replay apiCapPhases
			for k := 0; k < replayN; k++ {
				apiCapIngestPhases(t, d, last, &replay, apiCapReplay)
			}
			lv["replay"] = map[string]any{"phases": replay.summary(), "statements": apiCapStatementsIO(t, d)}
			lv["sizes"] = apiCapSizes(t, d)
			lv["memory"] = apiCapMem()
			lv["load_after"] = apiCapLoad()
			levels = append(levels, lv)
			t.Logf("%s %d%%: first p50/p95 %.0f/%.0f ms, re-observation p50/p95 %.0f/%.0f ms (%d over 10 s), replay p50 %.0f ms, load %s",
				sh.name, pct, first.total.ms(50), first.total.ms(95), reobs.total.ms(50), reobs.total.ms(95), reobs.overDeadline,
				replay.total.ms(50), apiCapLoad())
			results[sh.name] = levels
			write()
		}
	}
	results["load_end"] = apiCapLoad()
	results["finished_at"] = time.Now().UTC().Format(time.RFC3339)
}
