package db

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
)

// Issue #501: the first maximum-size imports into a new database took 149–193 s (#426, PR #499) because the foreign key
// check of asm_api_schema_claims against asm_api_parameter_observations picked the 5018 index while the observation
// table had no statistics, and filtered parameter_id over the whole revision. Migration 5022 replaced that index.
//
// TestAPIInventoryFirstImportFKPlan is the regression test at the maximum size. It ingests maximum import-shape
// revisions (2,000 operations x 10 parameters x 2 claims) into a fresh temporary database and records, after each, the
// ingest time, the generic plan of the claims foreign key check and of the prune cascade lookup (both with EXPLAIN
// (ANALYZE, BUFFERS)), and whether the table has been analyzed; then it times one ANALYZE and records the plans again.
// It fails when a foreign key check plan filters parameter_id instead of looking it up (apiFKCheckPlanOK). Same gate as
// TestAPIInventoryCapacity (ARTEX_API_CAPACITY=1; a skip is not a pass). Results go to ARTEX_API_CAPACITY_FKPLAN_OUT
// (default api-inventory-fk-plan.json); ARTEX_API_CAPACITY_FKPLAN_REVISIONS sets the number of revisions (default 3).
// TestMigrationAPIIndexOrderClaimsCheckPlanWithoutStatistics checks the same plan property at a small size on every run.

// apiFKCheckSQL is the query of the RI trigger of the claims foreign key (ri_triggers.c, RI_PLAN_CHECK_LOOKUPPK) and
// apiFKCascadeSQL the lookup of the cascade from asm_api_operation_observations (RI_PLAN_CASCADE_ONDELETE uses the same
// predicate in a DELETE).
const (
	apiFKCheckSQL   = `SELECT 1 FROM ONLY asm_api_parameter_observations x WHERE schedule_id OPERATOR(pg_catalog.=) $1 AND source_id OPERATOR(pg_catalog.=) $2 AND revision_id OPERATOR(pg_catalog.=) $3 AND parameter_id OPERATOR(pg_catalog.=) $4 FOR KEY SHARE OF x`
	apiFKCascadeSQL = `SELECT 1 FROM ONLY asm_api_parameter_observations x WHERE schedule_id OPERATOR(pg_catalog.=) $1 AND source_id OPERATOR(pg_catalog.=) $2 AND revision_id OPERATOR(pg_catalog.=) $3 AND operation_id OPERATOR(pg_catalog.=) $4 FOR KEY SHARE OF x`
)

// apiFKPlanImportRevision is the offline import shape: opCount declared GET templates /v1/o<i> from opFrom, of one
// origin, with paramCount required query parameters each, every parameter with a string type claim and a requiredness
// claim of confidence high, partial coverage (#323 G2). It is the fixture of #426 (PR #499).
func apiFKPlanImportRevision(sid int64, source, revision string, opFrom, opCount, paramCount int) APIRevisionInput {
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
			in.Parameters = append(in.Parameters, APIIngestParameter{Identity: asm.APIParameterIdentity{ScheduleID: sid, OperationID: key,
				Direction: "request", Location: "query", Name: fmt.Sprintf("p%d", j)}, EvidenceRef: revision,
				Claims: []APIIngestClaim{{Kind: asm.APISchemaKindType, Value: "string", Confidence: "high"},
					{Kind: asm.APISchemaKindRequiredness, Value: asm.APISchemaRequired, Confidence: "high"}}})
		}
	}
	return in
}

// apiFKPlan returns EXPLAIN (ANALYZE, BUFFERS) of q as a generic plan (as the RI trigger caches it), for the parameter
// or operation of one stored observation of the given revision. It runs in a transaction that is rolled back.
func apiFKPlan(t *testing.T, d *DB, q string, sid int64, source, revision, column string) []string {
	t.Helper()
	ctx := context.Background()
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	// A prepared statement belongs to the session, not to the transaction: drop it before the connection returns to the pool.
	defer tx.ExecContext(ctx, `DEALLOCATE apifkplan`)
	var key string
	if err := tx.QueryRowContext(ctx, `SELECT `+column+` FROM asm_api_parameter_observations WHERE schedule_id = $1 AND source_id = $2 AND revision_id = $3 ORDER BY `+column+` DESC LIMIT 1`,
		sid, source, revision).Scan(&key); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{`SET LOCAL plan_cache_mode = force_generic_plan`, `PREPARE apifkplan(bigint, text, text, text) AS ` + q} {
		if _, err := tx.ExecContext(ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	// EXECUTE takes no bind parameters, so the server quotes the values into its text.
	var exec string
	if err := tx.QueryRowContext(ctx, `SELECT format('EXPLAIN (ANALYZE, BUFFERS) EXECUTE apifkplan(%s, %L, %L, %L)', $1::bigint, $2::text, $3::text, $4::text)`,
		sid, source, revision, key).Scan(&exec); err != nil {
		t.Fatal(err)
	}
	rows, err := tx.QueryContext(ctx, exec)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var l string
		if err := rows.Scan(&l); err != nil {
			t.Fatal(err)
		}
		out = append(out, l)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// apiFKCheckPlanOK says whether a plan of apiFKCheckSQL looks the parameter up: an index scan whose index condition binds
// parameter_id. The plan #501 found binds only schedule_id, source_id and revision_id and filters parameter_id.
func apiFKCheckPlanOK(plan []string) error {
	for _, l := range plan {
		if strings.Contains(l, "Index Cond:") {
			if !strings.Contains(l, "parameter_id") {
				return fmt.Errorf("the index condition does not bind parameter_id (%s via %s)", strings.TrimSpace(l), apiFKPlanIndex(plan))
			}
			return nil
		}
	}
	return errors.New("no index scan")
}

// apiFKTableStats is the statistics state of asm_api_parameter_observations.
func apiFKTableStats(t *testing.T, d *DB) map[string]any {
	t.Helper()
	var reltuples float64
	var relpages, analyzes, autoanalyzes int64
	var statCols int
	if err := d.QueryRow(`SELECT c.reltuples, c.relpages, s.analyze_count, s.autoanalyze_count,
  (SELECT count(*) FROM pg_stats WHERE schemaname = current_schema() AND tablename = 'asm_api_parameter_observations')
FROM pg_class c JOIN pg_stat_user_tables s ON s.relid = c.oid WHERE c.oid = 'asm_api_parameter_observations'::regclass`).Scan(
		&reltuples, &relpages, &analyzes, &autoanalyzes, &statCols); err != nil {
		t.Fatal(err)
	}
	return map[string]any{"reltuples": reltuples, "relpages": relpages, "analyze_count": analyzes, "autoanalyze_count": autoanalyzes,
		"pg_stats_columns": statCols}
}

// apiFKIndexes lists the indexes of asm_api_parameter_observations, so a result names the schema it was measured on.
func apiFKIndexes(t *testing.T, d *DB) []string {
	t.Helper()
	rows, err := d.Query(`SELECT indexdef FROM pg_indexes WHERE schemaname = current_schema() AND tablename = 'asm_api_parameter_observations' ORDER BY indexname`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// apiFKPlanIndex is the index the first scan node of a plan uses ("" when none).
func apiFKPlanIndex(plan []string) string {
	for _, l := range plan {
		if i := strings.Index(l, " using "); i >= 0 {
			if f := strings.Fields(l[i+len(" using "):]); len(f) > 0 {
				return f[0]
			}
		}
	}
	return ""
}

func TestAPIInventoryFirstImportFKPlan(t *testing.T) {
	if os.Getenv("ARTEX_API_CAPACITY") != "1" {
		t.Skip("capacity measurement runs only with ARTEX_API_CAPACITY=1")
	}
	out := os.Getenv("ARTEX_API_CAPACITY_FKPLAN_OUT")
	if out == "" {
		out = "api-inventory-fk-plan.json"
	}
	n := 3
	if v := os.Getenv("ARTEX_API_CAPACITY_FKPLAN_REVISIONS"); v != "" {
		if _, err := fmt.Sscan(v, &n); err != nil || n < 1 {
			t.Fatalf("ARTEX_API_CAPACITY_FKPLAN_REVISIONS=%q", v)
		}
	}
	d := apiTestDB(t, "apifkplan")
	ctx := context.Background()
	sid := apiTestSchedule(t, d, "fkplan")
	results := map[string]any{"started_at": time.Now().UTC().Format(time.RFC3339), "load_start": apiCapLoad(), "pg": apiCapPGInfo(t, d),
		"indexes": apiFKIndexes(t, d), "stats_before": apiFKTableStats(t, d)}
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
	var revs []map[string]any
	for r := 0; r < n; r++ {
		rev := fmt.Sprintf("f%d", r)
		in := apiFKPlanImportRevision(sid, "import-fill", rev, r*apiMaxOperationsPerRevision, apiMaxOperationsPerRevision, 10)
		start := time.Now()
		if _, err := d.IngestAPIRevision(ctx, in); err != nil {
			t.Fatalf("revision %d: %v", r, err)
		}
		took := time.Since(start)
		stats := apiFKTableStats(t, d)
		check := apiFKPlan(t, d, apiFKCheckSQL, sid, "import-fill", rev, "parameter_id")
		cascade := apiFKPlan(t, d, apiFKCascadeSQL, sid, "import-fill", rev, "operation_id")
		revs = append(revs, map[string]any{"revision": rev, "ingest_ms": float64(took.Microseconds()) / 1000, "stats_after": stats,
			"fk_check_index": apiFKPlanIndex(check), "fk_check_plan": check, "cascade_index": apiFKPlanIndex(cascade), "cascade_plan": cascade,
			"load": apiCapLoad()})
		results["revisions"] = revs
		t.Logf("revision %s: %.1f s, fk check via %s, cascade via %s, statistics columns %v, load %s", rev, took.Seconds(),
			apiFKPlanIndex(check), apiFKPlanIndex(cascade), stats["pg_stats_columns"], apiCapLoad())
		if err := apiFKCheckPlanOK(check); err != nil {
			t.Errorf("revision %s: claims foreign key check: %v\n%s", rev, err, strings.Join(check, "\n"))
		}
	}
	start := time.Now()
	if _, err := d.Exec(`ANALYZE asm_api_parameter_observations`); err != nil {
		t.Fatal(err)
	}
	results["analyze_ms"] = float64(time.Since(start).Microseconds()) / 1000
	last := fmt.Sprintf("f%d", n-1)
	check := apiFKPlan(t, d, apiFKCheckSQL, sid, "import-fill", last, "parameter_id")
	cascade := apiFKPlan(t, d, apiFKCascadeSQL, sid, "import-fill", last, "operation_id")
	results["after_analyze"] = map[string]any{"stats": apiFKTableStats(t, d), "fk_check_index": apiFKPlanIndex(check), "fk_check_plan": check,
		"cascade_index": apiFKPlanIndex(cascade), "cascade_plan": cascade}
	if err := apiFKCheckPlanOK(check); err != nil {
		t.Errorf("after ANALYZE: claims foreign key check: %v\n%s", err, strings.Join(check, "\n"))
	}
	results["load_end"] = apiCapLoad()
	results["finished_at"] = time.Now().UTC().Format(time.RFC3339)
}
