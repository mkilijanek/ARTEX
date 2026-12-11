package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

// Storage of the Benchmark Center (migration 5011, issue #251, ADR 0019). The tables hold durable jobs and their raw
// samples. The caller (the benchmark API and runner) validates the plan; this layer enforces what the database can
// enforce: one active run, the idempotency key, the fence of the executor and write-once samples.

// Benchmark run states. Active states hold the single-active-run index.
const (
	BenchmarkQueued      = "queued"
	BenchmarkPreflight   = "preflight"
	BenchmarkRunning     = "running"
	BenchmarkCanceling   = "canceling"
	BenchmarkCompleted   = "completed"
	BenchmarkFailed      = "failed"
	BenchmarkCanceled    = "canceled"
	BenchmarkInterrupted = "interrupted"
)

// BenchmarkTerminal reports whether state is a final one.
func BenchmarkTerminal(state string) bool {
	switch state {
	case BenchmarkCompleted, BenchmarkFailed, BenchmarkCanceled, BenchmarkInterrupted:
		return true
	}
	return false
}

var (
	// ErrBenchmarkBusy: another run is active (queued, preflight, running or canceling).
	ErrBenchmarkBusy = errors.New("benchmark: another run is active")
	// ErrBenchmarkIdempotencyConflict: the key was used with a different plan.
	ErrBenchmarkIdempotencyConflict = errors.New("benchmark: the idempotency key was used with a different plan")
	// ErrBenchmarkNotFound: no such run.
	ErrBenchmarkNotFound = errors.New("benchmark: run not found")
	// ErrBenchmarkFenced: the executor's lease or fence is no longer current; it must stop writing.
	ErrBenchmarkFenced = errors.New("benchmark: the lease was lost")
	// ErrBenchmarkBadState: the transition is not allowed from the current state.
	ErrBenchmarkBadState = errors.New("benchmark: the run is not in a state that allows this")
)

// BenchmarkRun is one row of benchmark_runs.
type BenchmarkRun struct {
	ID              string          `json:"id"`
	IdempotencyKey  string          `json:"-"`
	InitiatorID     *int64          `json:"initiator_id"`
	PlanVersion     int             `json:"plan_version"`
	PlanHash        string          `json:"plan_hash"`
	Plan            json.RawMessage `json:"plan"`
	State           string          `json:"state"`
	CancelRequested bool            `json:"cancel_requested"`
	LeaseOwner      *string         `json:"-"`
	LeaseExpiresAt  *time.Time      `json:"-"`
	Fence           int64           `json:"-"`
	Manifest        json.RawMessage `json:"manifest"`
	Outcome         json.RawMessage `json:"outcome"`
	ErrorClass      *string         `json:"error_class"`
	CreatedAt       time.Time       `json:"created_at"`
	StartedAt       *time.Time      `json:"started_at"`
	FinishedAt      *time.Time      `json:"finished_at"`
	DeadlineAt      *time.Time      `json:"deadline_at"`
}

const benchmarkRunCols = `id, idempotency_key, initiator_id, plan_version, plan_hash, plan, state, cancel_requested,
lease_owner, lease_expires_at, fence, manifest, outcome, error_class, created_at, started_at, finished_at, deadline_at`

func scanBenchmarkRun(row interface{ Scan(...any) error }) (*BenchmarkRun, error) {
	var r BenchmarkRun
	var plan, manifest, outcome []byte
	err := row.Scan(&r.ID, &r.IdempotencyKey, &r.InitiatorID, &r.PlanVersion, &r.PlanHash, &plan, &r.State, &r.CancelRequested,
		&r.LeaseOwner, &r.LeaseExpiresAt, &r.Fence, &manifest, &outcome, &r.ErrorClass, &r.CreatedAt, &r.StartedAt, &r.FinishedAt, &r.DeadlineAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrBenchmarkNotFound
	}
	if err != nil {
		return nil, err
	}
	r.Plan, r.Manifest, r.Outcome = plan, manifest, outcome
	return &r, nil
}

// BenchmarkRunInput is what the API gives to CreateBenchmarkRun.
type BenchmarkRunInput struct {
	ID             string // a new UUID chosen by the caller
	IdempotencyKey string
	InitiatorID    *int64
	PlanVersion    int
	PlanHash       string
	Plan           json.RawMessage
	DeadlineAt     *time.Time
}

// CreateBenchmarkRun stores a queued run. A repeated start with the same initiator, key and plan hash returns the
// existing run with created == false; the same key with another plan hash is ErrBenchmarkIdempotencyConflict; a start
// while another run is active is ErrBenchmarkBusy. Two concurrent starts yield at most one active run because the unique
// index decides, not this code.
func (d *DB) CreateBenchmarkRun(ctx context.Context, in BenchmarkRunInput) (run *BenchmarkRun, created bool, err error) {
	row := d.QueryRowContext(ctx, `INSERT INTO benchmark_runs(id, idempotency_key, initiator_id, plan_version, plan_hash, plan, deadline_at)
VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING `+benchmarkRunCols, in.ID, in.IdempotencyKey, in.InitiatorID, in.PlanVersion, in.PlanHash, []byte(in.Plan), in.DeadlineAt)
	run, err = scanBenchmarkRun(row)
	if err == nil {
		return run, true, nil
	}
	var pe *pgconn.PgError
	if !errors.As(err, &pe) || pe.Code != "23505" {
		return nil, false, err
	}
	switch pe.ConstraintName {
	case "idx_benchmark_runs_idempotency":
		// The key exists. Return it when the plan is the same; the lookup is by initiator and key.
		ex, gerr := scanBenchmarkRun(d.QueryRowContext(ctx, `SELECT `+benchmarkRunCols+` FROM benchmark_runs
WHERE COALESCE(initiator_id, 0) = COALESCE($1::bigint, 0) AND idempotency_key = $2`, in.InitiatorID, in.IdempotencyKey))
		if gerr != nil {
			return nil, false, gerr
		}
		if ex.PlanHash != in.PlanHash {
			return nil, false, ErrBenchmarkIdempotencyConflict
		}
		return ex, false, nil
	case "idx_benchmark_runs_one_active":
		return nil, false, ErrBenchmarkBusy
	}
	return nil, false, err
}

// GetBenchmarkRun returns one run.
func (d *DB) GetBenchmarkRun(ctx context.Context, id string) (*BenchmarkRun, error) {
	return scanBenchmarkRun(d.QueryRowContext(ctx, `SELECT `+benchmarkRunCols+` FROM benchmark_runs WHERE id = $1`, id))
}

// ListBenchmarkRuns returns runs newest first. limit is clamped to 1..200; offset is not negative.
func (d *DB) ListBenchmarkRuns(ctx context.Context, state string, limit, offset int) ([]*BenchmarkRun, error) {
	if limit < 1 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	if offset < 0 {
		offset = 0
	}
	rows, err := d.QueryContext(ctx, `SELECT `+benchmarkRunCols+` FROM benchmark_runs WHERE ($1 = '' OR state = $1)
ORDER BY created_at DESC, id LIMIT $2 OFFSET $3`, state, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*BenchmarkRun
	for rows.Next() {
		r, err := scanBenchmarkRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ClaimBenchmarkRun gives the executor `owner` the lease of a queued run (or takes over a run whose lease expired only
// when the caller first marked it interrupted: an expired run is never resumed). It returns the new fence. The run moves
// to preflight. A run that is not queued is ErrBenchmarkBadState.
func (d *DB) ClaimBenchmarkRun(ctx context.Context, id, owner string, ttl time.Duration) (fence int64, err error) {
	err = d.QueryRowContext(ctx, `UPDATE benchmark_runs SET state = 'preflight', lease_owner = $2,
lease_expires_at = now() + $3::interval, fence = fence + 1, started_at = COALESCE(started_at, now())
WHERE id = $1 AND state = 'queued' RETURNING fence`, id, owner, ttl.String()).Scan(&fence)
	if errors.Is(err, sql.ErrNoRows) {
		if _, gerr := d.GetBenchmarkRun(ctx, id); gerr != nil {
			return 0, gerr
		}
		return 0, ErrBenchmarkBadState
	}
	return fence, err
}

// benchmarkNext lists the transitions an executor may make.
var benchmarkNext = map[string][]string{
	BenchmarkPreflight: {BenchmarkRunning, BenchmarkFailed, BenchmarkCanceled},
	BenchmarkRunning:   {BenchmarkCompleted, BenchmarkFailed, BenchmarkCanceled},
	BenchmarkCanceling: {BenchmarkCanceled, BenchmarkFailed},
}

// AdvanceBenchmarkRun moves a run to `to` when the fence is current, the lease has not expired and the transition is
// allowed. A terminal state sets finished_at and releases the lease. outcome and errClass are stored with a terminal
// state. A run in canceling can only end canceled or failed.
func (d *DB) AdvanceBenchmarkRun(ctx context.Context, id string, fence int64, to string, outcome json.RawMessage, errClass string) error {
	run, err := d.GetBenchmarkRun(ctx, id)
	if err != nil {
		return err
	}
	allowed := false
	for _, n := range benchmarkNext[run.State] {
		if n == to {
			allowed = true
		}
	}
	if !allowed {
		return ErrBenchmarkBadState
	}
	terminal := BenchmarkTerminal(to)
	var oc any
	if len(outcome) > 0 {
		oc = []byte(outcome)
	}
	res, err := d.ExecContext(ctx, `UPDATE benchmark_runs SET state = $3,
outcome = CASE WHEN $4 THEN COALESCE($5::jsonb, outcome) ELSE outcome END,
error_class = CASE WHEN $4 THEN NULLIF($6, '') ELSE error_class END,
finished_at = CASE WHEN $4 THEN now() ELSE finished_at END,
lease_owner = CASE WHEN $4 THEN NULL ELSE lease_owner END,
lease_expires_at = CASE WHEN $4 THEN NULL ELSE lease_expires_at END
WHERE id = $1 AND fence = $2 AND state = $7 AND lease_expires_at > now()`, id, fence, to, terminal, oc, errClass, run.State)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrBenchmarkFenced
	}
	return nil
}

// RenewBenchmarkLease extends the lease of the current fence.
func (d *DB) RenewBenchmarkLease(ctx context.Context, id string, fence int64, ttl time.Duration) error {
	res, err := d.ExecContext(ctx, `UPDATE benchmark_runs SET lease_expires_at = now() + $3::interval
WHERE id = $1 AND fence = $2 AND lease_expires_at > now() AND state IN ('preflight', 'running', 'canceling')`, id, fence, ttl.String())
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrBenchmarkFenced
	}
	return nil
}

// SetBenchmarkManifest stores the manifest of a run (fenced).
func (d *DB) SetBenchmarkManifest(ctx context.Context, id string, fence int64, manifest json.RawMessage) error {
	res, err := d.ExecContext(ctx, `UPDATE benchmark_runs SET manifest = $3 WHERE id = $1 AND fence = $2 AND lease_expires_at > now()`, id, fence, []byte(manifest))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrBenchmarkFenced
	}
	return nil
}

// RequestBenchmarkCancel asks a run to stop. A queued run (no executor yet) is canceled at once; a preflight or
// running run becomes canceling and its executor ends it canceled. Terminal runs are ErrBenchmarkBadState. The call is
// idempotent for a run that is already canceling.
func (d *DB) RequestBenchmarkCancel(ctx context.Context, id string) (state string, err error) {
	err = d.QueryRowContext(ctx, `UPDATE benchmark_runs SET cancel_requested = TRUE,
state = CASE WHEN state = 'queued' THEN 'canceled' ELSE 'canceling' END,
finished_at = CASE WHEN state = 'queued' THEN now() ELSE finished_at END
WHERE id = $1 AND state IN ('queued', 'preflight', 'running', 'canceling') RETURNING state`, id).Scan(&state)
	if errors.Is(err, sql.ErrNoRows) {
		if _, gerr := d.GetBenchmarkRun(ctx, id); gerr != nil {
			return "", gerr
		}
		return "", ErrBenchmarkBadState
	}
	return state, err
}

// InterruptStaleBenchmarkRuns marks every active run whose lease is absent or expired as interrupted and keeps its
// samples. It is called at start-up and periodically. An interrupted run is never resumed: a replay could repeat calls
// that cost money. It returns the number of runs changed.
func (d *DB) InterruptStaleBenchmarkRuns(ctx context.Context) (int64, error) {
	res, err := d.ExecContext(ctx, `UPDATE benchmark_runs SET state = 'interrupted', finished_at = now(), error_class = 'lease_lost',
lease_owner = NULL, lease_expires_at = NULL
WHERE state IN ('preflight', 'running', 'canceling') AND (lease_expires_at IS NULL OR lease_expires_at <= now())`)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// BenchmarkSample is one raw measurement. Value is nil when there is no number.
type BenchmarkSample struct {
	ID         int64     `json:"id"`
	RunID      string    `json:"run_id"`
	CaseID     string    `json:"case_id"`
	Cohort     string    `json:"cohort"`
	Repetition int       `json:"repetition"`
	Attempt    int       `json:"attempt"`
	Metric     string    `json:"metric"`
	Phase      string    `json:"phase"`
	Status     string    `json:"status"`
	Value      *float64  `json:"value"`
	Unit       string    `json:"unit"`
	Source     string    `json:"source"`
	ErrorClass *string   `json:"error_class"`
	StartedAt  time.Time `json:"started_at"`
	ElapsedNs  *int64    `json:"elapsed_ns"`
}

// MaxBenchmarkSamplesPerCall bounds one RecordBenchmarkSamples call and one page of ListBenchmarkSamples.
const MaxBenchmarkSamplesPerCall = 1000

// RecordBenchmarkSamples inserts samples for a run when the fence is current, in one transaction. A sample that already
// exists (same run, case, cohort, repetition, attempt and metric) is left as it is: samples are written once. It returns
// the number inserted.
func (d *DB) RecordBenchmarkSamples(ctx context.Context, runID string, fence int64, samples []BenchmarkSample) (int, error) {
	if len(samples) == 0 {
		return 0, nil
	}
	if len(samples) > MaxBenchmarkSamplesPerCall {
		return 0, errors.New("benchmark: too many samples in one call")
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var ok bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM benchmark_runs WHERE id = $1 AND fence = $2
AND lease_expires_at > now() AND state IN ('preflight', 'running', 'canceling') FOR SHARE)`, runID, fence).Scan(&ok); err != nil {
		return 0, err
	}
	if !ok {
		return 0, ErrBenchmarkFenced
	}
	n := 0
	for _, s := range samples {
		if s.Attempt < 1 {
			s.Attempt = 1
		}
		res, err := tx.ExecContext(ctx, `INSERT INTO benchmark_samples(run_id, case_id, cohort, repetition, attempt, metric, phase, status,
value, unit, source, error_class, elapsed_ns) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
ON CONFLICT (run_id, case_id, cohort, repetition, attempt, metric) DO NOTHING`,
			runID, s.CaseID, s.Cohort, s.Repetition, s.Attempt, s.Metric, s.Phase, s.Status, s.Value, s.Unit, s.Source, s.ErrorClass, s.ElapsedNs)
		if err != nil {
			return 0, err
		}
		c, _ := res.RowsAffected()
		n += int(c)
	}
	return n, tx.Commit()
}

// ListBenchmarkSamples pages the samples of a run by id, after afterID, at most limit (clamped to 1..1000).
func (d *DB) ListBenchmarkSamples(ctx context.Context, runID string, afterID int64, limit int) ([]BenchmarkSample, error) {
	if limit < 1 || limit > MaxBenchmarkSamplesPerCall {
		limit = MaxBenchmarkSamplesPerCall
	}
	rows, err := d.QueryContext(ctx, `SELECT id, run_id, case_id, cohort, repetition, attempt, metric, phase, status, value, unit,
source, error_class, started_at, elapsed_ns FROM benchmark_samples WHERE run_id = $1 AND id > $2 ORDER BY id LIMIT $3`, runID, afterID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []BenchmarkSample
	for rows.Next() {
		var s BenchmarkSample
		if err := rows.Scan(&s.ID, &s.RunID, &s.CaseID, &s.Cohort, &s.Repetition, &s.Attempt, &s.Metric, &s.Phase, &s.Status, &s.Value,
			&s.Unit, &s.Source, &s.ErrorClass, &s.StartedAt, &s.ElapsedNs); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// BenchmarkCaseResult is the stored state of one case of a run.
type BenchmarkCaseResult struct {
	RunID         string          `json:"run_id"`
	CaseID        string          `json:"case_id"`
	Status        string          `json:"status"`
	Verdict       *string         `json:"verdict"`
	SkipReason    *string         `json:"skip_reason"`
	CleanupStatus string          `json:"cleanup_status"`
	Detail        json.RawMessage `json:"detail"`
}

// UpsertBenchmarkCaseResult writes the state of a case (fenced). Unlike samples, this row is a status that moves
// forward (pending, running, completed), so it is updated in place.
func (d *DB) UpsertBenchmarkCaseResult(ctx context.Context, fence int64, c BenchmarkCaseResult) error {
	res, err := d.ExecContext(ctx, `INSERT INTO benchmark_case_results(run_id, case_id, status, verdict, skip_reason, cleanup_status, detail)
SELECT $1, $2, $3, $4, $5, $6, $7 FROM benchmark_runs WHERE id = $1 AND fence = $8 AND lease_expires_at > now()
ON CONFLICT (run_id, case_id) DO UPDATE SET status = EXCLUDED.status, verdict = EXCLUDED.verdict, skip_reason = EXCLUDED.skip_reason,
cleanup_status = EXCLUDED.cleanup_status, detail = EXCLUDED.detail, updated_at = now()`,
		c.RunID, c.CaseID, c.Status, c.Verdict, c.SkipReason, orDefault(c.CleanupStatus, "none"), nullJSON(c.Detail), fence)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrBenchmarkFenced
	}
	return nil
}

func orDefault(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

func nullJSON(b json.RawMessage) any {
	if len(b) == 0 {
		return nil
	}
	return []byte(b)
}

// ListBenchmarkCaseResults returns the cases of a run in case id order.
func (d *DB) ListBenchmarkCaseResults(ctx context.Context, runID string) ([]BenchmarkCaseResult, error) {
	rows, err := d.QueryContext(ctx, `SELECT run_id, case_id, status, verdict, skip_reason, cleanup_status, detail
FROM benchmark_case_results WHERE run_id = $1 ORDER BY case_id`, runID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []BenchmarkCaseResult
	for rows.Next() {
		var c BenchmarkCaseResult
		var detail []byte
		if err := rows.Scan(&c.RunID, &c.CaseID, &c.Status, &c.Verdict, &c.SkipReason, &c.CleanupStatus, &detail); err != nil {
			return nil, err
		}
		c.Detail = detail
		out = append(out, c)
	}
	return out, rows.Err()
}

// SetBenchmarkBaseline labels a terminal run as a baseline. Moving a label to another run is allowed; it is metadata
// and never edits a sample. A run that is not terminal is ErrBenchmarkBadState.
func (d *DB) SetBenchmarkBaseline(ctx context.Context, label, runID string, by *int64) error {
	res, err := d.ExecContext(ctx, `INSERT INTO benchmark_baselines(label, run_id, created_by)
SELECT $1, id, $3 FROM benchmark_runs WHERE id = $2 AND state IN ('completed', 'failed', 'canceled', 'interrupted')
ON CONFLICT (label) DO UPDATE SET run_id = EXCLUDED.run_id, created_by = EXCLUDED.created_by, created_at = now()`, label, runID, by)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		if _, gerr := d.GetBenchmarkRun(ctx, runID); gerr != nil {
			return gerr
		}
		return ErrBenchmarkBadState
	}
	return nil
}

// DeleteBenchmarkRun deletes a terminal run with its samples and cases. A run that a baseline label points to is
// refused (ErrBenchmarkBadState): the label must be moved first.
func (d *DB) DeleteBenchmarkRun(ctx context.Context, id string) error {
	res, err := d.ExecContext(ctx, `DELETE FROM benchmark_runs WHERE id = $1 AND state IN ('completed', 'failed', 'canceled', 'interrupted')
AND NOT EXISTS (SELECT 1 FROM benchmark_baselines WHERE run_id = $1)`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		if _, gerr := d.GetBenchmarkRun(ctx, id); gerr != nil {
			return gerr
		}
		return ErrBenchmarkBadState
	}
	return nil
}
