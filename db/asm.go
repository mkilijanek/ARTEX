package db

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/mkilijanek/artex/asm"
)

// Storage of the ASM working mode (migration 5007, ADR 0018 phase 2, issue #220): schedules, runs and run artifacts.
// Nothing here schedules or executes a run. Where the ADR leaves an owner question open, the owner's recorded decision
// (ADR 0018 section 13) or the ADR's own assumption is taken, and the doc comment of the code that depends on it says so.

// Size caps. The ADR proposes them (section 6); they are enforced here, not by the caller.
const (
	// ASMInventoryMaxBytes caps the uploaded inventory CSV (ADR 5: "size cap 2 MiB").
	ASMInventoryMaxBytes = 2 << 20
	// ASMActionsLogMaxBytes caps actions.log; longer content is cut and flagged truncated (ADR 6: 16 MiB).
	ASMActionsLogMaxBytes = 16 << 20
	// ASMJSONArtifactMaxBytes caps each other artifact (ADR 6: 32 MiB for the JSON files; summary.md shares it).
	ASMJSONArtifactMaxBytes = 32 << 20

	// ASMPromptMaxBytes and the other field caps are this package's own choice; the ADR gives none.
	ASMPromptMaxBytes = 64 << 10
	asmNameMax        = 120
	asmFieldMax       = 256

	// Retention defaults (ADR 13, question 5, owner decision): keep the artifacts of the last 10 runs per schedule and
	// the actions.log of the last 3. Both are per-schedule integers; a later phase applies them.
	ASMDefaultRetentionRuns   = 10
	ASMDefaultActionsLogRuns  = 3
	asmMaxRetentionRuns       = 1000
	ASMDefaultSummaryLanguage = "en"
	ASMDefaultTimezone        = "UTC"
)

// ASM run statuses (ADR 3.3, 5). Validated in code, not by a CHECK, so a later phase may add one without a migration.
const (
	ASMRunQueued         = "queued"
	ASMRunRunning        = "running"
	ASMRunComplete       = "complete"
	ASMRunPartial        = "partial"
	ASMRunFailed         = "failed"
	ASMRunSkippedOverlap = "skipped_overlap"
	ASMRunSkippedWindow  = "skipped_window"
)

var asmRunStatuses = map[string]bool{
	ASMRunQueued: true, ASMRunRunning: true, ASMRunComplete: true, ASMRunPartial: true, ASMRunFailed: true,
	ASMRunSkippedOverlap: true, ASMRunSkippedWindow: true,
}

// ASMArtifactNames are the files of a run (ADR 6). baseline.json is a view generated on download, never stored.
// coverage.json (ADR 0022 section 2.1, #379) is the run's coverage manifest; a run without a coverage version (a
// historical run) has none.
var ASMArtifactNames = []string{"actions.log", "assets.json", "findings.json", "changes.json", "summary.md", "coverage.json"}

// ErrASMNotFound is returned when a schedule, run or artifact does not exist.
var ErrASMNotFound = errors.New("asm: not found")

// ASMValidationError carries every problem of a save, so an API can answer once.
type ASMValidationError struct{ Problems []string }

func (e *ASMValidationError) Error() string { return strings.Join(e.Problems, "; ") }

// Assumptions taken from ADR 0018 section 13 (owner decisions: all of the ADR's assumptions except question 13):
// the scope source of truth is scope.yaml stored on the schedule (question 2, so company_scope is not extended and
// asm_schedules.scope is the document); each run is one task, linked through asm_runs.task_id and not a tasks column
// (question 4 and section 3.2); the stored severity authority, the first free migration number and the notification shape
// do not touch this layer.

// ASMSchedule is a stored schedule. Inventory bytes are not loaded by the list and get calls (InventorySize says whether
// there is one); read them with ASMScheduleInventory.
type ASMSchedule struct {
	ID                int64           `json:"id"`
	Name              string          `json:"name"`
	Enabled           bool            `json:"enabled"`
	CompanyID         *int64          `json:"company_id"`
	Cron              string          `json:"cron"`
	Timezone          string          `json:"timezone"`
	WindowStart       string          `json:"window_start"`
	WindowEnd         string          `json:"window_end"`
	Scope             json.RawMessage `json:"scope"`
	ScopeAllowPrivate bool            `json:"scope_allow_private"`
	Limits            json.RawMessage `json:"limits"`
	Prompt            string          `json:"prompt"`
	SummaryLanguage   string          `json:"summary_language"`
	// RoeID, RoeApprover and RoeValidUntil are the authorization record. ADR 0018 question 3 (assumed, owner confirmed):
	// a hard gate that the scheduler enforces (expired authorization = no run). This layer only stores and validates
	// the fields; nothing here refuses a run.
	RoeID          string     `json:"roe_id"`
	RoeApprover    string     `json:"roe_approver"`
	RoeValidUntil  *time.Time `json:"roe_valid_until"`
	RetentionRuns  int        `json:"retention_runs"`
	ActionsLogRuns int        `json:"actions_log_runs"`
	InventoryName  string     `json:"inventory_name"`
	InventorySize  int        `json:"inventory_size"`
	LastSlot       *time.Time `json:"last_slot"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

// ASMScheduleInput is the editable part of a schedule, as an API or a test supplies it. Scope and Limits are JSON
// objects (scope.yaml is YAML, and JSON is YAML). The stored documents are the validated, normalised ones.
type ASMScheduleInput struct {
	Name              string
	CompanyID         *int64
	Cron              string
	Timezone          string
	WindowStart       string
	WindowEnd         string
	Scope             json.RawMessage
	ScopeAllowPrivate bool
	Limits            json.RawMessage
	Prompt            string
	SummaryLanguage   string
	RoeID             string
	RoeApprover       string
	RoeValidUntil     *time.Time
	RetentionRuns     int // 0 means the default
	ActionsLogRuns    *int
}

var asmLanguageRE = regexp.MustCompile(`^[A-Za-z]{2,3}(-[A-Za-z0-9]{2,8})*$`)

// Validate checks the input and returns the schedule columns to store: scope and limits are re-rendered from the parsed
// values (scope through asm.ParseScope, limits through asm.ParseLimits, so the hard ceilings apply), defaults are filled.
// Problems are all reported together as *ASMValidationError.
//
// Owner decision (ADR 0018 section 13, question 13): passive discovery only. A scope with a wordlist and limits with
// wordlist_max are refused, and neither is stored, so no later phase can see a brute-force setting here.
func (in ASMScheduleInput) Validate() (*ASMSchedule, error) {
	var probs []string
	add := func(format string, a ...any) { probs = append(probs, fmt.Sprintf(format, a...)) }
	out := &ASMSchedule{
		Name: strings.TrimSpace(in.Name), CompanyID: in.CompanyID, Cron: strings.Join(strings.Fields(in.Cron), " "),
		Timezone: in.Timezone, WindowStart: in.WindowStart, WindowEnd: in.WindowEnd, ScopeAllowPrivate: in.ScopeAllowPrivate,
		Prompt: in.Prompt, SummaryLanguage: in.SummaryLanguage, RoeID: strings.TrimSpace(in.RoeID),
		RoeApprover: strings.TrimSpace(in.RoeApprover), RoeValidUntil: in.RoeValidUntil, RetentionRuns: in.RetentionRuns,
	}
	if out.Name == "" || len(out.Name) > asmNameMax {
		add("name: 1 to %d characters required", asmNameMax)
	}
	if out.Timezone == "" {
		out.Timezone = ASMDefaultTimezone
	}
	if err := asm.ValidateTimezone(out.Timezone); err != nil {
		add("%v", err)
	}
	if err := asm.ValidateCron(out.Cron); err != nil {
		add("%v", err)
	}
	if err := asm.ValidateWindow(out.WindowStart, out.WindowEnd); err != nil {
		add("%v", err)
	}
	if len(out.Prompt) > ASMPromptMaxBytes {
		add("prompt: longer than %d bytes", ASMPromptMaxBytes)
	}
	if out.SummaryLanguage == "" {
		out.SummaryLanguage = ASMDefaultSummaryLanguage
	}
	if !asmLanguageRE.MatchString(out.SummaryLanguage) || len(out.SummaryLanguage) > 16 {
		add("summary_language: a language tag such as en or pl is required")
	}
	if len(out.RoeID) > asmFieldMax || len(out.RoeApprover) > asmFieldMax {
		add("roe_id and roe_approver: at most %d characters", asmFieldMax)
	}
	if out.RetentionRuns == 0 {
		out.RetentionRuns = ASMDefaultRetentionRuns
	}
	if out.RetentionRuns < 1 || out.RetentionRuns > asmMaxRetentionRuns {
		add("retention_runs: must be in [1, %d]", asmMaxRetentionRuns)
	}
	out.ActionsLogRuns = ASMDefaultActionsLogRuns
	if in.ActionsLogRuns != nil {
		out.ActionsLogRuns = *in.ActionsLogRuns
	}
	if out.ActionsLogRuns < 0 || out.ActionsLogRuns > out.RetentionRuns {
		add("actions_log_runs: must be in [0, retention_runs]")
	}

	// Scope: strict parse (unknown keys refused), then the canonical form is stored.
	if len(bytes.TrimSpace(in.Scope)) == 0 {
		add("scope: required")
	} else if sc, err := asm.ParseScope(in.Scope, asm.ScopeOptions{AllowPrivate: in.ScopeAllowPrivate}); err != nil {
		add("%v", err)
	} else {
		if len(sc.Wordlist) > 0 {
			add("scope: wordlist is not supported (passive discovery only)")
		}
		if raw, err := sc.CanonicalJSON(); err != nil {
			add("scope: %v", err)
		} else {
			out.Scope = raw
		}
	}

	// Limits: strict parse with defaults and hard ceilings.
	if len(bytes.TrimSpace(in.Limits)) == 0 {
		add("limits: required (at least user_agent)")
	} else {
		var keys map[string]json.RawMessage
		if err := json.Unmarshal(in.Limits, &keys); err != nil {
			add("limits: %v", err)
		} else if _, has := keys["wordlist_max"]; has {
			add("limits: wordlist_max is not supported (passive discovery only)")
		} else if lim, err := asm.ParseLimits(in.Limits); err != nil {
			add("%v", err)
		} else if raw, err := json.Marshal(lim); err != nil {
			add("limits: %v", err)
		} else {
			// ParseLimits fills wordlist_max with its default; it is not stored.
			var m map[string]json.RawMessage
			_ = json.Unmarshal(raw, &m)
			delete(m, "wordlist_max")
			out.Limits, _ = json.Marshal(m)
		}
	}
	if len(probs) > 0 {
		return nil, &ASMValidationError{Problems: probs}
	}
	return out, nil
}

// ASMSchedulePrepared is the parsed form of a stored schedule for a later phase: the scope and limits re-parsed with
// the same options as at save.
func (s *ASMSchedule) Parse() (*asm.Scope, asm.Limits, error) {
	sc, err := asm.ParseScope(s.Scope, asm.ScopeOptions{AllowPrivate: s.ScopeAllowPrivate})
	if err != nil {
		return nil, asm.Limits{}, err
	}
	lim, err := asm.ParseLimits(s.Limits)
	return sc, lim, err
}

const asmScheduleCols = `id, name, enabled, company_id, cron, timezone, window_start, window_end, scope, scope_allow_private, limits,
	prompt, summary_language, roe_id, roe_approver, roe_valid_until, retention_runs, actions_log_runs, inventory_name,
	COALESCE(octet_length(inventory), 0), last_slot, created_at, updated_at`

func scanASMSchedule(sc interface{ Scan(...any) error }) (*ASMSchedule, error) {
	var s ASMSchedule
	var scope, limits string
	var company sql.NullInt64
	var roeUntil, lastSlot sql.NullTime
	if err := sc.Scan(&s.ID, &s.Name, &s.Enabled, &company, &s.Cron, &s.Timezone, &s.WindowStart, &s.WindowEnd, &scope,
		&s.ScopeAllowPrivate, &limits, &s.Prompt, &s.SummaryLanguage, &s.RoeID, &s.RoeApprover, &roeUntil, &s.RetentionRuns,
		&s.ActionsLogRuns, &s.InventoryName, &s.InventorySize, &lastSlot, &s.CreatedAt, &s.UpdatedAt); err != nil {
		return nil, err
	}
	s.Scope, s.Limits = json.RawMessage(scope), json.RawMessage(limits)
	if company.Valid {
		s.CompanyID = &company.Int64
	}
	if roeUntil.Valid {
		s.RoeValidUntil = &roeUntil.Time
	}
	if lastSlot.Valid {
		s.LastSlot = &lastSlot.Time
	}
	return &s, nil
}

// ErrASMNameTaken is returned when another schedule has the name.
var ErrASMNameTaken = errors.New("asm: a schedule with this name exists")

// ErrASMCompanyNotFound is returned when company_id names no company.
var ErrASMCompanyNotFound = errors.New("asm: company not found")

func asmWriteErr(err error) error {
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		switch pe.ConstraintName {
		case "uq_asm_schedules_name":
			return ErrASMNameTaken
		case "asm_schedules_company_id_fkey":
			return ErrASMCompanyNotFound
		}
	}
	return err
}

// CreateASMSchedule validates in and stores it as a new schedule. A schedule is always created DISABLED (ADR 0018,
// issue #220): enabling is a separate call, which the API refuses while the scheduler phases are absent.
func (d *DB) CreateASMSchedule(ctx context.Context, in ASMScheduleInput) (*ASMSchedule, error) {
	v, err := in.Validate()
	if err != nil {
		return nil, err
	}
	row := d.QueryRowContext(ctx, `INSERT INTO asm_schedules (name, enabled, company_id, cron, timezone, window_start, window_end,
		scope, scope_allow_private, limits, prompt, summary_language, roe_id, roe_approver, roe_valid_until, retention_runs, actions_log_runs)
		VALUES ($1, false, $2, $3, $4, $5, $6, $7::jsonb, $8, $9::jsonb, $10, $11, $12, $13, $14, $15, $16)
		RETURNING `+asmScheduleCols, v.Name, v.CompanyID, v.Cron, v.Timezone, v.WindowStart, v.WindowEnd, string(v.Scope),
		v.ScopeAllowPrivate, string(v.Limits), v.Prompt, v.SummaryLanguage, v.RoeID, v.RoeApprover, v.RoeValidUntil,
		v.RetentionRuns, v.ActionsLogRuns)
	s, err := scanASMSchedule(row)
	if err != nil {
		return nil, asmWriteErr(err)
	}
	return s, nil
}

// UpdateASMSchedule validates in and replaces the editable fields of schedule id. enabled is set from the argument; the
// caller decides whether enabling is allowed. The inventory is not touched; last_slot is cleared when the schedule goes from
// disabled to enabled or its cron or timezone changes, so a slot that came due earlier is not run (the scheduler takes a
// fresh baseline).
func (d *DB) UpdateASMSchedule(ctx context.Context, id int64, in ASMScheduleInput, enabled bool) (*ASMSchedule, error) {
	v, err := in.Validate()
	if err != nil {
		return nil, err
	}
	row := d.QueryRowContext(ctx, `UPDATE asm_schedules SET name=$2, enabled=$3, company_id=$4, cron=$5, timezone=$6, window_start=$7,
		window_end=$8, scope=$9::jsonb, scope_allow_private=$10, limits=$11::jsonb, prompt=$12, summary_language=$13, roe_id=$14,
		roe_approver=$15, roe_valid_until=$16, retention_runs=$17, actions_log_runs=$18, updated_at=NOW(),
		last_slot=CASE WHEN ($3 AND NOT enabled) OR cron<>$5 OR timezone<>$6 THEN NULL ELSE last_slot END
		WHERE id=$1 RETURNING `+asmScheduleCols, id, v.Name, enabled, v.CompanyID, v.Cron, v.Timezone, v.WindowStart, v.WindowEnd,
		string(v.Scope), v.ScopeAllowPrivate, string(v.Limits), v.Prompt, v.SummaryLanguage, v.RoeID, v.RoeApprover,
		v.RoeValidUntil, v.RetentionRuns, v.ActionsLogRuns)
	s, err := scanASMSchedule(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrASMNotFound
	}
	if err != nil {
		return nil, asmWriteErr(err)
	}
	return s, nil
}

// SetASMScheduleEnabled sets only the enabled flag (and clears last_slot on a switch on, as UpdateASMSchedule does).
func (d *DB) SetASMScheduleEnabled(ctx context.Context, id int64, enabled bool) error {
	res, err := d.ExecContext(ctx, `UPDATE asm_schedules SET enabled=$2, updated_at=NOW(),
		last_slot=CASE WHEN $2 AND NOT enabled THEN NULL ELSE last_slot END WHERE id=$1`, id, enabled)
	return asmAffected(res, err)
}

// ClaimASMSlot moves last_slot of an enabled schedule to slot and reports whether it did: false when the schedule is
// gone or disabled, or last_slot is already at or after slot. It is the compare-and-set that makes a slot fire once
// (ADR 0018 section 3.3); the scheduler claims a slot before it starts the run, so a crash in between loses the run
// rather than repeating it. A nil last_slot is a fresh baseline: pass the current time to start counting from now.
func (d *DB) ClaimASMSlot(ctx context.Context, id int64, slot time.Time) (bool, error) {
	res, err := d.ExecContext(ctx, `UPDATE asm_schedules SET last_slot=$2 WHERE id=$1 AND enabled AND (last_slot IS NULL OR last_slot < $2)`, id, slot)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

func asmAffected(res sql.Result, err error) error {
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrASMNotFound
	}
	return nil
}

// GetASMSchedule returns one schedule (without the inventory bytes).
func (d *DB) GetASMSchedule(ctx context.Context, id int64) (*ASMSchedule, error) {
	s, err := scanASMSchedule(d.QueryRowContext(ctx, `SELECT `+asmScheduleCols+` FROM asm_schedules WHERE id=$1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrASMNotFound
	}
	return s, err
}

// ListASMSchedules returns every schedule, newest first.
func (d *DB) ListASMSchedules(ctx context.Context) ([]*ASMSchedule, error) {
	rows, err := d.QueryContext(ctx, `SELECT `+asmScheduleCols+` FROM asm_schedules ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*ASMSchedule{}
	for rows.Next() {
		s, err := scanASMSchedule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// DeleteASMSchedule removes a schedule; its runs and their artifacts, the baseline included, go with it (ON DELETE
// CASCADE). It refuses while the schedule has a queued or running run: it returns that run with ErrASMRunActive, because
// deleting under an active run would leave it driving a task whose rows are gone. The check and the delete are one
// transaction that holds the schedule row locked, the same lock StartASMRun takes, so a start cannot slip in between.
func (d *DB) DeleteASMSchedule(ctx context.Context, id int64) (*ASMRun, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	var locked int64
	if err := tx.QueryRowContext(ctx, `SELECT id FROM asm_schedules WHERE id=$1 FOR UPDATE`, id).Scan(&locked); errors.Is(err, sql.ErrNoRows) {
		return nil, ErrASMNotFound
	} else if err != nil {
		return nil, err
	}
	active, err := scanASMRun(tx.QueryRowContext(ctx, `SELECT `+asmRunCols+` FROM asm_runs WHERE schedule_id=$1 AND status IN ($2,$3) ORDER BY id DESC LIMIT 1`,
		id, ASMRunQueued, ASMRunRunning))
	if err == nil {
		return active, ErrASMRunActive
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if err := asmAffected(tx.ExecContext(ctx, `DELETE FROM asm_schedules WHERE id=$1`, id)); err != nil {
		return nil, err
	}
	return nil, tx.Commit()
}

// SetASMInventory stores the uploaded inventory CSV of a schedule. The cap is ASMInventoryMaxBytes, enforced here. An
// empty content clears it. The inventory is never passed to the model (ADR 5).
func (d *DB) SetASMInventory(ctx context.Context, id int64, name string, content []byte) error {
	if len(content) > ASMInventoryMaxBytes {
		return fmt.Errorf("asm: inventory larger than %d bytes", ASMInventoryMaxBytes)
	}
	if len(name) > asmFieldMax {
		return fmt.Errorf("asm: inventory name longer than %d characters", asmFieldMax)
	}
	var data any
	if len(content) > 0 {
		data = content
	} else {
		name = ""
	}
	res, err := d.ExecContext(ctx, `UPDATE asm_schedules SET inventory=$2, inventory_name=$3, updated_at=NOW() WHERE id=$1`, id, data, name)
	return asmAffected(res, err)
}

// ASMScheduleInventory returns the stored inventory (nil when none).
func (d *DB) ASMScheduleInventory(ctx context.Context, id int64) (name string, content []byte, err error) {
	err = d.QueryRowContext(ctx, `SELECT inventory_name, inventory FROM asm_schedules WHERE id=$1`, id).Scan(&name, &content)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil, ErrASMNotFound
	}
	return name, content, err
}

// ASMRun is one row of asm_runs.
type ASMRun struct {
	ID             int64           `json:"id"`
	ScheduleID     int64           `json:"schedule_id"`
	TaskID         *int64          `json:"task_id"`
	ConversationID *int64          `json:"conversation_id"`
	Status         string          `json:"status"`
	StartedAt      time.Time       `json:"started_at"`
	FinishedAt     *time.Time      `json:"finished_at"`
	WindowEnd      *time.Time      `json:"window_end"`
	Complete       bool            `json:"complete"`
	OwnedPrefixes  json.RawMessage `json:"owned_prefixes"`
	Counters       json.RawMessage `json:"counters"`
	StopReason     string          `json:"stop_reason"`
	// OutOfWindow and OutOfWindowBy record an admin-confirmed run-now outside the window (ADR 13, question 10: admin-only
	// with a confirmation, recorded in the run). Written by the runner (server/asm_run.go).
	OutOfWindow   bool   `json:"out_of_window"`
	OutOfWindowBy string `json:"out_of_window_by"`
}

const asmRunCols = `id, schedule_id, task_id, conversation_id, status, started_at, finished_at, window_end, complete,
	owned_prefixes, counters, stop_reason, out_of_window, out_of_window_by`

func scanASMRun(sc interface{ Scan(...any) error }) (*ASMRun, error) {
	var r ASMRun
	var task, conv sql.NullInt64
	var fin, win sql.NullTime
	var prefixes, counters string
	if err := sc.Scan(&r.ID, &r.ScheduleID, &task, &conv, &r.Status, &r.StartedAt, &fin, &win, &r.Complete, &prefixes,
		&counters, &r.StopReason, &r.OutOfWindow, &r.OutOfWindowBy); err != nil {
		return nil, err
	}
	if task.Valid {
		r.TaskID = &task.Int64
	}
	if conv.Valid {
		r.ConversationID = &conv.Int64
	}
	if fin.Valid {
		r.FinishedAt = &fin.Time
	}
	if win.Valid {
		r.WindowEnd = &win.Time
	}
	r.OwnedPrefixes, r.Counters = json.RawMessage(prefixes), json.RawMessage(counters)
	return &r, nil
}

// CreateASMRun inserts a run record. It is the write path of the runner phase; this phase only has tests call it.
// It writes no coverage marker (see ASMRunCoverageVersion): the rows it makes are skipped runs, which are never diffed,
// and test rows, which stand for historical runs unless the test records the marker itself.
func (d *DB) CreateASMRun(ctx context.Context, r ASMRun) (*ASMRun, error) {
	if !asmRunStatuses[r.Status] {
		return nil, fmt.Errorf("asm: unknown run status %q", r.Status)
	}
	prefixes, counters := string(r.OwnedPrefixes), string(r.Counters)
	if prefixes == "" {
		prefixes = "[]"
	}
	if counters == "" {
		counters = "{}"
	}
	started := r.StartedAt
	if started.IsZero() {
		started = time.Now()
	}
	row := d.QueryRowContext(ctx, `INSERT INTO asm_runs (schedule_id, task_id, conversation_id, status, started_at, finished_at,
		window_end, complete, owned_prefixes, counters, stop_reason, out_of_window, out_of_window_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb,$10::jsonb,$11,$12,$13) RETURNING `+asmRunCols,
		r.ScheduleID, r.TaskID, r.ConversationID, r.Status, started, r.FinishedAt, r.WindowEnd, r.Complete, prefixes, counters,
		r.StopReason, r.OutOfWindow, r.OutOfWindowBy)
	out, err := scanASMRun(row)
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.ConstraintName == "asm_runs_schedule_id_fkey" {
		return nil, ErrASMNotFound
	}
	return out, err
}

// GetASMRun returns one run.
func (d *DB) GetASMRun(ctx context.Context, id int64) (*ASMRun, error) {
	r, err := scanASMRun(d.QueryRowContext(ctx, `SELECT `+asmRunCols+` FROM asm_runs WHERE id=$1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrASMNotFound
	}
	return r, err
}

// ListASMRuns returns the runs of a schedule, newest first; limit is clamped to [1, 500] and 0 means 100.
func (d *DB) ListASMRuns(ctx context.Context, scheduleID int64, limit int) ([]*ASMRun, error) {
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	rows, err := d.QueryContext(ctx, `SELECT `+asmRunCols+` FROM asm_runs WHERE schedule_id=$1 ORDER BY id DESC LIMIT $2`, scheduleID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*ASMRun{}
	for rows.Next() {
		r, err := scanASMRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ASMArtifact is one stored run file.
type ASMArtifact struct {
	RunID     int64     `json:"run_id"`
	Name      string    `json:"name"`
	Content   []byte    `json:"-"`
	SHA256    string    `json:"sha256"`
	Size      int64     `json:"size"`
	Truncated bool      `json:"truncated"`
	CreatedAt time.Time `json:"created_at"`
}

func asmArtifactCap(name string) (int, bool) {
	switch name {
	case "actions.log":
		return ASMActionsLogMaxBytes, true
	case "assets.json", "findings.json", "changes.json", "summary.md", "coverage.json":
		return ASMJSONArtifactMaxBytes, true
	}
	return 0, false
}

// PutASMRunArtifact stores (or replaces) one artifact of a run. The name must be one of ASMArtifactNames. Content over
// the cap of its name is cut at the cap and flagged truncated; the digest and size describe what was stored. A cut JSON
// file is not valid JSON: the runner must treat a truncated assets.json or findings.json as an incomplete run.
func (d *DB) PutASMRunArtifact(ctx context.Context, runID int64, name string, content []byte) (*ASMArtifact, error) {
	return putASMRunArtifact(ctx, d, runID, name, content)
}

// asmRowQuerier is what *DB and *sql.Tx share, so the artifact write is one statement in both.
type asmRowQuerier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func putASMRunArtifact(ctx context.Context, q asmRowQuerier, runID int64, name string, content []byte) (*ASMArtifact, error) {
	max, ok := asmArtifactCap(name)
	if !ok {
		return nil, fmt.Errorf("asm: %q is not a run artifact name", name)
	}
	if content == nil {
		content = []byte{} // a nil slice would be stored as NULL
	}
	truncated := false
	if len(content) > max {
		content, truncated = content[:max], true
	}
	sum := sha256.Sum256(content)
	a := &ASMArtifact{RunID: runID, Name: name, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(content)), Truncated: truncated}
	err := q.QueryRowContext(ctx, `INSERT INTO asm_run_artifacts (run_id, name, content, sha256, size, truncated)
		VALUES ($1,$2,$3,$4,$5,$6)
		ON CONFLICT (run_id, name) DO UPDATE SET content=EXCLUDED.content, sha256=EXCLUDED.sha256, size=EXCLUDED.size,
			truncated=EXCLUDED.truncated, created_at=NOW()
		RETURNING created_at`, runID, name, content, a.SHA256, a.Size, truncated).Scan(&a.CreatedAt)
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.ConstraintName == "asm_run_artifacts_run_id_fkey" {
		return nil, ErrASMNotFound
	}
	return a, err
}

// ListASMRunArtifacts returns the metadata of the artifacts of a run (no content), in name order.
func (d *DB) ListASMRunArtifacts(ctx context.Context, runID int64) ([]*ASMArtifact, error) {
	rows, err := d.QueryContext(ctx, `SELECT run_id, name, sha256, size, truncated, created_at FROM asm_run_artifacts WHERE run_id=$1 ORDER BY name`, runID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*ASMArtifact{}
	for rows.Next() {
		var a ASMArtifact
		if err := rows.Scan(&a.RunID, &a.Name, &a.SHA256, &a.Size, &a.Truncated, &a.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, &a)
	}
	return out, rows.Err()
}

// GetASMRunArtifact returns one artifact with its content.
func (d *DB) GetASMRunArtifact(ctx context.Context, runID int64, name string) (*ASMArtifact, error) {
	var a ASMArtifact
	err := d.QueryRowContext(ctx, `SELECT run_id, name, content, sha256, size, truncated, created_at FROM asm_run_artifacts
		WHERE run_id=$1 AND name=$2`, runID, name).Scan(&a.RunID, &a.Name, &a.Content, &a.SHA256, &a.Size, &a.Truncated, &a.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrASMNotFound
	}
	return &a, err
}
