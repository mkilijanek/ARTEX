package server

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// asmSchedulerAvailable says whether the scheduler and the runner of the ASM working mode (ADR 0018 phases 3 to 6)
// exist in this build; while it is false the API refuses to enable a schedule, because a stored schedule could never
// fire. It is true since phase 6 (Scheduler.fireASM): the passive and active tools, the run orchestration with the
// authorisation, window and overlap gates, and the scheduler are all in. Nothing else decides it.
const asmSchedulerAvailable = true

// HTTP API of the ASM schedules and runs (ADR 0018 phases 2 and 5, issue #220). Management, and one manual start (run
// now, POST .../runs, asm_run.go): no route here schedules a run, calls a tool or edits a running run.
//
// Permissions (ADR 0018 question 11, assumed and confirmed: admin-only): every ASM route is routeAdmin, so only the
// administrator account reaches it and an analyst account is refused (403), the same rule as the chat bridge and Signal
// routes (docs/design-analyst-accounts.md). The token is read from the Authorization header only, and every request with a body or a
// non-GET method must be JSON, so a cross-site form cannot reach them.
func (s *Server) asmRoute(h http.HandlerFunc) http.HandlerFunc {
	return s.requireBearerHeader(func(w http.ResponseWriter, r *http.Request) {
		// A request with no body at all (run now sends none) has nothing to be mistaken for a form, so it needs no type.
		if r.ContentLength != 0 && !jsonMediaType(r) {
			writeErr(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
			return
		}
		h(w, r)
	})
}

func (s *Server) registerASMRoutes(rt *router) {
	rt.Route("GET /api/asm/schedules", routeAdmin, s.asmRoute(s.asmListSchedules))
	rt.Route("POST /api/asm/schedules", routeAdmin, s.asmRoute(s.asmCreateSchedule))
	rt.Route("GET /api/asm/schedules/{id}", routeAdmin, s.asmRoute(s.asmGetSchedule))
	rt.Route("PATCH /api/asm/schedules/{id}", routeAdmin, s.asmRoute(s.asmUpdateSchedule))
	rt.Route("DELETE /api/asm/schedules/{id}", routeAdmin, s.asmRoute(s.asmDeleteSchedule))
	rt.Route("PUT /api/asm/schedules/{id}/inventory", routeAdmin, s.asmRoute(s.asmPutInventory))
	rt.Route("DELETE /api/asm/schedules/{id}/inventory", routeAdmin, s.asmRoute(s.asmDeleteInventory))
	rt.Route("GET /api/asm/schedules/{id}/legacy-protection", routeAdmin, s.asmRoute(s.asmGetLegacyProtection))
	rt.Route("POST /api/asm/schedules/{id}/legacy-protection/release", routeAdmin, s.asmRoute(s.asmReleaseLegacyProtection))
	rt.Route("GET /api/asm/schedules/{id}/runs", routeAdmin, s.asmRoute(s.asmListRuns))
	rt.Route("POST /api/asm/schedules/{id}/runs", routeAdmin, s.asmRoute(s.asmStartRun))
	rt.Route("GET /api/asm/runs/{id}", routeAdmin, s.asmRoute(s.asmGetRun))
	rt.Route("GET /api/asm/runs/{id}/artifacts", routeAdmin, s.asmRoute(s.asmListArtifacts))
	rt.Route("GET /api/asm/runs/{id}/artifacts.zip", routeAdmin, s.asmRoute(s.asmDownloadArtifactsZip))
	rt.Route("GET /api/asm/runs/{id}/artifacts/{name}", routeAdmin, s.asmRoute(s.asmDownloadArtifact))
	s.registerASMAPIInventoryRoutes(rt)
}

// asmScheduleRequest is the body of create and update. On update every field is optional (a PATCH): a missing field
// keeps the stored value. Scope is a JSON object or a string holding scope.yaml. wordlist and wordlist_max are not
// accepted (owner decision, ADR 0018 section 13 question 13: passive discovery only).
type asmScheduleRequest struct {
	Name              *string          `json:"name"`
	Enabled           *bool            `json:"enabled"`
	CompanyID         *int64           `json:"company_id"`
	Cron              *string          `json:"cron"`
	Timezone          *string          `json:"timezone"`
	WindowStart       *string          `json:"window_start"`
	WindowEnd         *string          `json:"window_end"`
	Scope             *json.RawMessage `json:"scope"`
	ScopeAllowPrivate *bool            `json:"scope_allow_private"`
	Limits            *json.RawMessage `json:"limits"`
	Prompt            *string          `json:"prompt"`
	SummaryLanguage   *string          `json:"summary_language"`
	RoeID             *string          `json:"roe_id"`
	RoeApprover       *string          `json:"roe_approver"`
	RoeValidUntil     *time.Time       `json:"roe_valid_until"`
	RetentionRuns     *int             `json:"retention_runs"`
	ActionsLogRuns    *int             `json:"actions_log_runs"`
}

// asmScopeBytes accepts the scope as a JSON object or as a JSON string holding YAML.
func asmScopeBytes(raw json.RawMessage) json.RawMessage {
	t := bytes.TrimSpace(raw)
	if len(t) > 0 && t[0] == '"' {
		var str string
		if json.Unmarshal(t, &str) == nil {
			return json.RawMessage(str)
		}
	}
	return raw
}

func asmDecode(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		writeErr(w, 400, "request body is not valid: "+err.Error())
		return false
	}
	return true
}

// asmInputOf builds the editable input from a stored schedule, so a PATCH can overlay it.
func asmInputOf(s *db.ASMSchedule) db.ASMScheduleInput {
	logRuns := s.ActionsLogRuns
	return db.ASMScheduleInput{
		Name: s.Name, CompanyID: s.CompanyID, Cron: s.Cron, Timezone: s.Timezone, WindowStart: s.WindowStart, WindowEnd: s.WindowEnd,
		Scope: s.Scope, ScopeAllowPrivate: s.ScopeAllowPrivate, Limits: s.Limits, Prompt: s.Prompt, SummaryLanguage: s.SummaryLanguage,
		RoeID: s.RoeID, RoeApprover: s.RoeApprover, RoeValidUntil: s.RoeValidUntil, RetentionRuns: s.RetentionRuns, ActionsLogRuns: &logRuns,
	}
}

func (req *asmScheduleRequest) overlay(in *db.ASMScheduleInput) {
	if req.Name != nil {
		in.Name = *req.Name
	}
	if req.CompanyID != nil {
		in.CompanyID = req.CompanyID
	}
	if req.Cron != nil {
		in.Cron = *req.Cron
	}
	if req.Timezone != nil {
		in.Timezone = *req.Timezone
	}
	if req.WindowStart != nil {
		in.WindowStart = *req.WindowStart
	}
	if req.WindowEnd != nil {
		in.WindowEnd = *req.WindowEnd
	}
	if req.Scope != nil {
		in.Scope = asmScopeBytes(*req.Scope)
	}
	if req.ScopeAllowPrivate != nil {
		in.ScopeAllowPrivate = *req.ScopeAllowPrivate
	}
	if req.Limits != nil {
		in.Limits = *req.Limits
	}
	if req.Prompt != nil {
		in.Prompt = *req.Prompt
	}
	if req.SummaryLanguage != nil {
		in.SummaryLanguage = *req.SummaryLanguage
	}
	if req.RoeID != nil {
		in.RoeID = *req.RoeID
	}
	if req.RoeApprover != nil {
		in.RoeApprover = *req.RoeApprover
	}
	if req.RoeValidUntil != nil {
		in.RoeValidUntil = req.RoeValidUntil
	}
	if req.RetentionRuns != nil {
		in.RetentionRuns = *req.RetentionRuns
	}
	if req.ActionsLogRuns != nil {
		in.ActionsLogRuns = req.ActionsLogRuns
	}
}

// asmEnableRefused answers 409 when a request would enable a schedule while the scheduler is absent.
func asmEnableRefused(w http.ResponseWriter, req *asmScheduleRequest) bool {
	if req.Enabled != nil && *req.Enabled && !asmSchedulerAvailable {
		writeErr(w, http.StatusConflict, "a schedule cannot be enabled yet: the ASM scheduler is not available in this build, schedules stay disabled")
		return true
	}
	return false
}

func asmWriteFailure(w http.ResponseWriter, err error) {
	var verr *db.ASMValidationError
	switch {
	case errors.As(err, &verr):
		writeJSON(w, 400, map[string]any{"error": verr.Error(), "problems": verr.Problems})
	case errors.Is(err, db.ErrASMNotFound):
		writeErr(w, 404, "not found")
	case errors.Is(err, db.ErrASMNameTaken):
		writeErr(w, 409, err.Error())
	case errors.Is(err, db.ErrASMCompanyNotFound):
		writeErr(w, 400, "company_id: company not found")
	default:
		writeErr(w, 500, err.Error())
	}
}

func (s *Server) asmListSchedules(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	out, err := pg.ListASMSchedules(r.Context())
	if err != nil {
		asmWriteFailure(w, err)
		return
	}
	writeJSON(w, 200, out)
}

func (s *Server) asmCreateSchedule(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req asmScheduleRequest
	if !asmDecode(w, r, &req) {
		return
	}
	if req.Enabled != nil && *req.Enabled {
		// Not silently ignored: a schedule is created disabled and is enabled by a PATCH once its authorisation is in.
		writeErr(w, http.StatusUnprocessableEntity, "a schedule is created disabled: create it, then enable it with PATCH once the RoE id, approver and valid-until are set")
		return
	}
	var in db.ASMScheduleInput
	req.overlay(&in)
	// A schedule is always created disabled.
	sched, err := pg.CreateASMSchedule(r.Context(), in)
	if err != nil {
		asmWriteFailure(w, err)
		return
	}
	writeJSON(w, 201, sched)
}

func asmID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, ok := pathInt(r, "id")
	if !ok || id < 1 {
		writeErr(w, 404, "not found")
		return 0, false
	}
	return id, true
}

func (s *Server) asmGetSchedule(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	id, ok := asmID(w, r)
	if pg == nil || !ok {
		return
	}
	sched, err := pg.GetASMSchedule(r.Context(), id)
	if err != nil {
		asmWriteFailure(w, err)
		return
	}
	writeJSON(w, 200, sched)
}

func (s *Server) asmUpdateSchedule(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	id, ok := asmID(w, r)
	if pg == nil || !ok {
		return
	}
	var req asmScheduleRequest
	if !asmDecode(w, r, &req) {
		return
	}
	if asmEnableRefused(w, &req) {
		return
	}
	cur, err := pg.GetASMSchedule(r.Context(), id)
	if err != nil {
		asmWriteFailure(w, err)
		return
	}
	in := asmInputOf(cur)
	req.overlay(&in)
	enabled := cur.Enabled
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	if req.Enabled != nil && *req.Enabled {
		// The same check a start makes (asmAuthorization), so a schedule is not switched on only to be skipped every slot.
		auth := &db.ASMSchedule{RoeID: in.RoeID, RoeApprover: in.RoeApprover, RoeValidUntil: in.RoeValidUntil}
		if reason := asmAuthorization(auth, s.asmRT().clock.Now()); reason != "" {
			writeJSON(w, http.StatusConflict, map[string]any{"error": "the schedule cannot be enabled without authorisation: " + reason, "authorization": reason})
			return
		}
	}
	sched, err := pg.UpdateASMSchedule(r.Context(), id, in, enabled)
	if err != nil {
		asmWriteFailure(w, err)
		return
	}
	writeJSON(w, 200, sched)
}

func (s *Server) asmDeleteSchedule(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	id, ok := asmID(w, r)
	if pg == nil || !ok {
		return
	}
	active, err := pg.DeleteASMSchedule(r.Context(), id)
	if errors.Is(err, db.ErrASMRunActive) && active != nil {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error":         "the schedule has an active run (#" + strconv.FormatInt(active.ID, 10) + "): wait for it to end before deleting the schedule, deleting removes all its runs and artifacts",
			"active_run_id": active.ID,
		})
		return
	}
	if err != nil {
		asmWriteFailure(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// asmInventoryRequest uploads the inventory CSV as JSON, so the route keeps the JSON-only rule of the others. The CSV
// needs a header row with a host or an ip column (ADR 5: "columns host/ip mapped at upload"); the file is stored for the
// diff step and is never passed to the model.
type asmInventoryRequest struct {
	Name string `json:"name"`
	CSV  string `json:"csv"`
}

func (s *Server) asmPutInventory(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	id, ok := asmID(w, r)
	if pg == nil || !ok {
		return
	}
	var req asmInventoryRequest
	r.Body = http.MaxBytesReader(w, r.Body, db.ASMInventoryMaxBytes*2+4096)
	if !asmDecode(w, r, &req) {
		return
	}
	if len(req.CSV) == 0 || len(req.CSV) > db.ASMInventoryMaxBytes {
		writeErr(w, 400, "csv: 1 to "+strconv.Itoa(db.ASMInventoryMaxBytes)+" bytes required")
		return
	}
	if err := asmCheckInventory(req.CSV); err != nil {
		writeErr(w, 400, "csv: "+err.Error())
		return
	}
	name := path.Base(strings.ReplaceAll(strings.TrimSpace(req.Name), `\`, "/"))
	if name == "." || name == "/" || name == "" {
		name = "inventory.csv"
	}
	if len(name) > 200 {
		name = name[:200]
	}
	if err := pg.SetASMInventory(r.Context(), id, name, []byte(req.CSV)); err != nil {
		asmWriteFailure(w, err)
		return
	}
	sched, err := pg.GetASMSchedule(r.Context(), id)
	if err != nil {
		asmWriteFailure(w, err)
		return
	}
	writeJSON(w, 200, sched)
}

func asmCheckInventory(content string) error {
	rd := csv.NewReader(strings.NewReader(content))
	rd.FieldsPerRecord = -1
	head, err := rd.Read()
	if err != nil {
		return err
	}
	found := slices.ContainsFunc(head, func(c string) bool {
		c = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(c, "\ufeff")))
		return c == "host" || c == "ip"
	})
	if !found {
		return errors.New("the header row needs a host or an ip column")
	}
	for {
		if _, err := rd.Read(); errors.Is(err, io.EOF) {
			return nil
		} else if err != nil {
			return err
		}
	}
}

func (s *Server) asmDeleteInventory(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	id, ok := asmID(w, r)
	if pg == nil || !ok {
		return
	}
	if err := pg.SetASMInventory(r.Context(), id, "", nil); err != nil {
		asmWriteFailure(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) asmListRuns(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	id, ok := asmID(w, r)
	if pg == nil || !ok {
		return
	}
	if _, err := pg.GetASMSchedule(r.Context(), id); err != nil {
		asmWriteFailure(w, err)
		return
	}
	runs, err := pg.ListASMRuns(r.Context(), id, atoiDefault(r.URL.Query().Get("limit"), 0))
	if err != nil {
		asmWriteFailure(w, err)
		return
	}
	writeJSON(w, 200, runs)
}

func (s *Server) asmGetRun(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	id, ok := asmID(w, r)
	if pg == nil || !ok {
		return
	}
	run, err := pg.GetASMRun(r.Context(), id)
	if err != nil {
		asmWriteFailure(w, err)
		return
	}
	arts, err := pg.ListASMRunArtifacts(r.Context(), id)
	if err != nil {
		asmWriteFailure(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"run": run, "artifacts": arts})
}

func (s *Server) asmListArtifacts(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	id, ok := asmID(w, r)
	if pg == nil || !ok {
		return
	}
	if _, err := pg.GetASMRun(r.Context(), id); err != nil {
		asmWriteFailure(w, err)
		return
	}
	arts, err := pg.ListASMRunArtifacts(r.Context(), id)
	if err != nil {
		asmWriteFailure(w, err)
		return
	}
	writeJSON(w, 200, arts)
}

// asmDownloadArtifact serves one stored artifact as an attachment. The content is target data (banners, titles), so it is
// never served as HTML: JSON as application/json, the log and the summary as text/plain, with nosniff.
func (s *Server) asmDownloadArtifact(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	id, ok := asmID(w, r)
	if pg == nil || !ok {
		return
	}
	name := r.PathValue("name")
	if name == "baseline.json" {
		s.asmDownloadBaseline(w, r, id)
		return
	}
	if !slices.Contains(db.ASMArtifactNames, name) {
		writeErr(w, 404, "not found")
		return
	}
	if s.asmServeLive(w, r, id, name) {
		return
	}
	a, err := pg.GetASMRunArtifact(r.Context(), id, name)
	if err != nil {
		asmWriteFailure(w, err)
		return
	}
	ct := "text/plain; charset=utf-8"
	if strings.HasSuffix(name, ".json") {
		ct = "application/json"
	}
	h := w.Header()
	h.Set("Content-Type", ct)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Disposition", `attachment; filename="`+name+`"`)
	h.Set("X-Artifact-SHA256", a.SHA256)
	if a.Truncated {
		h.Set("X-Artifact-Truncated", "true")
	}
	w.WriteHeader(200)
	_, _ = w.Write(a.Content)
}

// asmDownloadArtifactsZip serves the stored files of a run as one ZIP: only the names of db.ASMArtifactNames, each
// entry exactly the stored bytes (so its SHA-256 is the one in the artifact list and in X-Artifact-SHA256-<name>), no
// directories and no other file. baseline.json is a view of another run and is not in it.
//
// The archive is built whole in a private staging file (asm_zip_stage.go) before the first response byte, so a failure
// is an ordinary error answer and never a 200 with an incomplete download. At most one artifact is in memory at a time.
func (s *Server) asmDownloadArtifactsZip(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	id, ok := asmID(w, r)
	if pg == nil || !ok {
		return
	}
	run, err := pg.GetASMRun(r.Context(), id)
	if err != nil {
		asmWriteFailure(w, err)
		return
	}
	list, err := pg.ListASMRunArtifacts(r.Context(), id)
	if err != nil {
		asmWriteFailure(w, err)
		return
	}
	var names []string
	for _, l := range list {
		if _, ok := asmZipEntryName(l.Name); !ok {
			continue
		}
		if err := asmZipCheckListed(l); err != nil {
			log.Printf("[asm] run=%d zip: %v", id, err)
			writeErr(w, 500, "the files cannot be packed")
			return
		}
		names = append(names, l.Name)
	}
	if len(names) == 0 {
		writeErr(w, 404, "the run has no files")
		return
	}
	select {
	case asmZipSlots <- struct{}{}:
		defer func() { <-asmZipSlots }()
	default:
		w.Header().Set("Retry-After", "5")
		writeErr(w, http.StatusServiceUnavailable, "too many downloads are being prepared, retry later")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), asmZipDeadline)
	defer cancel()
	st, err := s.stageASMZip(ctx, pg, id, names, run.StartedAt)
	if err != nil {
		if errors.Is(err, db.ErrASMNotFound) {
			asmWriteFailure(w, err)
			return
		}
		log.Printf("[asm] run=%d zip: %v", id, err)
		if errors.Is(err, context.DeadlineExceeded) && r.Context().Err() == nil {
			writeErr(w, http.StatusServiceUnavailable, "the files could not be packed in time")
			return
		}
		writeErr(w, 500, "the files cannot be packed")
		return
	}
	defer st.close()
	h := w.Header()
	h.Set("Content-Type", "application/zip")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Disposition", `attachment; filename="asm-run-`+strconv.FormatInt(id, 10)+`.zip"`)
	h.Set("Content-Length", strconv.FormatInt(st.size, 10))
	var cut []string
	for _, a := range st.entries {
		h.Set("X-Artifact-SHA256-"+a.Name, a.SHA256)
		if a.Truncated {
			cut = append(cut, a.Name)
		}
	}
	if len(cut) > 0 {
		h.Set("X-Artifact-Truncated", strings.Join(cut, ","))
	}
	w.WriteHeader(200)
	if _, err := io.Copy(w, st.file); err != nil {
		log.Printf("[asm] run=%d zip: the client stopped reading: %v", id, err)
	}
}

// asmZipEntryName is the name an artifact has in the ZIP: the artifact name itself when it is one of the run files,
// otherwise nothing. A name is never built from anything else, so "../x", an absolute path or a separator cannot get in.
func asmZipEntryName(name string) (string, bool) {
	if !slices.Contains(db.ASMArtifactNames, name) || name != path.Base(name) || strings.ContainsAny(name, `/\`) {
		return "", false
	}
	return name, true
}

// asmDownloadBaseline serves baseline.json, a view and never a stored file (ADR 5): the assets.json and findings.json of
// the newest complete run of the schedule before this one, side by side; empty lists for the first run. The content of the
// two inner documents is the stored one, so "baseline.json of run N+1 = assets.json + findings.json of run N" holds.
func (s *Server) asmDownloadBaseline(w http.ResponseWriter, r *http.Request, id int64) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	run, err := pg.GetASMRun(r.Context(), id)
	if err != nil {
		asmWriteFailure(w, err)
		return
	}
	prev, err := pg.ASMBaselineOf(r.Context(), run)
	if err != nil {
		asmWriteFailure(w, err)
		return
	}
	assets, findings := []byte("[]"), []byte("[]")
	if prev != nil {
		a, aerr := pg.GetASMRunArtifact(r.Context(), prev.ID, "assets.json")
		f, ferr := pg.GetASMRunArtifact(r.Context(), prev.ID, "findings.json")
		if aerr != nil || ferr != nil || a.Truncated || f.Truncated {
			writeErr(w, http.StatusConflict, "the baseline run has no readable inventory")
			return
		}
		assets, findings = a.Content, f.Content
	}
	body, err := json.Marshal(map[string]json.RawMessage{"assets": assets, "findings": findings})
	if err != nil {
		writeErr(w, 500, "the baseline cannot be composed")
		return
	}
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Disposition", `attachment; filename="baseline.json"`)
	if prev != nil {
		h.Set("X-Baseline-Run", strconv.FormatInt(prev.ID, 10))
	}
	w.WriteHeader(200)
	_, _ = w.Write(body)
}

// asmServeLive serves what a run in progress has recorded so far (D9). The artifacts are stored once, when the run ends
// (ADR 0018 section 6), so for a running run the three files that grow during it (assets.json, findings.json,
// actions.log) are composed from the run's in-memory buffer. The answer is a snapshot: X-Artifact-Partial: in_progress
// says it is not final, it is never stored, never cached and never a baseline (a baseline is read only from a stored
// artifact of a complete run). changes.json and summary.md need the finished run and are not offered. It reports whether
// it answered.
func (s *Server) asmServeLive(w http.ResponseWriter, r *http.Request, id int64, name string) bool {
	if name != "assets.json" && name != "findings.json" && name != "actions.log" {
		return false
	}
	run, err := s.m.pg.GetASMRun(r.Context(), id)
	if err != nil || run.Status != db.ASMRunRunning {
		return false
	}
	// Only a run this process is driving has a buffer worth showing. For any other running row (left by a process that
	// died) the lookup must not create one: recovery tells a lost buffer from a live one.
	if !s.asmRT().isActive(id) {
		return false
	}
	b, err := s.asmBuf(r.Context(), id)
	if err != nil {
		return false
	}
	var body []byte
	switch name {
	case "assets.json":
		body, err = asm.MarshalAssets(b.presentSnapshot().Assets) // a listed-only literal is no asset (asm_listed.go)
	case "findings.json":
		body, err = asm.MarshalFindings(b.snapshot().Findings)
	default:
		body = b.logBytes()
	}
	if err != nil {
		return false
	}
	ct := "text/plain; charset=utf-8"
	if strings.HasSuffix(name, ".json") {
		ct = "application/json"
	}
	h := w.Header()
	h.Set("Content-Type", ct)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Artifact-Partial", "in_progress")
	h.Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.WriteHeader(200)
	_, _ = w.Write(body)
	return true
}
