package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/mkilijanek/artex/diskguard"
	"io"
	"iter"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mkilijanek/Norma/llm"
	"github.com/mkilijanek/Norma/transcript"
	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/detectvalidate"
	"github.com/mkilijanek/artex/intercept"
	"github.com/mkilijanek/artex/llmpool"
	"github.com/mkilijanek/artex/llmrec"
	"github.com/mkilijanek/artex/report"
	"github.com/mkilijanek/artex/sandbox"
	"github.com/mkilijanek/artex/traffic"
)

// BuildVersion is the backend application version, injected from cmd/artex at
// startup (which in turn gets it from -ldflags "-X main.version=<tag>").
// Defaults to "dev" for local builds. Exposed to the frontend via GET /api/health.
var BuildVersion = "dev"

// Server exposes the ARTEX backend over a JSON HTTP API for the shadcn/ui
// frontend.
type Server struct {
	evKeys *evidenceKeyring // evidence public-ID key (keyring.go)
	m      *Manager
	engine *Engine
	ctx    context.Context

	sandboxClient SandboxClient // artex-runner client (ARTEX_SANDBOX=required)
	sandboxMode   string

	skillDir string // root directory for skill subdirectories
	jwtKey   []byte // the FILE half of the session key, from keyDir/jwt.key (config.BaseDir(), not dataDir). Never used to sign on its own: see sessionKey (Q-WVW6 variant E).
	// secretSrc replaces the database read of the other half in tests only; New never sets it.
	secretSrc func() ([]byte, error)

	// the provider config main read from the environment once, before the secrets were removed
	envLLM   agent.Config
	envLLMOK bool
	// detectValidator is the detection validation backend; nil when switched off (WithDetectionValidator).
	detectValidator detectvalidate.Validator

	// asmRuntime is the injected network side of the ASM agent's tools (asm_agent.go); built on first use, replaced by tests.
	asmMu      sync.Mutex
	asmRuntime *asmRuntime
	// ARTEX's own addresses for the WebFetch egress policy (cmd/artex -addr / -proxy).
	listenAddr, recordingProxyAddr string
	tpMu                           sync.Mutex         // guards the captured database endpoint below
	dbEndpoints                    []agent.DBEndpoint // every database endpoint from the DSN, handed over once by main
	dbCaptured                     bool

	setupMu    sync.Mutex
	setupToken string // one-time token POST /api/auth/init requires; empty when none is active

	sessions sessionRegistry // open streams per account, closed when the account's sessions end

	routesMu sync.Mutex
	routes   []string // "class METHOD path" of the last Handler() build, for the route tests

	// concMu serializes concurrency-cap decisions (admission + reconcile) so a
	// scheduler tick and an HTTP settings change / task creation can't both count
	// free slots off the same snapshot and over-promote past the limit.
	concMu sync.Mutex

	cfgMu     sync.Mutex
	chatAgent *agent.ChatAgent // conversational runner for the chat page; nil w/o LLM
	// llmProv is the fully-decorated global provider (recorder + failover chain)
	// installed by applyLLM. Task routers use it after an explicit chain is cleared.
	llmProv   llm.Provider
	llmDirect llm.Provider // concrete global provider, before any failover pool
	llmCfg    agent.Config // current LLM config (key not exposed)
	llmOn     bool
	// llmLoadError says why start-up installed no provider; cleared by applyLLM. Guarded by cfgMu.
	llmLoadError string
	llmProf      string // active LLM profile name (for llmrec tagging)
	// applyMu serializes "read the configuration, install the engine", so that a slow rebuild cannot install a
	// provider over a newer decision to stop the engine (#1024).
	applyMu sync.Mutex

	// chatBusy guards the per-task main-agent run: the chat handler launches the
	// agent on the server's background ctx (not the request ctx) and returns
	// immediately, so a page reload / proxy timeout can't abort a live run. This
	// map serializes turns per task — one main-agent run at a time per task, so
	// concurrent messages don't corrupt the shared exp<id>-main transcript.
	chatMu   sync.Mutex
	chatBusy map[string]bool
	// chatBridges runs the inbound chat bridges (issue #9); nil without PostgreSQL.
	chatBridges *chatBridgeRunner
	// chatCancel holds the cancel func for each in-flight conversation run (keyed by
	// convBusyKey), so a manual stop can abort JUST that session's agent run. Set/
	// cleared alongside chatBusy under chatMu. Aborting a run does NOT touch the P3
	// trigger queue — the drain goroutine simply proceeds to the next queued fire.
	chatCancel map[string]context.CancelCauseFunc

	// triggerQ buffers P3 trigger fires PER AGENT. A per-agent "pump" launches runs up
	// to a concurrency limit derived from the agent's policy: serial → limit 1 (+ optional
	// merge); parallel → limit = trigger_max_parallel (0=∞), no merge. triggerActive
	// counts in-flight runs per agent (replaces a boolean drain flag); a run's
	// completion decrements it and re-pumps to fill the freed slot. triggerCfg caches
	// the agent's last-read policy so the pump never queries the DB while holding queueMu.
	// Distinct agents always run concurrently. Queue is in-memory (matches chatBusy); a
	// restart drops pending fires — the scheduler re-fires from watermarks next tick.
	queueMu       sync.Mutex
	triggerQ      map[string][]triggeredRun
	triggerActive map[string]int
	triggerCfg    map[string]triggerBehavior

	// profChatAgents caches a per-profile ChatAgent (chat page), keyed by profile id.
	// Built lazily on first use; invalidated when any profile is saved/activated/deleted
	// so edits take effect.
	profMu         sync.Mutex
	profChatAgents map[int64]*agent.ChatAgent // per-profile ChatAgent cache (chat page)

	// provByProfile caches ONE provider per LLM profile id so every agent bound or
	// pinned to the same profile shares a single provider instance — hence one rate
	// limiter. applyLLM also resolves the persisted global-active profile through this
	// cache, so global fallback and task chains do not accidentally double the
	// configured request rate. Cleared on profile edits, then repopulated by active reapply.
	provCacheMu   sync.Mutex
	provByProfile map[int64]*provEntry
	provCacheGen  uint64

	// llmHealth is the process-wide circuit-breaker state for LLM failover (failover pool).
	// It deliberately lives OUTSIDE the provider caches: rebuilding the chain
	// (saving an unrelated profile, flipping a setting) must not erase what we
	// learned about which backends are out of credit / rate-limited.
	llmHealth *llmpool.Registry

	// Explicit task chains use one task-scoped dynamic provider shared by goals,
	// planner, workers, and the main agent. Bundles are stable; their runtime reads
	// the persisted current profile at every new LLM call.
	taskAgentMu sync.Mutex
	taskAgents  map[string]*taskAgentBundle

	// Cold task archives run through one persistent FIFO worker. The buffered wake
	// channel coalesces enqueue bursts; the database remains the source of truth.
	archiveWake chan struct{}
	archiveWG   sync.WaitGroup
	// startWG tracks the one-shot startup goroutines that read the s.ctx field (the MCP auto-discovery and the first
	// concurrency reconcile). Nothing in production waits on it; a test that replaces s.ctx after New waits first.
	startWG sync.WaitGroup
	side    *sideQuestionState

	// retestSweepDone is closed when the start-time sweep of retest sandboxes has returned.
	retestSweepDone chan struct{}
	// det is the detection engine (issue #94). It always exists; its workers run only with ARTEX_DETECTION=on.
	det *detectionEngine
}

// provEntry is a cached provider + its config for one LLM profile id.
type provEntry struct {
	prov llm.Provider
	cfg  agent.Config
}

// triggeredRun is one queued P3 trigger fire awaiting its turn for an agent.
// taskID + mergeable let the drainer coalesce several event triggers (finding/goal)
// from the SAME task into one conversation before it starts (interval fires don't merge).
type triggeredRun struct {
	agentKey  string
	title     string
	message   string // event body (trigger phrase + tool/args/results etc.); no task description/goal header
	taskID    int64  // source task for finding/goal triggers; 0 for interval/none
	taskDesc  string // task description (task-level, same across one task); rendered once when merged
	taskGoal  string // task goal (task-level, same across one task); rendered once when merged
	mergeable bool   // true for finding/goal event triggers (merge by taskID)
	// taskIDs: every task whose events this run handles (several when merged); the run may open only these (GHSA-g669).
	taskIDs []int64
}

// reportSkillSnapshot logs a failed skill snapshot set-up and raises the status warning (S13).
func reportSkillSnapshot(err error) {
	if err == nil {
		return
	}
	log.Printf("[skills] WARNING: skills will not load: %v", err)
	sandbox.Current().ReportFailure("S13", "skills will not load ("+err.Error()+")")
}

func New(ctx context.Context, m *Manager, skillDir string, dataDir string, keyDir string, opts ...Option) *Server {
	key, err := loadOrCreateJWTKey(keyDir, dataDir)
	if err != nil {
		log.Fatalf("[auth] JWT key: %v", err)
	}
	s := &Server{m: m, engine: NewEngine(m), ctx: ctx, skillDir: skillDir, jwtKey: key, chatBusy: map[string]bool{},
		chatCancel: map[string]context.CancelCauseFunc{}, triggerQ: map[string][]triggeredRun{},
		triggerActive: map[string]int{}, triggerCfg: map[string]triggerBehavior{},
		profChatAgents: map[int64]*agent.ChatAgent{},
		provByProfile:  map[int64]*provEntry{}, llmHealth: newLLMHealthRegistry(m.pg),
		taskAgents: map[string]*taskAgentBundle{}, archiveWake: make(chan struct{}, 1)}
	for _, o := range opts {
		o(s)
	}
	// The secret of the public evidence snapshot IDs (B2, #656): persistent,
	// in <data>/secrets, never created silently over existing evidence
	// (keyring.go).
	var hasEvidence func() bool
	if m.pg != nil {
		hasEvidence = m.pg.HasEvidenceSnapshots
	}
	s.evKeys = newEvidenceKeyring(dataDir, keyDir, hasEvidence)
	s.evKeys.init()
	if m.pg != nil {
		// From now on recorded request heads are the observed request (#670
		// review R8); exchanges recorded earlier are labelled forwarded_or_unknown.
		if _, err := m.pg.MarkEvidenceObservedSince(time.Now()); err != nil {
			log.Printf("[evidence] cannot record the observed-head cutover; heads are labelled forwarded_or_unknown: %v", err)
		}
	}
	s.engine.SetSandbox(s.sandboxClient, s.sandboxMode, dataDir)
	s.retestSweepDone = make(chan struct{})
	go func() {
		defer close(s.retestSweepDone)
		s.sweepRetestSandboxes(m.interruptedRetests)
	}()
	if s.sandboxMode != "" {
		agent.SetSandboxExecutor(&agent.SandboxExecutor{
			Mode:          s.sandboxMode,
			Runner:        s.sandboxClient,
			OnUnavailable: s.onSandboxUnavailable,
		})
	}
	// Skills load only from a verified snapshot; when its directory is unusable no skill loads.
	reportSkillSnapshot(sandbox.ConfigureSkillSnapshot(dataDir))
	s.registerTargetPolicy()
	s.initSetupToken()
	s.initSideQuestions()
	s.det = newDetectionEngine(s)
	s.det.start(ctx)
	s.registerASMProfile()      // the ASM conversation agent's code-owned tool profile (ADR 0018 phase 3); always on
	s.registerDetectorProfile() // the detector conversation agent's code-owned tool profile (issue 89); on whatever the switch says
	// Circuit-breaker thresholds/cooldowns are hot parameters on the failure path; push the global retry policy to the Registry once at startup,
	// and again on every policy save (saveLLMRetryPolicy).
	s.applyRetryPolicy()
	wireBudget(s.engine) // observe-only budget ledgers: both hooks before anything can run or be restored
	// Every task uses a stable task router. An empty explicit chain is resolved by
	// that router through Agent bindings and then the global provider, so adding a
	// first chain to a running task takes effect on its very next LLM call.
	s.engine.SetAuthoritativeAgentResolver(func(t *Task) (*agent.Planner, *agent.Worker) {
		if !s.taskRuntimeAvailable(t, "planner", "worker") {
			return nil, nil
		}
		b := s.agentsForTask(t)
		return b.pl, b.wk
	})
	// Global readiness (Ready()/llm_configured): a global active LLM provider is
	// installed. Task-level runnability is separate (ReadyFor → the resolver above).
	s.engine.SetReadiness(func() bool {
		s.cfgMu.Lock()
		defer s.cfgMu.Unlock()
		return s.llmOn
	})
	// Wire DB-stored prompt templates into the agents (new design plan §3.3 / §5a). With no
	// override row, agents keep their built-in defaults — behavior is unchanged.
	if m.pg != nil {
		agent.SetPromptOverride(func(key string) (string, bool) {
			a, err := m.pg.GetAgentByKey(key)
			if err != nil || a == nil {
				return "", false
			}
			t, err := m.pg.CurrentPrompt(a.ID)
			if err != nil || t == "" {
				return "", false
			}
			return t, true
		})
		// Wire DB-stored wrap-up (settlement) prompts. Empty column → built-in default.
		agent.SetWrapupOverride(func(key string) (string, bool) {
			a, err := m.pg.GetAgentByKey(key)
			if err != nil || a == nil || a.WrapupPrompt == "" {
				return "", false
			}
			return a.WrapupPrompt, true
		})
		// Wire DB-stored wrap-up turn budgets. 0 / missing → built-in per-agent default.
		agent.SetWrapupMaxTurnsOverride(func(key string) (int, bool) {
			a, err := m.pg.GetAgentByKey(key)
			if err != nil || a == nil || a.WrapupMaxTurns <= 0 {
				return 0, false
			}
			return a.WrapupMaxTurns, true
		})
		// Wire DB-stored TASK-TIMEOUT wrap-up prompt/turns (worker/planner). Empty/0 → default.
		agent.SetWrapupTaskTimeoutOverride(func(key string) (string, bool) {
			a, err := m.pg.GetAgentByKey(key)
			if err != nil || a == nil || a.TaskTimeoutWrapupPrompt == "" {
				return "", false
			}
			return a.TaskTimeoutWrapupPrompt, true
		})
		agent.SetWrapupTaskTimeoutTurnsOverride(func(key string) (int, bool) {
			a, err := m.pg.GetAgentByKey(key)
			if err != nil || a == nil || a.TaskTimeoutWrapupMaxTurns <= 0 {
				return 0, false
			}
			return a.TaskTimeoutWrapupMaxTurns, true
		})
		wireAgentAugment(m.pg, s.skillDir, s.hostTools) // wire visible skills/MCP + traffic/orchestration host tools into the agent toolset
		// Tool RAG observation (observe only): one row per planner round and worker run.
		wireToolRAG(m)
		// Global asset writes of a run acting for a task need an operator approval (#842).
		domainReg := s.guardGlobalAssetWrites(buildDomainReg(m.Assets()))
		wireTools(m.pg, domainReg)   // built-in tools table: filter per agent + override description/schema + inject defaults
		seedPrompts(m.pg)            // seed built-in agent default prompt bodies into agent_prompts (only when empty)
		warnBrokenSkills(s.skillDir) // surface skills whose frontmatter silently failed to parse
		s.seedOrchestrationTools()   // seed P2 cross-task orchestration tools into the tools table (bindable per agent)
		if err := s.seedFindingRetester(); err != nil {
			log.Printf("[retester] seed: %v", err)
		}
		if err := s.seedFindingDetector(); err != nil {
			log.Printf("[detector] seed: %v", err)
		}
		if err := s.seedASMAgent(); err != nil {
			log.Printf("[asm] seed: %v", err)
		}
		go s.evidenceStore().RunGC(s.ctx)
		// The one-time import of the legacy ASM history (#386): once per schedule, bounded, retried at the next start on a
		// failure. It skips the runs the durable path writes, so the scheduler need not wait for it.
		if asmLegacyImportAtStart.Load() {
			go s.asmImportLegacyHistory(s.ctx)
		}
		s.seedPythonInterpreter() // custom script tool: detect the python interpreter at boot and store it (only when empty)
		// Both loops act on the rows of the whole database; the server test suite turns them off (timer_loops.go).
		if timerLoopsAtStart.Load() {
			go newScheduler(s).Run(s.ctx) // P3 trigger scheduling (scheduled/finding/goal events), custom agents only
			// Vulnerability IM push delivery engine. Sits beside the Scheduler but independent: push latency demands (3s)
			// differ from the triggers' business cadence, and neither's failures drag the other down — a stuck push must not affect agent triggers.
			go newNotifier(s).Run(s.ctx)
		}
		// Inbound chat bridge (issue #9): an operator drives ARTEX from a chat app. Off until an administrator enables a
		// bridge, and only allowlisted chats are served; long polling only, so no inbound port is opened.
		s.chatBridges = newChatBridgeRunner(m.pg)
		s.chatBridges.handlers = s.chatBridgeHandlers
		go s.chatBridges.Run(s.ctx)
		// A request that waits for a person is offered to the chats on a bridge's approval list (ADR 0017, phase S6).
		// Nothing is offered until an administrator names a chat; the web UI and the request's own timeout keep working.
		m.interceptor.SetOnPending(s.offerApproval)
		logSink.SetDB(ctx, m.pg) // restore last 100 log rows and enable async persistence
	}
	// Stage files of the run-files ZIP that a killed process left behind (#603); before any request is served.
	s.sweepASMZipStageAtStart()
	// precedence: persisted active profile > env (no active profile only).
	s.reapplyActiveProfile()
	// Fill the tool cache for any enabled MCP that has none yet (notably the
	// seeded browser MCP on first run). Async so it never blocks startup.
	s.startWG.Add(2)
	go func() {
		defer s.startWG.Done()
		s.discoverEmptyMCPsOnStartup()
	}()
	s.restoreTaskRuntimes()
	go func() {
		defer s.startWG.Done()
		s.reconcileConcurrency()
	}()
	s.startTaskArchiveWorker()
	s.wireInterceptReviewer() // LLM fallback approval: commands that hit no interception rule go to the model for judgment
	return s
}

// Restored deadline and worker loops must inherit the same context as new tasks,
// including the side-question checkpoint publisher installed during startup.
func (s *Server) restoreTaskRuntimes() {
	m := s.m
	// reload tasks persisted on disk so the task list survives a restart, and
	// restore persisted paused state (so a task paused before restart stays paused).
	for _, t := range m.LoadExisting() {
		lifecycle := t.lifecycleSnapshot()
		// clear stale 'running' intents from a prior crash/restart (no live worker
		// owns them) so they re-claim instead of spinning forever in the UI.
		if n, _ := t.Store.ResetRunningIntents(); n > 0 {
			log.Printf("[engine] task %s reset %d leftover running intents to open", t.ID, n)
		}
		if lifecycle.Paused {
			s.engine.Pause(t.ID, agent.AbortPausedOnReload)
		}
		// Task-level timeout: start a deadline coordinator for every non-terminal task with a timeout, independent of the planner/worker
		// loop — inactive tasks also get wrapped up on time after a restart (an already-passed deadline runs the wrap-up sequence immediately).
		if !isTerminalStatus(lifecycle.Status) {
			s.engine.startDeadlineCoordinator(s.ctx, t)
		}
	}
	// Restore every task that had already been admitted before shutdown. Starting
	// only the active UI task left other non-queued tasks counted as concurrency
	// occupants without live loops, which could permanently block the persistent
	// FIFO. Paused loops remain idle; queued tasks are admitted below as slots allow.
	for _, t := range m.List() {
		lifecycle := t.lifecycleSnapshot()
		if !lifecycle.Queued && !isTerminalStatus(lifecycle.Status) {
			s.engine.Run(s.ctx, t)
		}
	}
}

// agentMaxTurns returns the configured max_turns for an agent key (0 = unlimited,
// also the fallback when no DB or no row).
func (s *Server) agentMaxTurns(key string) int {
	if s.m.pg == nil {
		return 0
	}
	a, err := s.m.pg.GetAgentByKey(key)
	if err != nil || a == nil {
		return 0
	}
	return a.MaxTurns
}

// agentRunSeconds returns the configured wall-clock run budget (seconds) for an
// agent key (0 = unlimited; 1200 fallback when no DB or no row, matching schema).
func (s *Server) agentRunSeconds(key string) int {
	if s.m.pg == nil {
		return 1200
	}
	a, err := s.m.pg.GetAgentByKey(key)
	if err != nil || a == nil {
		return 1200
	}
	return a.RunSecs
}

// What GET /api/llm reports (load_error) when the active profile cannot be used and no engine runs.
const (
	llmLoadFailed = "the active LLM profile could not be read: no LLM provider is running until a profile is saved or activated, or the server is restarted"
	llmNoKey      = "the active LLM profile has no API key: no LLM provider is running until a key is entered or another profile is activated"
	llmInitFailed = "the active LLM profile could not be initialised: no LLM provider is running until it is corrected or another profile is activated"
)

// Why a stored profile cannot be used. None of them is "nothing selected": no caller may take another profile or the
// environment config instead (#1024). The texts carry no database detail, so they can be shown to the user.
var (
	errLLMProfileUnread  = errors.New("it could not be read")
	errLLMProfileMissing = errors.New("it does not exist")
	errLLMProfileNoKey   = errors.New("it has no API key")
)

// llmKeyMissing reports whether cfg cannot authenticate. Ollama profiles run keyless (local server).
func llmKeyMissing(cfg agent.Config) bool { return cfg.APIKey == "" && cfg.NeedsAPIKey() }

// profileConfig builds the agent.Config of a stored profile.
func (s *Server) profileConfig(p *db.LLMProfile) agent.Config {
	cfg := agent.ConfigFromEndpoint(p.Format, p.Model, p.BaseURL, p.APIKey, p.Proxy, p.EndpointMode)
	cfg.RatePerSecond, cfg.RatePerMinute = p.RatePerSecond, p.RatePerMinute
	cfg.ContextWindowK = p.ContextWindowK
	cfg.ThinkingType = p.ThinkingType
	cfg.ReasoningEffort = p.ReasoningEffort
	cfg.Stream = p.Streaming
	cfg.MaxTokens, cfg.MaxTokensField = p.MaxTokens, p.MaxTokensField
	cfg.SessionHeaderKey = p.SessionHeaderKey
	cfg.UserAgent = p.UserAgent
	s.applyProfileRetry(&cfg, p)
	return cfg
}

// readActiveLLMConfig reads the active LLM profile from PG. ok=false with a nil error means there is none; a profile
// without a key returns its config together with errLLMProfileNoKey.
func (s *Server) readActiveLLMConfig() (agent.Config, bool, error) {
	p, err := s.m.pg.ActiveProfile()
	if err != nil || p == nil {
		return agent.Config{}, false, err
	}
	cfg := s.profileConfig(p)
	if llmKeyMissing(cfg) {
		return cfg, false, errLLMProfileNoKey
	}
	s.cfgMu.Lock()
	s.llmProf = p.Name
	s.cfgMu.Unlock()
	return cfg, true, nil
}

// saveLLMConfig persists the LLM config as the active "default" profile in PG.
func (s *Server) saveLLMConfig(cfg agent.Config) error {
	// cfg.Provider() already returns one of the three valid format strings
	// (anthropic / openai / openai-responses), matching the DB CHECK constraint.
	format := cfg.Provider()
	var id int64
	// This legacy endpoint's request body carries no failover/streaming/output-cap params, so the values already stored in the DB are passed back untouched —
	// otherwise every save would silently reset the profile's priority, pool_exclude, streaming and output caps
	// (max_tokens / max_tokens_field) to zero values.
	var priority int
	var poolExclude bool
	streaming := true // legacy DBs / new saves default to streaming
	var maxTokens int
	var maxTokensField string
	var sessionHeaderKey string
	var userAgent string
	var retry db.RetryOverride
	if profs, _ := s.m.pg.ListProfiles(); profs != nil {
		for _, p := range profs {
			if p.Name == "default" {
				id, priority, poolExclude, streaming = p.ID, p.Priority, p.PoolExclude, p.Streaming
				maxTokens, maxTokensField = p.MaxTokens, p.MaxTokensField
				sessionHeaderKey = p.SessionHeaderKey
				userAgent = p.UserAgent
				retry = p.Retry
				break
			}
		}
	}
	prof := &db.LLMProfile{
		ID: id, Name: "default", Format: format, Model: cfg.Model, BaseURL: cfg.BaseURL, Proxy: cfg.Proxy,
		APIKey: cfg.APIKey, RatePerSecond: cfg.RatePerSecond, RatePerMinute: cfg.RatePerMinute,
		ContextWindowK: cfg.ContextWindowK, ThinkingType: cfg.ThinkingType, ReasoningEffort: cfg.ReasoningEffort, IsDefault: true,
		Priority: priority, PoolExclude: poolExclude, Streaming: streaming,
		MaxTokens: maxTokens, MaxTokensField: maxTokensField, SessionHeaderKey: sessionHeaderKey, UserAgent: userAgent, EndpointMode: cfg.EndpointMode,
		Retry: retry,
	}
	// An empty key keeps the stored one only for the same endpoint; another endpoint clears it
	// (keyless Ollama reaches here without a key; GHSA-vcmh).
	if id != 0 && prof.APIKey == "" {
		prev, err := s.m.pg.ProfileByID(id)
		if err != nil {
			return err
		}
		bindStoredLLMKey(prof, prev)
	}
	newID, err := s.m.pg.SaveProfile(prof)
	if err != nil {
		return err
	}
	return s.m.pg.SetActiveProfile(newID)
}

// reapplyActiveProfile installs the engine the stored configuration selects, at start-up and after a change. An active
// profile that cannot be used stops the engine: neither the environment config nor the previous provider stands in for
// it. The environment config serves only while there is no active profile.
func (s *Server) reapplyActiveProfile() {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	_ = s.reapplyActiveProfileLocked()
}

// reapplyActiveProfileLocked is reapplyActiveProfile for callers that hold applyMu. The error says why the stored
// selection could not be installed; the engine is then stopped and load_error set.
func (s *Server) reapplyActiveProfileLocked() error {
	cfg, ok, err := s.readActiveLLMConfig()
	switch {
	case errors.Is(err, errLLMProfileNoKey): // applyLLM stops the engine, unless the failover pool takes over
		err = s.applyLLM(cfg)
		if err != nil {
			log.Printf("[engine] the active LLM profile cannot be used — engine idle: %v", err)
			if !errors.Is(err, errLLMProfileNoKey) {
				s.stopLLM(llmInitFailed)
			}
		}
		return err
	case err != nil:
		log.Printf("[engine] reading the active LLM profile failed — engine idle: %v", err)
		s.stopLLM(llmLoadFailed)
		return errLLMProfileUnread
	case ok:
		if err := s.applyLLM(cfg); err != nil {
			log.Printf("[engine] saved LLM config init failed — engine idle: %v", err)
			s.stopLLM(llmInitFailed)
			return err
		}
		log.Printf("[engine] LLM configured from DB: %s / %s", cfg.Provider(), cfg.Model)
	default: // no active profile: the environment config, else nothing; never what ran before
		if !s.envLLMOK {
			s.stopLLM("")
			log.Printf("[engine] no LLM provider configured — engine idle until set via /api/llm or env")
			return nil
		}
		if err := s.applyLLM(s.envLLM); err != nil {
			log.Printf("[engine] env provider init failed — engine idle: %v", err)
			s.stopLLM(llmInitFailed)
			return err
		}
		log.Printf("[engine] LLM configured from env: %s / %s", s.envLLM.Provider(), s.envLLM.Model)
	}
	return nil
}

// stopLLM removes the global provider and records why.
func (s *Server) stopLLM(reason string) {
	s.cfgMu.Lock()
	s.chatAgent, s.llmProv, s.llmDirect = nil, nil, nil
	s.llmCfg, s.llmOn, s.llmProf = agent.Config{}, false, ""
	s.llmLoadError = reason
	s.cfgMu.Unlock()
	s.invalidateTaskAgents()
}

// refusingProvider stands at the head of a failover chain for a profile that cannot be used. It never dials: every
// call fails, and the pool the operator enabled moves on to its next member.
type refusingProvider struct{ err error }

func (p refusingProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) { yield(llm.StreamEvent{}, p.err) }
}

func (p refusingProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{}, "", llm.Usage{}, p.err
}

// webSearchFor gates the global web-search opts (backend/key) by an agent's own
// web_search flag: the backend/key come from the global config, each agent decides on/off.
func (s *Server) webSearchFor(key string) agent.WebSearchOpts {
	o := s.m.WebSearchOpts()
	if a, err := s.m.pg.GetAgentByKey(key); err != nil || a == nil || !a.WebSearch {
		o.Enabled = false
	}
	return o
}

// nonStreamingResolver returns a resolver capturing a profile's streaming choice.
// The agents read it per run; a profile change rebuilds the agents (applyLLM),
// so the captured value is always the one in effect for this build.
func nonStreamingResolver(cfg agent.Config) func() bool {
	nonStreaming := !cfg.Stream
	return func() bool { return nonStreaming }
}

// maxTokensResolver mirrors nonStreamingResolver for the per-reply output cap.
func maxTokensResolver(cfg agent.Config) func() int {
	maxTokens := cfg.MaxTokens
	return func() int { return maxTokens }
}

// applyLLM (re)builds the planner/worker/main-agent from cfg and installs them on
// the running engine as the GLOBAL active pair. Safe to call at runtime (UI configures LLM).
// A cfg without a key is never built into a provider: the engine stops, or the enabled failover pool serves from its
// other members. Callers hold applyMu.
func (s *Server) applyLLM(cfg agent.Config) error {
	var prov, direct llm.Provider
	keyless := llmKeyMissing(cfg)
	if keyless {
		direct = refusingProvider{errors.New("the active LLM profile has no API key")}
		if active, err := s.m.pg.ActiveProfile(); err == nil && active != nil {
			if pool := s.poolChain(active.ID, direct, cfg); pool != nil {
				prov = pool
			}
		}
		if prov == nil {
			s.stopLLM(llmNoKey)
			return errLLMProfileNoKey
		}
	}
	// A persisted active profile must use the same cached provider as task chains
	// and Agent bindings, otherwise each path owns a separate rate limiter.
	if prov == nil {
		if active, _ := s.m.pg.ActiveProfile(); active != nil {
			if activeCfg, _, err := s.loadProfileConfig(active.ID); err == nil && activeCfg == cfg {
				prov, _, _ = s.providerForProfile(active.ID)
			}
		}
	}
	if prov == nil {
		var err error
		prov, err = cfg.NewProvider()
		if err != nil {
			return err
		}
		// Non-persisted/env configs do not have a profile cache key.
		s.cfgMu.Lock()
		profName := s.llmProf
		s.cfgMu.Unlock()
		prov = llmrec.Wrap(prov, s.m.PG(), cfg.Model, profName, cfg.ThinkingType, cfg.ReasoningEffort, s.m.LLMRecordEnabled).ForProvider(cfg.Provider())
		prov = bindSideProvider(prov, cfg, 0, profName)
	}
	if direct == nil {
		direct = prov
	}
	s.cfgMu.Lock()
	s.llmDirect = direct
	s.cfgMu.Unlock()
	// LLM failover pool (default off): wraps the active profile in a failover chain and switches to the next one automatically when the current is unavailable.
	// It only affects this "global active profile" path — agent-bound / task-pinned ones go through providerForProfile,
	// still owning that profile exclusively by default (see poolForBinding). When off or with no alternatives, the original provider is returned and behavior is unchanged.
	if act, err := s.m.pg.ActiveProfile(); !keyless && err == nil && act != nil {
		prov = s.poolForActive(act.ID, prov, cfg)
	}
	// No global planner/worker pair: every task runs on its own task-routed pair
	// (agentsForTask), resolved through the engine's authoritative resolver. Global
	// readiness (Ready()/llm_configured) is reported from s.llmOn, set below.

	tx := transcript.NewStore(filepath.Join(s.m.dir, "transcripts"))
	win := cfg.CompactionWindow()
	// chat stays the GLOBAL fallback since one ChatAgent serves many agent keys — its
	// per-agent binding is resolved at Chat time (runConversationSync →
	// chatAgentForProfile). The main-agent has no global instance: each task builds its
	// own via agentsForTask (task-routed), so nothing is constructed for it here.
	s.cfgMu.Lock()
	// chat agent serves MANY custom agents by key → it holds the GLOBAL opts
	// (backend/key) and gates Enabled per-conversation-agent at Chat time. Conversations always use the active profile.
	s.chatAgent = agent.NewChatAgent(prov, cfg.Model, s.m.dir, tx, win) // chat page runner
	s.chatAgent.SetProxy(s.m.ProxyAddr(), s.m.ProxyCACert())
	s.chatAgent.SetWebSearch(s.m.WebSearchOpts())
	s.chatAgent.SetGuard(s.chatGuard())
	s.chatAgent.SetNonStreaming(nonStreamingResolver(cfg))
	s.chatAgent.SetMaxTokens(maxTokensResolver(cfg))
	s.chatAgent.SetNoaEnabled(s.m.NoaCompactionEnabled) // experimental: noa context compaction (read per run)
	s.llmProv = prov
	s.llmCfg = cfg
	s.llmOn = true
	s.llmLoadError = ""
	s.cfgMu.Unlock()
	s.invalidateTaskAgents()

	// wake the active task so a task created while idle starts exploring.
	if t := s.m.ActiveTask(); t != nil {
		t.Notify()
	}
	return nil
}

// loadProfileConfig builds an agent.Config from a specific profile id (with its key). The error is
// errLLMProfileUnread, errLLMProfileMissing or errLLMProfileNoKey.
func (s *Server) loadProfileConfig(id int64) (agent.Config, *db.LLMProfile, error) {
	p, err := s.m.pg.ProfileByID(id)
	if err != nil {
		log.Printf("[engine] reading LLM profile %d failed: %v", id, err)
		return agent.Config{}, nil, errLLMProfileUnread
	}
	if p == nil {
		return agent.Config{}, nil, errLLMProfileMissing
	}
	cfg := s.profileConfig(p)
	if llmKeyMissing(cfg) {
		return cfg, p, errLLMProfileNoKey
	}
	return cfg, p, nil
}

// effectiveProfileForAgent resolves the LLM profile id an agent should run on, by
// precedence: agent binding (agents.llm_profile_id) → pin (task/conversation) → nil
// (the global active profile). A binding to a deleted profile can't happen (FK ON
// DELETE SET NULL). A failed read is an error: the binding is unknown, so nothing
// else may be chosen. A non-nil id is a selection that callers never replace.
func (s *Server) effectiveProfileForAgent(agentKey string, pinID *int64) (*int64, error) {
	if s.m.pg != nil && agentKey != "" {
		a, err := s.m.pg.GetAgentByKey(agentKey)
		if err != nil {
			log.Printf("[engine] reading the LLM binding of agent %q failed: %v", agentKey, err)
			return nil, errors.New("the agent's LLM profile binding could not be read")
		}
		if a != nil && a.LLMProfileID != nil {
			return a.LLMProfileID, nil
		}
	}
	return pinID, nil
}

// selectedProvider is the provider of an explicitly selected profile (bound or pinned). It is exclusive unless
// llm_pool_bind_fallback is on, and a profile that cannot be used is an error, never another profile. With the
// fall-back on, a profile without a key heads the chain as a member that refuses every call.
func (s *Server) selectedProvider(id int64) (llm.Provider, agent.Config, error) {
	if prov, cfg, ok := s.providerForProfile(id); ok {
		return s.poolForBinding(id, prov, cfg), cfg, nil
	}
	cfg, _, err := s.loadProfileConfig(id)
	if errors.Is(err, errLLMProfileNoKey) && s.m.LLMPoolEnabled() && s.m.LLMPoolBindFallback() {
		if pool := s.poolChain(id, refusingProvider{errors.New("the selected LLM profile has no API key")}, cfg); pool != nil {
			return pool, cfg, nil
		}
	}
	if err == nil {
		err = errors.New("its provider could not be built")
	}
	return nil, agent.Config{}, fmt.Errorf("the selected LLM profile #%d cannot be used (%w); no other profile is used instead", id, err)
}

// chatAgentFor picks the ChatAgent for one conversation: the agent's own binding or this conversation's chosen
// profile, else the global active config. The error says why there is none. The send precheck and the background
// runner MUST both use this — resolving differently in the two paths is how a conversation that had picked a valid
// profile still got rejected with "LLM not configured" when no global config was active.
func (s *Server) chatAgentFor(c *db.Conversation) (*agent.ChatAgent, error) {
	eff, err := s.effectiveProfileForAgent(c.AgentKey, c.LLMProfileID)
	if err != nil {
		return nil, err
	}
	if eff != nil {
		return s.chatAgentForProfile(*eff)
	}
	if ca := s.chatAgentRef(); ca != nil {
		return ca, nil
	}
	return nil, errors.New(s.chatUnavailableReason())
}

// resolveChatAgent is chatAgentFor for callers that only ask whether there is one.
func (s *Server) resolveChatAgent(c *db.Conversation) *agent.ChatAgent {
	ca, _ := s.chatAgentFor(c)
	return ca
}

// chatUnavailableReason explains why there is no global ChatAgent, so the user
// knows whether to add a config, activate one, or pick one for this conversation
// — rather than a flat "not configured" that hides which of those it is.
func (s *Server) chatUnavailableReason() string {
	s.cfgMu.Lock()
	loadError := s.llmLoadError
	s.cfgMu.Unlock()
	if loadError != "" {
		return loadError
	}
	if s.m.pg != nil {
		if profiles, err := s.m.pg.ListProfiles(); err == nil && len(profiles) == 0 {
			return "No LLM configured yet: go to System → LLM Profiles to add one"
		}
		if active, err := s.m.pg.ActiveProfile(); err == nil && active == nil {
			return "No active LLM profile: activate one under System → LLM Profiles, or pick one for this conversation"
		}
	}
	return "LLM not ready for chat: check that System → LLM Profiles has a usable, activated profile"
}

// providerForProfile returns a cached provider+cfg for a profile id, so every agent
// bound/pinned to the same profile shares one provider instance (one rate limiter).
// ok=false when the profile is missing/invalid; an explicitly selected profile then has no provider at all.
func (s *Server) providerForProfile(id int64) (llm.Provider, agent.Config, bool) {
	s.provCacheMu.Lock()
	if e := s.provByProfile[id]; e != nil {
		s.provCacheMu.Unlock()
		return e.prov, e.cfg, true
	}
	generation := s.provCacheGen
	s.provCacheMu.Unlock()
	cfg, p, err := s.loadProfileConfig(id)
	if err != nil {
		return nil, agent.Config{}, false
	}
	prov, err := cfg.NewProvider()
	if err != nil {
		log.Printf("[engine] build provider for LLM profile %d failed: %v", id, err)
		return nil, agent.Config{}, false
	}
	// Wrap with recorder, tagged with this profile's name.
	prov = llmrec.Wrap(prov, s.m.PG(), cfg.Model, p.Name, cfg.ThinkingType, cfg.ReasoningEffort, s.m.LLMRecordEnabled).ForProvider(cfg.Provider())
	prov = bindSideProvider(prov, cfg, id, p.Name)
	s.provCacheMu.Lock()
	if generation != s.provCacheGen {
		s.provCacheMu.Unlock()
		return s.providerForProfile(id)
	}
	if e := s.provByProfile[id]; e != nil { // lost the race → keep the winner
		prov, cfg = e.prov, e.cfg
	} else {
		s.provByProfile[id] = &provEntry{prov: prov, cfg: cfg}
		log.Printf("[engine] built provider for LLM profile %d (%s / %s)", id, cfg.Provider(), cfg.Model)
	}
	s.provCacheMu.Unlock()
	return prov, cfg, true
}

// chatAgentForProfile returns a ChatAgent built from a specific LLM profile, cached
// per profile id. The error says why the profile cannot be used.
func (s *Server) chatAgentForProfile(id int64) (*agent.ChatAgent, error) {
	s.profMu.Lock()
	cached := s.profChatAgents[id]
	s.profMu.Unlock()
	if cached != nil {
		return cached, nil
	}
	prov, cfg, err := s.selectedProvider(id)
	if err != nil {
		return nil, err
	}
	tx := transcript.NewStore(filepath.Join(s.m.dir, "transcripts"))
	ca := agent.NewChatAgent(prov, cfg.Model, s.m.dir, tx, cfg.CompactionWindow())
	ca.SetProxy(s.m.ProxyAddr(), s.m.ProxyCACert())
	ca.SetWebSearch(s.m.WebSearchOpts())
	ca.SetGuard(s.chatGuard())
	ca.SetNonStreaming(nonStreamingResolver(cfg))
	ca.SetMaxTokens(maxTokensResolver(cfg))
	ca.SetNoaEnabled(s.m.NoaCompactionEnabled) // experimental: noa context compaction (read per run)
	s.profMu.Lock()
	if ex := s.profChatAgents[id]; ex != nil { // lost the race → keep the winner
		ca = ex
	} else {
		s.profChatAgents[id] = ca
	}
	s.profMu.Unlock()
	return ca, nil
}

// invalidateProfileAgents drops the per-profile ChatAgent + provider caches so a profile
// save/activate/delete — or an agent's binding change — rebuilds pinned tasks' agents
// (and re-resolves each agent's bound model) on their next round.
func (s *Server) invalidateProfileAgents() {
	s.profMu.Lock()
	s.profChatAgents = map[int64]*agent.ChatAgent{}
	s.profMu.Unlock()
	s.provCacheMu.Lock()
	s.provCacheGen++
	s.provByProfile = map[int64]*provEntry{}
	s.provCacheMu.Unlock()
	s.invalidateTaskAgents()
}

func (s *Server) chatAgentRef() *agent.ChatAgent {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	return s.chatAgent
}

func (s *Server) Handler() http.Handler {
	rt := newRouter(s)
	s.registerSideRoutes(rt)

	// Auth routes. Only the four public routes (publicRoutes) are exempt from the token check; /api/auth/me and
	// change-password are authenticated like every other route.
	rt.Route("GET /api/auth/status", routePublic, s.authStatus)
	rt.Route("POST /api/auth/init", routePublic, s.authInit)
	rt.Route("POST /api/auth/login", routePublic, s.authLogin)
	rt.Route("POST /api/auth/change-password", routeAny, s.authChangePassword)
	s.registerAccountRoutes(rt)

	rt.Route("GET /api/health", routePublic, s.health)
	rt.Route("GET /api/stats", routeAny, s.stats)
	rt.Route("GET /api/logs", routeAdmin, s.getLogs)
	rt.Route("GET /api/logs/history", routeAdmin, s.getLogsHistory)
	rt.Route("GET /api/logs/stream", routeAdmin, s.streamLogs)

	rt.Route("GET /api/tasks", routeAny, s.listTasks)
	rt.Route("POST /api/tasks", routeAny, s.createTask)
	rt.Route("GET /api/skill-gaps", routeAdmin, s.skillGaps)
	rt.Route("GET /api/task-categories", routeAny, s.pgListTaskCategories)
	rt.Route("POST /api/task-categories", routeAny, s.pgCreateTaskCategory)
	rt.Route("PATCH /api/task-categories/{id}", routeAny, s.pgRenameTaskCategory)
	rt.Route("DELETE /api/task-categories/{id}", routeAny, s.pgDeleteTaskCategory)
	rt.Route("POST /api/tasks/category/batch", routeAny, s.updateTasksCategoryBatch)
	rt.Route("GET /api/task-templates", routeAny, s.pgListTaskTemplates)
	rt.Route("POST /api/task-templates", routeAny, s.pgCreateTaskTemplate)
	rt.Route("PATCH /api/task-templates/{id}", routeAny, s.pgUpdateTaskTemplate)
	rt.Route("DELETE /api/task-templates/{id}", routeAny, s.pgDeleteTaskTemplate)
	rt.Route("GET /api/tasks/{id}", routeAny, s.getTask)
	rt.Route("GET /api/tasks/{id}/outcome", routeAny, s.taskOutcome)
	rt.Route("GET /api/tasks/{id}/lessons", routeAny, s.taskLessons)
	rt.Route("POST /api/tasks/{id}/lessons/extract", routeAny, s.extractTaskLessons)
	rt.Route("PATCH /api/tasks/{id}", routeAny, s.updateTaskMetadata)
	rt.Route("PATCH /api/tasks/{id}/category", routeAny, s.updateTaskCategory)
	// task-level asset interception/allow rules
	rt.Route("GET /api/tasks/{id}/intercept-rules", routeAny, s.taskInterceptListRules)
	rt.Route("POST /api/tasks/{id}/intercept-rules", routeAny, s.taskInterceptCreateRule)
	rt.Route("PUT /api/tasks/{id}/intercept-rules/{rid}", routeAny, s.taskInterceptUpdateRule)
	rt.Route("DELETE /api/tasks/{id}/intercept-rules/{rid}", routeAny, s.taskInterceptDeleteRule)
	rt.Route("POST /api/tasks/{id}/intercept-rules/{rid}/toggle", routeAny, s.taskInterceptToggleRule)
	rt.Route("POST /api/tasks/control/batch", routeAny, s.controlTasksBatch)
	rt.Route("GET /api/task-archives", routeAdmin, s.listTaskArchives)
	rt.Route("GET /api/task-archives/{id}", routeAdmin, s.getTaskArchive)
	rt.Route("GET /api/tasks/{id}/credentials", routeAny, s.listTaskCredentials)
	rt.Route("POST /api/tasks/{id}/credentials", routeAny, s.addTaskCredential)
	rt.Route("DELETE /api/tasks/{id}/credentials/{cid}", routeAny, s.deleteTaskCredential)
	rt.Route("POST /api/tasks/{id}/archive", routeAdmin, s.queueTaskArchive)
	rt.Route("POST /api/tasks/archive/batch", routeAdmin, s.queueTaskArchivesBatch)
	rt.Route("POST /api/task-archives/{id}/restore", routeAdmin, s.queueTaskArchiveRestore)
	rt.Route("POST /api/task-archives/restore/batch", routeAdmin, s.restoreTaskArchivesBatch)
	rt.Route("DELETE /api/task-archives/{id}", routeAdmin, s.queueTaskArchiveDelete)
	rt.Route("POST /api/task-archives/delete/batch", routeAdmin, s.deleteTaskArchivesBatch)
	rt.Route("GET /api/tasks/{id}/coverage", routeAny, s.taskCoverage)
	rt.Route("GET /api/tasks/{id}/budget", routeAny, s.taskBudget)
	rt.Route("GET /api/tasks/{id}/coverage-graph", routeAny, s.taskCoverageGraph)
	rt.Route("GET /api/tasks/{id}/asset-refs", routeAny, s.taskAssetRefs)
	rt.Route("POST /api/tasks/{id}/assets", routeAny, s.attachTaskAssets)
	rt.Route("DELETE /api/tasks/{id}/assets/{assetID}", routeAny, s.detachTaskAsset)
	rt.Route("GET /api/tasks/{id}/intent-assets", routeAny, s.taskIntentAssets)

	// workspace file manager (over workDir)
	rt.Route("GET /api/workspace/list", routeAny, s.wsList)
	rt.Route("GET /api/workspace/read", routeAny, s.wsRead)
	rt.Route("POST /api/workspace/write", routeAny, s.wsWrite)
	rt.Route("POST /api/workspace/mkdir", routeAny, s.wsMkdir)
	rt.Route("DELETE /api/workspace/delete", routeAny, s.wsDelete)
	rt.Route("GET /api/workspace/download", routeAny, s.wsDownload)
	rt.Route("POST /api/workspace/upload", routeAny, s.wsUpload)
	rt.Route("GET /api/tasks/{id}/scope", routeAny, s.taskScopeList)
	rt.Route("POST /api/tasks/{id}/scope", routeAny, s.taskScopeAdd)
	rt.Route("DELETE /api/tasks/{id}/scope/{sid}", routeAny, s.taskScopeDelete)
	rt.Route("GET /api/tasks/{id}/goals", routeAny, s.listGoals)                       // goal management: list all goals of this task
	rt.Route("POST /api/tasks/{id}/goals", routeAny, s.addGoal)                        // goal management: human-added goal (revives the task)
	rt.Route("PATCH /api/tasks/{id}/goals/{gid}", routeAny, s.editGoal)                // goal management: edit a goal (revives the task)
	rt.Route("DELETE /api/tasks/{id}/goals/{gid}", routeAny, s.deleteGoal)             // goal management: hard-delete a goal (no revival)
	rt.Route("GET /api/tasks/{id}/constraints", routeAny, s.listConstraints)           // constraint management: list this task's operation constraints
	rt.Route("POST /api/tasks/{id}/constraints", routeAny, s.addConstraint)            // constraint management: add a constraint (planner not notified)
	rt.Route("PATCH /api/tasks/{id}/constraints/{cid}", routeAny, s.editConstraint)    // constraint management: edit a constraint
	rt.Route("DELETE /api/tasks/{id}/constraints/{cid}", routeAny, s.deleteConstraint) // constraint management: delete a constraint
	rt.Route("POST /api/tasks/{id}/control", routeAny, s.control)
	rt.Route("PUT /api/tasks/{id}/llm", routeAny, s.updateTaskLLMProfiles)
	rt.Route("GET /api/tasks/{id}/llm/resolution", routeAny, s.taskLLMResolutionHandler)
	rt.Route("POST /api/tasks/{id}/intents/{iid}/control", routeAny, s.controlIntent)
	rt.Route("POST /api/tasks/{id}/intents/{iid}/messages", routeAny, s.sendWorkerMessage)
	rt.Route("POST /api/tasks/{id}/intents/{iid}/rerun", routeAny, s.rerunIntent)    // rerun one blocked/exhausted/stopped intent
	rt.Route("POST /api/tasks/{id}/intents/rerun-blocked", routeAny, s.rerunBlocked) // batch-rerun all blocked intents of this task
	rt.Route("POST /api/active", routeAny, s.setActive)

	rt.Route("GET /api/llm", routeAdmin, s.getLLM)
	rt.Route("POST /api/llm", routeAdmin, s.setLLM)
	rt.Route("POST /api/llm/test", routeAdmin, s.testLLM)

	// asset system
	rt.Route("GET /api/assets", routeAny, s.listAssets)
	rt.Route("GET /api/assets/counts", routeAny, s.assetCounts)
	rt.Route("POST /api/assets", routeAny, s.insertAssets)
	rt.Route("DELETE /api/assets", routeAny, s.deleteAssets)

	// company system
	rt.Route("GET /api/companies", routeAny, s.listCompanies)
	rt.Route("POST /api/companies", routeAny, s.createCompany)
	rt.Route("GET /api/companies/{id}", routeAny, s.getCompany)
	rt.Route("DELETE /api/companies/{id}", routeAny, s.deleteCompany)
	rt.Route("POST /api/companies/{id}/scope", routeAny, s.addCompanyScope)
	rt.Route("POST /api/companies/reattribute", routeAny, s.reattribute)

	rt.Route("GET /api/exploration/frontier", routeAny, s.frontier)
	rt.Route("GET /api/exploration/findings", routeAny, s.findings)
	rt.Route("GET /api/exploration/findings/groups", routeAny, s.findingGroups)
	rt.Route("GET /api/exploration/findings/asset-tree", routeAny, s.findingAssetTree)
	rt.Route("GET /api/exploration/findings/stats", routeAny, s.findingStats)
	rt.Route("GET /api/exploration/findings/export", routeAny, s.findingsExport)
	s.registerFindingTraffic(rt)
	s.registerEvidenceKeyRoutes(rt)
	s.registerFindingDetections(rt)
	s.registerFindingComments(rt)
	rt.Route("GET /api/exploration/findings/{id}", routeAny, s.getFinding)
	rt.Route("GET /api/exploration/findings/{id}/lineage", routeAny, s.findingLineage)
	rt.Route("POST /api/exploration/findings/{id}/deepen", routeAny, s.deepenFinding)
	rt.Route("GET /api/exploration/findings/{id}/retests", routeAny, s.listFindingRetests)
	rt.Route("GET /api/exploration/findings/retests/active", routeAny, s.listActiveFindingRetests)
	rt.Route("POST /api/exploration/findings/{id}/retests", routeAny, s.startFindingRetest)
	s.registerDetectionSummary(rt)
	rt.Route("PATCH /api/exploration/findings/{id}", routeAny, s.patchFinding)
	rt.Route("DELETE /api/exploration/findings/{id}", routeAny, s.deleteFinding)
	rt.Route("GET /api/exploration/intents", routeAny, s.intents)
	rt.Route("GET /api/exploration/graph", routeAny, s.explorationGraph)
	rt.Route("GET /api/exploration/nodes", routeAny, s.explorationNodes)
	rt.Route("GET /api/exploration/activity", routeAny, s.activity)
	rt.Route("GET /api/exploration/activity/history", routeAny, s.activityHistory)
	rt.Route("GET /api/exploration/main-sessions", routeAny, s.mainSessions)
	rt.Route("POST /api/exploration/main-session/new", routeAny, s.newMainSession)
	rt.Route("GET /api/exploration/activity/stream", routeAny, s.streamActivity)
	rt.Route("GET /api/exploration/activity/{seq}", routeAny, s.activityDetail)
	rt.Route("GET /api/exploration/tokens", routeAny, s.tokenStats)
	rt.Route("GET /api/tokens/daily", routeAny, s.tokenDailyStats)
	rt.Route("GET /api/tokens/conversations", routeAny, s.conversationTokens)
	rt.Route("GET /api/tokens/dimensions", routeAny, s.pgUsageDimensions)
	rt.Route("GET /api/tokens/usage", routeAny, s.pgUsageStats) // global llm_usage aggregation (new dashboard view)

	rt.Route("GET /api/audit", routeAny, s.getAudit)
	rt.Route("POST /api/gc", routeAdmin, s.gc)
	rt.Route("GET /api/traffic", routeAny, s.getTraffic)
	rt.Route("GET /api/traffic/hosts", routeAny, s.getTrafficHosts)
	rt.Route("DELETE /api/traffic", routeAny, s.deleteTraffic)
	rt.Route("DELETE /api/traffic/hosts", routeAdmin, s.deleteTrafficHosts)
	rt.Route("DELETE /api/traffic/all", routeAdmin, s.deleteAllTraffic)
	rt.Route("GET /api/traffic/exchange", routeAny, s.getTrafficExchange)
	rt.Route("GET /api/traffic/blob", routeAny, s.getTrafficBlob)
	rt.Route("POST /api/traffic/ingest", routeAny, s.ingestTraffic)
	rt.Route("GET /api/traffic/maintenance", routeAny, s.getTrafficMaintenance)
	rt.Route("POST /api/traffic/maintenance/physical-cleanup", routeAdmin, s.startTrafficPhysicalCleanup)
	rt.Route("GET /api/commands", routeAdmin, s.pgListCommands)
	rt.Route("GET /api/commands/stats", routeAny, s.pgToolStats) // aggregate call counts per tool
	rt.Route("GET /api/llm/records", routeAdmin, s.pgListLLMRecords)
	rt.Route("DELETE /api/llm/records", routeAdmin, s.pgDeleteLLMRecords)
	rt.Route("GET /api/llm/records/tasks", routeAny, s.pgLLMTasks)
	rt.Route("GET /api/llm/records/by-model", routeAny, s.pgTokenByModel) // aggregate this task's token usage by model
	rt.Route("GET /api/llm/records/{id}", routeAdmin, s.pgGetLLMRecord)
	rt.Route("GET /api/settings", routeAdmin, s.getSettings)
	rt.Route("PUT /api/settings", routeAdmin, s.putSettings)
	// Vulnerability IM push. Channels are "multi-instance + per-instance filter rules" resources, so they get their own group of
	// REST endpoints instead of being stuffed into the flat /api/settings key-value store.
	rt.Route("GET /api/notify/meta", routeAdmin, s.notifyMeta)
	rt.Route("GET /api/notify/channels", routeAdmin, s.notifyListChannels)
	rt.Route("POST /api/notify/channels", routeAdmin, s.notifyCreateChannel)
	rt.Route("PATCH /api/notify/channels/{id}", routeAdmin, s.notifyUpdateChannel)
	rt.Route("DELETE /api/notify/channels/{id}", routeAdmin, s.notifyDeleteChannel)
	rt.Route("POST /api/notify/channels/{id}/test", routeAdmin, s.notifyTestChannel)
	rt.Route("GET /api/notify/deliveries", routeAdmin, s.notifyListDeliveries)
	rt.Route("POST /api/notify/deliveries/{id}/retry", routeAdmin, s.notifyRetryDelivery)
	s.registerSignalRoutes(rt)
	s.registerChatBridgeRoutes(rt)
	s.registerASMRoutes(rt)
	rt.Route("POST /api/settings/web-search/test", routeAdmin, s.testWebSearch)
	rt.Route("GET /api/report", routeAny, s.getReport)
	rt.Route("GET /api/tasks/{id}/report/export", routeAny, s.taskReportExport)
	rt.Route("GET /api/chat/mentions", routeAny, s.searchChatMentions)
	rt.Route("POST /api/chat", routeAny, s.chat)
	rt.Route("POST /api/chat/upload", routeAny, s.chatUpload) // upload method 1: files land in uploads/ under the conversation/task work dir
	rt.Route("GET /api/tasks/{id}/chat/status", routeAny, s.taskChatStatus)
	rt.Route("POST /api/tasks/{id}/chat/stop", routeAny, s.stopChat)

	// --- Admin API (PostgreSQL data source; new database & admin console plan) ---
	rt.Route("DELETE /api/tasks/{id}", routeAny, s.pgDeleteTask)
	// Agents
	// conversations (chat page)
	rt.Route("GET /api/conversations", routeAny, s.pgListConversations)
	rt.Route("POST /api/conversations", routeAny, s.pgCreateConversation)
	rt.Route("POST /api/conversations/delete/batch", routeAny, s.pgDeleteConversationsBatch)
	rt.Route("PATCH /api/conversations/{id}", routeAny, s.pgRenameConversation)
	rt.Route("PATCH /api/conversations/{id}/profile", routeAny, s.pgUpdateConversation)
	rt.Route("DELETE /api/conversations/{id}", routeAny, s.pgDeleteConversation)
	rt.Route("GET /api/conversations/{id}/messages", routeAny, s.pgConversationMessages)
	rt.Route("POST /api/conversations/{id}/messages", routeAny, s.pgSendConversationMessage)
	rt.Route("POST /api/conversations/{id}/stop", routeAny, s.pgStopConversation)
	rt.Route("GET /api/conversations/{id}/messages/{seq}", routeAny, s.pgConversationMsgDetail)

	rt.Route("GET /api/agents", routeAdmin, s.pgListAgents)
	rt.Route("POST /api/agents", routeAdmin, s.pgCreateAgent)
	rt.Route("GET /api/agents/{key}", routeAdmin, s.pgGetAgent)
	rt.Route("PATCH /api/agents/{key}", routeAdmin, s.pgUpdateAgent)
	rt.Route("DELETE /api/agents/{key}", routeAdmin, s.pgDeleteAgent)
	rt.Route("PUT /api/agents/{key}/config", routeAdmin, s.pgSaveAgentConfig)
	rt.Route("PUT /api/agents/{key}/prompt", routeAdmin, s.pgSavePrompt)
	rt.Route("POST /api/agents/{key}/prompt/reset", routeAdmin, s.pgResetPrompt)
	rt.Route("PUT /api/agents/{key}/wrapup", routeAdmin, s.pgSaveWrapup)
	rt.Route("POST /api/agents/{key}/wrapup/reset", routeAdmin, s.pgResetWrapup)
	rt.Route("PUT /api/agents/{key}/wrapup/task-timeout", routeAdmin, s.pgSaveTaskTimeoutWrapup)
	rt.Route("POST /api/agents/{key}/wrapup/task-timeout/reset", routeAdmin, s.pgResetTaskTimeoutWrapup)
	rt.Route("GET /api/agents/{key}/triggers", routeAdmin, s.pgListTriggers)
	rt.Route("POST /api/agents/{key}/triggers", routeAdmin, s.pgCreateTrigger)
	rt.Route("PATCH /api/triggers/{id}", routeAdmin, s.pgUpdateTrigger)
	rt.Route("DELETE /api/triggers/{id}", routeAdmin, s.pgDeleteTrigger)
	rt.Route("GET /api/agents/{key}/prompts", routeAdmin, s.pgListPromptVersions)
	rt.Route("GET /api/agents/{key}/variables", routeAdmin, s.pgPromptVars)
	rt.Route("POST /api/agents/{key}/prompt/preview", routeAdmin, s.pgPreviewPrompt)
	rt.Route("GET /api/agents/{key}/visibility", routeAdmin, s.pgGetAgentVisibility)
	rt.Route("PUT /api/agents/{key}/visibility", routeAdmin, s.pgSetAgentVisibility)
	// built-in tool catalog (description/param defaults editable, bound per agent; key and handler live in code)
	rt.Route("GET /api/tools", routeAdmin, s.pgListTools)
	rt.Route("PUT /api/tools/{key}", routeAdmin, s.pgUpdateTool)
	rt.Route("POST /api/tools/custom", routeAdmin, s.pgCreateCustomTool)
	rt.Route("POST /api/tools/custom/test", routeAdmin, s.pgTestCustomTool)
	rt.Route("PUT /api/tools/custom/{key}", routeAdmin, s.pgUpdateCustomTool)
	rt.Route("DELETE /api/tools/custom/{key}", routeAdmin, s.pgDeleteCustomTool)
	rt.Route("POST /api/settings/python/detect", routeAdmin, s.pgDetectPython)
	rt.Route("POST /api/tools/{key}/reset", routeAdmin, s.pgResetTool)
	// MCP CRUD
	rt.Route("GET /api/mcp", routeAdmin, s.pgListMCP)
	rt.Route("POST /api/mcp", routeAdmin, s.pgSaveMCP)
	rt.Route("DELETE /api/mcp/{id}", routeAdmin, s.pgDeleteMCP)
	rt.Route("GET /api/mcp/{id}/tools", routeAdmin, s.pgMCPTools)
	rt.Route("POST /api/mcp/{id}/refresh", routeAdmin, s.pgRefreshMCP)
	// asset sync — ScopeSentry data source
	rt.Route("GET /api/sync/scopesentry/status", routeAny, s.syncSSStatus)
	rt.Route("POST /api/sync/scopesentry/datasource", routeAdmin, s.syncSSDatasource)
	rt.Route("GET /api/sync/scopesentry/projects", routeAny, s.syncSSProjects)
	rt.Route("GET /api/sync/scopesentry/tasks", routeAny, s.syncSSTasks)
	rt.Route("POST /api/sync/scopesentry/sync", routeAny, s.syncSSRun)
	// Skill CRUD (filesystem)
	rt.Route("GET /api/skills", routeAdmin, s.fsListSkills)
	rt.Route("POST /api/skills", routeAdmin, s.fsCreateSkill)
	rt.Route("POST /api/skills/upload", routeAdmin, s.fsUploadSkill)
	rt.Route("DELETE /api/skills/{name}", routeAdmin, s.fsDeleteSkill)
	rt.Route("GET /api/skills/missing", routeAdmin, s.fsMissingSkills)   // names of skills that were invoked but do not exist
	rt.Route("GET /api/skills/{name}/usage", routeAdmin, s.fsSkillUsage) // recent invocations of one skill
	rt.Route("PUT /api/skills/{name}/meta", routeAdmin, s.fsUpdateSkillMeta)
	rt.Route("POST /api/skills/{name}/dirs", routeAdmin, s.fsCreateDir)
	rt.Route("GET /api/skills/{name}/files", routeAdmin, s.fsListFiles)
	// {file...} captures path segments including slashes (e.g. scripts/extract.py)
	rt.Route("GET /api/skills/{name}/files/{file...}", routeAdmin, s.fsReadFile)
	rt.Route("PUT /api/skills/{name}/files/{file...}", routeAdmin, s.fsWriteFile)
	rt.Route("DELETE /api/skills/{name}/files/{file...}", routeAdmin, s.fsDeletePath)
	// MCP resource-side visibility (more specific skill routes match first)
	rt.Route("GET /api/visibility/{kind}/{id}", routeAdmin, s.pgResourceVisibility)
	rt.Route("POST /api/visibility/toggle", routeAdmin, s.pgToggleVisibility)
	// Skill visibility (by name, more specific, takes priority over the wildcard routes above)
	rt.Route("GET /api/visibility/skill/{name}", routeAdmin, s.pgSkillVisibility)
	rt.Route("POST /api/visibility/skill/toggle", routeAdmin, s.pgToggleSkillVisibility)
	// LLM multi-profile
	rt.Route("GET /api/llm/profiles", routeAdmin, s.pgListProfiles)
	rt.Route("POST /api/llm/profiles", routeAdmin, s.pgSaveProfile)
	rt.Route("DELETE /api/llm/profiles/{id}", routeAdmin, s.pgDeleteProfile)
	rt.Route("POST /api/llm/profiles/active", routeAdmin, s.pgActivateProfile)
	rt.Route("GET /api/llm/retry-policy", routeAdmin, s.pgGetLLMRetryPolicy)
	rt.Route("POST /api/llm/retry-policy", routeAdmin, s.pgSaveLLMRetryPolicy)
	rt.Route("GET /api/llm/pool", routeAdmin, s.pgLLMPoolStatus)
	rt.Route("POST /api/llm/pool/reset", routeAdmin, s.pgLLMPoolReset)
	rt.Route("POST /api/llm/models", routeAdmin, s.pgListModels)

	// interception rule management
	rt.Route("GET /api/intercept/rules", routeAdmin, s.interceptListRules)
	rt.Route("POST /api/intercept/rules", routeAdmin, s.interceptCreateRule)
	rt.Route("PUT /api/intercept/rules/{id}", routeAdmin, s.interceptUpdateRule)
	rt.Route("DELETE /api/intercept/rules/{id}", routeAdmin, s.interceptDeleteRule)
	rt.Route("POST /api/intercept/rules/{id}/toggle", routeAdmin, s.interceptToggleRule)

	// asset interception rule management (global blocklist: domains/IPs/URLs/CIDRs)
	rt.Route("GET /api/asset-intercept/rules", routeAdmin, s.assetInterceptListRules)
	rt.Route("POST /api/asset-intercept/rules", routeAdmin, s.assetInterceptCreateRule)
	rt.Route("PUT /api/asset-intercept/rules/{id}", routeAdmin, s.assetInterceptUpdateRule)
	rt.Route("DELETE /api/asset-intercept/rules/{id}", routeAdmin, s.assetInterceptDeleteRule)
	rt.Route("POST /api/asset-intercept/rules/{id}/toggle", routeAdmin, s.assetInterceptToggleRule)

	rt.Route("GET /api/intercept/pending", routeAny, s.interceptListPending)
	rt.Route("GET /api/intercept/pending/{id}", routeAny, s.interceptGetOne)
	rt.Route("POST /api/intercept/pending/{id}/decide", routeAny, s.interceptDecide)
	rt.Route("GET /api/intercept/history", routeAdmin, s.interceptHistory)
	rt.Route("GET /api/intercept/history/{id}", routeAny, s.interceptDetail)
	rt.Route("GET /api/intercept/history/{id}/execution", routeAny, s.interceptExecution)
	rt.Route("GET /api/intercept/task/{taskID}", routeAny, s.interceptListTaskItems)
	rt.Route("GET /api/intercept/tool-config", routeAdmin, s.interceptGetToolConfig)
	rt.Route("PUT /api/intercept/tool-config", routeAdmin, s.interceptSetToolConfig)
	rt.Route("GET /api/intercept/judge", routeAdmin, s.interceptGetJudgeConfig)
	rt.Route("PUT /api/intercept/judge", routeAdmin, s.interceptSetJudgeConfig)
	rt.Route("GET /api/intercept/judge/usage", routeAdmin, s.interceptJudgeUsage) // cumulative token usage of fallback approval

	// /api/* goes through CORS + authentication + the class check of the registrar; everything else is served by
	// the embedded frontend (public: it contains no data). With the no-embed build the webui handler just 404s
	// (run `next dev` separately).
	s.routesMu.Lock()
	s.routes = rt.table()
	s.routesMu.Unlock()
	return rt.mount(s.webuiHandler())
}

// --- handlers ---

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	// Disk pressure is reported but never fails liveness: "ok" stays true and the status stays 200.
	out := map[string]any{"ok": true, "service": "artex", "version": BuildVersion}
	if d := diskHealth(); d != nil {
		out["disk"] = d
		if d.State != diskguard.OK {
			out["status"] = "degraded"
		}
	}
	writeJSON(w, 200, out)
}

// diskHealth probes disk space; replaced in tests. nil means no path could be measured.
var diskHealth = func() *diskguard.Report {
	r := diskguard.CheckDefault()
	if len(r.Paths) == 0 {
		return nil
	}
	return &r
}

func (s *Server) stats(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{}
	out["engine_mode"] = "idle"              // spec enum; overridden below when a task is active
	out["llm_configured"] = s.engine.Ready() // is an LLM provider installed at all
	// Tool isolation status for the banner. Authenticated like the rest of /api/stats; /api/health
	// says nothing about it.
	out["tool_isolation"] = sandbox.Current().View()
	if d := diskHealth(); d != nil {
		out["disk"] = d // same numbers as /api/health, for the authenticated UI
	}
	if s.evKeys != nil {
		st := s.evKeys.Status()
		out["evidence_id_key"] = map[string]any{"state": st["state"], "ids_served": st["ids_served"]}
	}
	if tr := s.m.Traffic(); tr != nil {
		c, _ := tr.Count()
		out["traffic"] = c
		out["traffic_enabled"] = true
		out["traffic_maintenance"] = tr.Maintenance()
	}
	if counts, err := s.m.Assets().CountsByType(); err == nil {
		total := 0
		for _, n := range counts {
			total += n
		}
		out["assets"] = total
		out["asset_counts"] = counts
	}

	// resolve the task: explicit ?task=<id> binds to that task (so a detail view
	// never silently follows a globally-changed active task); empty = active.
	taskParam := r.URL.Query().Get("task")
	t := s.m.ResolveTask(taskParam)
	if t == nil {
		if taskParam != "" && taskParam != "active" {
			writeErr(w, 404, "task not found")
			return
		}
		writeJSON(w, 200, out) // no task selected: only global fields
		return
	}
	out["llm_configured"] = s.engine.ReadyFor(t)

	st, _ := t.Store.Stats()
	out["exploration"] = st

	// per-task running state + heartbeat (distinct from "LLM configured").
	intents, _ := t.Store.ListByKind(db.KindIntent, 100000)
	inFlight := 0
	for _, in := range intents {
		if in.State == "running" {
			inFlight++
		}
	}
	goals, _ := t.Store.ListByKind(db.KindGoal, 10000)
	goalsMet := 0
	for _, g := range goals {
		if g.State == "met" {
			goalsMet++
		}
	}
	last := s.engine.LastActivity(t.ID)
	paused := s.engine.IsPaused(t.ID)
	activeCalls := s.engine.ActiveLLMCalls(t.ID)
	running := s.engine.ReadyFor(t) && s.engine.Started(t.ID) && !paused
	// A live event-driven engine with no work is healthy idle. Only a persisted
	// running intent without any corresponding LLM call can be considered stalled.
	stalled := running && activeCalls == 0 && inFlight > 0 && last > 0 && time.Now().Unix()-last > 120

	// engine_mode follows the spec enum (exploring|paused|stalled|idle).
	engineMode := "idle"
	switch {
	case paused:
		engineMode = "paused"
	case stalled:
		engineMode = "stalled"
	case running && activeCalls > 0:
		engineMode = "exploring"
	}
	out["engine_mode"] = engineMode

	out["active_task"] = map[string]any{
		"id": t.ID, "description": t.Description, "goal": t.Goal,
		"running":       running,
		"paused":        paused,
		"engine_mode":   engineMode,
		"in_flight":     inFlight,
		"llm_in_flight": activeCalls,
		"last_activity": last,
		"stalled":       stalled,
		"goals_total":   len(goals),
		"goals_met":     goalsMet,
	}
	writeJSON(w, 200, out)
}

func (s *Server) listTasks(w http.ResponseWriter, r *http.Request) {
	active := ""
	if t := s.m.ActiveTask(); t != nil {
		active = t.ID
	}
	list := s.m.List()
	metrics, err := s.m.PG().TaskListMetricsAll()
	if err != nil {
		log.Printf("[tasks] list metrics query failed — metrics zeroed: %v", err)
	}
	archiveBlockers, _ := s.m.PG().TaskArchiveBlockers()
	dtos := make([]TaskDTO, 0, len(list))
	for _, t := range list {
		dto := taskDTO(t, s.resolvedTaskStatus(t))
		applyTaskArchiveBlocker(&dto, archiveBlockers)
		s.applyTaskMetrics(&dto, t, metrics[t.ExpID])
		dtos = append(dtos, dto)
	}
	writeJSON(w, 200, map[string]any{"tasks": dtos, "active": active})
}

// applyTaskMetrics fills the aggregate DTO fields (tokens, goal progress,
// running intents, findings, last activity) from the list-metrics query so the
// detail and list endpoints report identical numbers. A zero metric leaves the
// DTO zeroed, which is why callers log the query error instead of assuming it.
func (s *Server) applyTaskMetrics(dto *TaskDTO, t *Task, metric db.TaskListMetrics) {
	dto.Tokens = tokenTotalDTO(metric.Tokens)
	// prefer the live in-memory heartbeat (fresher) and fall back to the
	// persisted max activity time (survives restarts) for run-duration display.
	dto.LastActivity = metric.LastActivity
	if live := s.engine.LastActivity(t.ID); live > dto.LastActivity {
		dto.LastActivity = live
	}
	dto.GoalsTotal = metric.Goals.Total
	dto.GoalsMet = metric.Goals.Met
	dto.InFlight = metric.RunningIntents
	dto.Findings = FindingSeverityDTO{
		Critical: metric.Findings.Critical,
		High:     metric.Findings.High,
		Medium:   metric.Findings.Medium,
		Low:      metric.Findings.Low,
	}
}

func (s *Server) resolvedTaskStatus(t *Task) string {
	if t == nil {
		return "created"
	}
	lifecycle := t.lifecycleSnapshot()
	switch {
	case isTerminalStatus(lifecycle.Status):
		return lifecycle.Status
	case lifecycle.Queued:
		return "queued"
	case lifecycle.Paused || s.engine.IsPaused(t.ID):
		return "paused"
	case t.llmStateSnapshot().FailoverState == "chain_exhausted" && s.engine.Started(t.ID):
		// LLM readiness is an execution dependency, not lifecycle state. Keeping
		// an exhausted task running lets the user edit/reset its chain directly.
		return "running"
	case s.engine.ReadyFor(t) && s.engine.Started(t.ID):
		return "running"
	default:
		return "created"
	}
}

func (s *Server) setActive(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if !s.m.SetActive(req.ID) {
		writeErr(w, 404, "task not found")
		return
	}
	// resume the engine for the opened task (idempotent — no-op if already running).
	// Queued tasks: only set active for viewing; the engine is not started (the concurrency cap holds, reconcile fills freed slots).
	if t, ok := s.m.Task(req.ID); ok && !t.lifecycleSnapshot().Queued {
		s.engine.Run(s.ctx, t)
	}
	writeJSON(w, 200, map[string]any{"active": req.ID})
}

// control pauses/resumes a task's autonomous execution (planner + workers).
func (s *Server) control(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	var req struct {
		Action string `json:"action"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.Action != "pause" && req.Action != "resume" {
		writeErr(w, 400, "action must be pause|resume")
		return
	}
	result, err := s.applyTaskControl(t, req.Action)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, result)
}

// controlIntent pauses, resumes, or cancels one local worker intent. A running
// worker is always stopped before state mutation/cleanup, preventing tool output
// that arrives after the user action from recreating deleted blackboard records.
func (s *Server) controlIntent(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, "task is being deleted; cannot control intents")
		return
	}
	defer s.engine.decInflight(t.ID)

	iid, err := strconv.ParseInt(r.PathValue("iid"), 10, 64)
	if err != nil || iid <= 0 {
		writeErr(w, 400, "bad intent id")
		return
	}
	var req struct {
		Action string `json:"action"`
		Reason string `json:"reason"` // required for cancel (delete): deletion reason
		Mode   string `json:"mode"`   // cancel only: soft (default, soft delete) | hard (real delete, cascades away exclusively-owned descendants)
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if req.Action != "pause" && req.Action != "resume" && req.Action != "cancel" {
		writeErr(w, 400, "action must be pause|resume|cancel")
		return
	}

	result, err := s.applyIntentControl(r.Context(), t, iid, req.Action, req.Reason, req.Mode)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, result)
}

// rerunIntent re-runs an intent that did not succeed (blocked/exhausted/stopped): it is set back to open, the worker
// re-claims it and runs from scratch (facts/findings/assets already written back to the graph are kept); a terminal/paused task is revived as a side effect.
// Powers "click continue on an errored work" — one-click retry after network/LLM jitter caused a blocked state.
func restoreRerunIntent(t *Task, before *db.Node) error {
	if t == nil || before == nil {
		return fmt.Errorf("missing intent rollback snapshot")
	}
	if before.State == "blocked" && before.BlockedReason != "" {
		return t.Store.SetIntentBlockedReason(before.ID, before.BlockedReason)
	}
	return t.Store.SetIntentState(before.ID, before.State)
}

func (s *Server) rerunIntent(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	iid, err := strconv.ParseInt(r.PathValue("iid"), 10, 64)
	if err != nil {
		writeErr(w, 400, "bad intent id")
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, "task is being deleted; cannot rerun intents")
		return
	}
	defer s.engine.decInflight(t.ID)
	before, err := t.Store.GetNode(iid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	reopened, err := t.Store.ReopenIntent(iid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !reopened {
		writeErr(w, 409, "intent is not in a rerunnable state (only blocked/exhausted/stopped can be rerun)")
		return
	}
	queued, err := s.admitTask(t, "resume")
	if err != nil {
		if rollbackErr := restoreRerunIntent(t, before); rollbackErr != nil {
			err = fmt.Errorf("%w; restore intent %d after admission failure: %v", err, iid, rollbackErr)
		}
		writeErr(w, 500, err.Error())
		return
	}
	log.Printf("[task] #%s intent #%d reopened (rerun)", t.ID, iid)
	writeJSON(w, 200, map[string]any{"id": t.ID, "reopened": iid, "queued": queued})
}

// rerunBlocked batch-reruns every blocked intent of this task (handy for one-click retry of the many blocked
// intents one network/LLM disconnection leaves behind), setting them back to open and reviving the task; returns how many were reopened.
func (s *Server) rerunBlocked(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, "task is being deleted; cannot rerun intents")
		return
	}
	defer s.engine.decInflight(t.ID)
	intents, err := t.Store.ListByKind(db.KindIntent, 1000000)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	before := make([]*db.Node, 0)
	for _, intent := range intents {
		if intent.State == "blocked" {
			copy := *intent
			before = append(before, &copy)
		}
	}
	n, err := t.Store.ReopenBlockedIntents()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	queued := false
	if n > 0 {
		queued, err = s.admitTask(t, "resume")
		if err != nil {
			rollbackErrors := make([]string, 0)
			for _, intent := range before {
				if rollbackErr := restoreRerunIntent(t, intent); rollbackErr != nil {
					rollbackErrors = append(rollbackErrors, fmt.Sprintf("intent %d: %v", intent.ID, rollbackErr))
				}
			}
			if len(rollbackErrors) > 0 {
				err = fmt.Errorf("%w; restore blocked intents after admission failure: %s", err, strings.Join(rollbackErrors, "; "))
			}
			writeErr(w, 500, err.Error())
			return
		}
		log.Printf("[task] #%s batch-reopened %d blocked intents", t.ID, n)
	}
	writeJSON(w, 200, map[string]any{"id": t.ID, "reopened": n, "queued": queued})
}

// getLLM returns the current LLM config (key never exposed).
func (s *Server) getLLM(w http.ResponseWriter, r *http.Request) {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	writeJSON(w, 200, map[string]any{
		"configured":       s.llmOn,
		"load_error":       s.llmLoadError, // why no provider is running after start-up, or ""
		"provider":         s.llmCfg.Provider(),
		"model":            s.llmCfg.Model,
		"base_url":         s.llmCfg.BaseURL,
		"endpoint_mode":    s.llmCfg.EndpointMode,
		"proxy":            traffic.MaskProxyUserinfo(s.llmCfg.Proxy),
		"key_set":          s.llmCfg.APIKey != "",
		"rate_per_second":  s.llmCfg.RatePerSecond,
		"rate_per_minute":  s.llmCfg.RatePerMinute,
		"context_window_k": s.llmCfg.ContextWindowK,
		"thinking_type":    s.llmCfg.ThinkingType,
		"reasoning_effort": s.llmCfg.ReasoningEffort,
	})
}

// setLLM configures the LLM at runtime. A blank api_key keeps the existing key.
func (s *Server) setLLM(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Provider        string  `json:"provider"`
		Model           string  `json:"model"`
		BaseURL         string  `json:"base_url"`
		EndpointMode    string  `json:"endpoint_mode"`
		Proxy           string  `json:"proxy"`
		APIKey          string  `json:"api_key"`
		RatePerSecond   float64 `json:"rate_per_second"`
		RatePerMinute   float64 `json:"rate_per_minute"`
		ContextWindowK  int     `json:"context_window_k"`
		ThinkingType    string  `json:"thinking_type"`
		ReasoningEffort string  `json:"reasoning_effort"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	s.cfgMu.Lock()
	storedProxy := s.llmCfg.Proxy
	s.cfgMu.Unlock()
	proxy, err := unmaskProxy(req.Proxy, storedProxy) // GET /api/llm shows it masked (GHSA-vh6w)
	if err == nil {
		err = checkSavedProxy(proxy, storedProxy)
	}
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	cfg := agent.ConfigFromEndpoint(req.Provider, req.Model, req.BaseURL, req.APIKey, proxy, req.EndpointMode)
	cfg.RatePerSecond, cfg.RatePerMinute = req.RatePerSecond, req.RatePerMinute
	cfg.ThinkingType = req.ThinkingType
	cfg.ReasoningEffort = req.ReasoningEffort
	if k := req.ContextWindowK; k > 0 { // 0 = keep default (200K); cap at 1M
		if k > 1000 {
			k = 1000
		}
		cfg.ContextWindowK = k
	}
	// Keyless formats (Ollama) need no key; the others keep/require one.
	if cfg.APIKey == "" && cfg.NeedsAPIKey() {
		s.cfgMu.Lock()
		if agent.SameEndpoint(cfg, s.llmCfg) {
			cfg.APIKey = s.llmCfg.APIKey
		}
		s.cfgMu.Unlock()
	}
	if cfg.APIKey == "" && cfg.NeedsAPIKey() {
		writeErr(w, 400, "api_key required")
		return
	}
	if err := agent.CheckLLMEndpoint(r.Context(), cfg.BaseURL, cfg.Proxy); err != nil { // GHSA-pm4x
		writeErr(w, 400, safeLLMError(err))
		return
	}
	// Validate provider construction before persisting it as the active profile.
	if _, err := cfg.NewProvider(); err != nil {
		writeErr(w, 400, "provider init failed: "+s.scrubProxyError(err.Error(), proxy))
		return
	}
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	if err := s.saveLLMConfig(cfg); err != nil {
		// The profile may have been written before the failure: the engine follows what is stored.
		s.invalidateProfileAgents()
		_ = s.reapplyActiveProfileLocked()
		writeErr(w, 500, "persist provider failed: "+err.Error())
		return
	}
	s.invalidateProfileAgents()
	// Install what was stored, not what was sent; on failure the previous engine is stopped, never kept.
	if err := s.reapplyActiveProfileLocked(); err != nil {
		code := 400
		if errors.Is(err, errLLMProfileUnread) || errors.Is(err, errLLMProfileNoKey) {
			code = 500
		}
		writeErr(w, code, "provider init failed: "+s.scrubProxyError(err.Error(), proxy))
		return
	}
	log.Printf("[engine] LLM configured via UI: %s / %s", cfg.Provider(), cfg.Model)
	s.getLLM(w, r)
}

// testLLM makes a real minimal completion to verify the config works.
func (s *Server) testLLM(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Provider         string  `json:"provider"`
		Model            string  `json:"model"`
		BaseURL          string  `json:"base_url"`
		EndpointMode     *string `json:"endpoint_mode"`
		Proxy            string  `json:"proxy"`
		APIKey           string  `json:"api_key"`
		ThinkingType     string  `json:"thinking_type"`
		ReasoningEffort  string  `json:"reasoning_effort"`
		ProfileID        *int64  `json:"profile_id"`         // passed when testing a stored profile: if api_key is empty, its stored key is used
		Streaming        *bool   `json:"streaming"`          // omitted = streaming, the same defaults as when saving a profile
		SessionHeaderKey string  `json:"session_header_key"` // non-empty = the test also sends this custom session header, with a one-off random session id as the value
		UserAgent        string  `json:"user_agent"`         // non-empty = the test overrides the User-Agent header with this value (mirrors production)
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	// A stored profile must be tested AS STORED: the list-view test button
	// sends only profile_id, and ConfigFrom's defaults for an empty
	// provider/base_url point at the canonical provider endpoint, sending this
	// profile's key to the wrong host (the stored-key 401s). Fill whatever the
	// form left empty from the row first; explicit form values still win.
	var stored *db.LLMProfile
	if req.ProfileID != nil {
		// Without the row the request would leave without that profile's proxy: refuse (#1024).
		p, err := s.m.pg.ProfileByID(*req.ProfileID)
		if err != nil || p == nil {
			writeJSON(w, 200, map[string]any{"ok": false, "error": "the selected LLM profile could not be read; nothing was sent"})
			return
		}
		stored = p
	}
	if stored != nil {
		if strings.TrimSpace(req.Provider) == "" {
			req.Provider = stored.Format
		}
		if strings.TrimSpace(req.Model) == "" {
			req.Model = stored.Model
		}
		if strings.TrimSpace(req.BaseURL) == "" {
			req.BaseURL = stored.BaseURL
		}
		if strings.TrimSpace(req.Proxy) == "" {
			req.Proxy = stored.Proxy
		}
		// The form shows the stored proxy masked (GHSA-vh6w).
		p, err := unmaskProxy(req.Proxy, stored.Proxy)
		if err != nil {
			writeJSON(w, 200, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		req.Proxy = p
		if req.Streaming == nil {
			st := stored.Streaming
			req.Streaming = &st
		}
		if strings.TrimSpace(req.ThinkingType) == "" {
			req.ThinkingType = stored.ThinkingType
		}
		if strings.TrimSpace(req.ReasoningEffort) == "" {
			req.ReasoningEffort = stored.ReasoningEffort
		}
	}
	if stored == nil {
		// The LLM page shows the current proxy masked (GHSA-vh6w).
		s.cfgMu.Lock()
		current := s.llmCfg.Proxy
		s.cfgMu.Unlock()
		p, err := unmaskProxy(req.Proxy, current)
		if err != nil {
			writeJSON(w, 200, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		req.Proxy = p
	}
	mode := ""
	if req.EndpointMode != nil {
		mode = *req.EndpointMode
	} else if stored != nil {
		mode = stored.EndpointMode
	}
	cfg := agent.ConfigFromEndpoint(req.Provider, req.Model, req.BaseURL, req.APIKey, req.Proxy, mode)
	if err := agent.ValidateEndpoint(cfg.EndpointMode, cfg.BaseURL); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	// No control-plane or metadata destination (GHSA-39w9); the provider dials through the same guard.
	if err := agent.CheckLLMEndpoint(r.Context(), cfg.BaseURL, cfg.Proxy); err != nil {
		writeJSON(w, 200, map[string]any{"ok": false, "error": safeLLMError(err)})
		return
	}
	// mirror production: send the SAME thinking params so a provider that rejects the
	// reasoning_effort/thinking field fails the test too (no false "test ok, run 400").
	cfg.ThinkingType = req.ThinkingType
	cfg.ReasoningEffort = req.ReasoningEffort
	// Likewise, the streaming mode follows that profile's choice: endpoints supporting only one of the two channels must fail
	// here already, instead of discovering mid-conversation that "the profile that passed the test cannot run at all".
	if req.Streaming != nil {
		cfg.Stream = *req.Streaming
	}
	// The custom session header name follows that profile too: when non-empty, the test request also sends it (value is a one-off random session id,
	// see TestConnection). Endpoints like opencode zen that mandate x-opencode-session return
	// 400 without it, so the test path must send it too — otherwise "chat works, test 400s".
	cfg.SessionHeaderKey = req.SessionHeaderKey
	// The custom session header name follows that profile regardless of format:
	// when the form omits it, the stored profile's value is the fallback.
	if stored != nil && cfg.SessionHeaderKey == "" {
		cfg.SessionHeaderKey = strings.TrimSpace(stored.SessionHeaderKey)
	}
	// The custom User-Agent follows the profile too, so the test request uses the
	// exact UA a real conversation would; the form value wins, else the stored one.
	cfg.UserAgent = strings.TrimSpace(req.UserAgent)
	if stored != nil && cfg.UserAgent == "" {
		cfg.UserAgent = strings.TrimSpace(stored.UserAgent)
	}
	// Same rule as saving a profile: a value with control characters or over the
	// length cap never reaches the wire, not even from the test button.
	ua, err := agent.ValidateUserAgent(cfg.UserAgent)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	cfg.UserAgent = ua
	// Keyless formats (Ollama) skip the key resolution entirely.
	if cfg.NeedsAPIKey() {
		// API key resolution precedence: form input > the named profile's stored key > the global config's key.
		// A stored profile's key is never sent back to the browser, so the form is empty when testing a stored profile and the key comes from the DB.
		// A saved key is only sent to the endpoint it was saved for: base_url and
		// provider come from the form, so without this check the test button sends
		// the saved key to any host typed into the form.
		withheld := false
		if stored != nil && cfg.APIKey == "" {
			if agent.SameEndpoint(cfg, agent.ConfigFromEndpoint(stored.Format, stored.Model, stored.BaseURL, "", stored.Proxy, stored.EndpointMode)) {
				// Trim like ConfigFrom does for form values: a key stored with
				// surrounding whitespace runs fine in conversations (the runtime
				// path re-trims) but would be sent raw here and fail auth.
				cfg.APIKey = strings.TrimSpace(stored.APIKey)
			} else {
				withheld = true
			}
		}
		if cfg.APIKey == "" {
			s.cfgMu.Lock()
			global := s.llmCfg
			s.cfgMu.Unlock()
			if global.APIKey != "" {
				if agent.SameEndpoint(cfg, global) {
					cfg.APIKey = global.APIKey
				} else {
					withheld = true
				}
			}
		}
		if cfg.APIKey == "" {
			msg := "no API key provided"
			if withheld {
				msg = "no API key provided: the saved key is only sent to the endpoint it was saved for; enter the key to test a different base URL or provider"
			}
			writeJSON(w, 200, map[string]any{"ok": false, "error": msg})
			return
		}
	}
	// Retry params do [not] go into the connection test: the test has a 30s hard timeout, and stacking the configured retry counts/long intervals on top
	// would only turn a perfectly usable endpoint into a "timeout failure". The test asks "does this endpoint work at all"; retry pacing
	// is a runtime concern.
	lat, reply, err := agent.TestConnection(r.Context(), cfg)
	if err != nil {
		// A fixed summary only: the body of whatever answered is not reflected (GHSA-39w9). The logged detail
		// goes through a proxy, so the proxy's secrets are removed from it (GHSA-vh6w).
		log.Printf("[llm-test] failed: %s", s.scrubProxyError(err.Error(), cfg.Proxy))
		writeJSON(w, 200, map[string]any{"ok": false, "error": safeLLMError(err)})
		return
	}
	// Return the model's actual reply so a "passed" test has evidence: you can see it really spoke, not just an HTTP 200.
	writeJSON(w, 200, map[string]any{
		"ok": true, "latency_ms": lat.Milliseconds(), "model": cfg.Model, "reply": truncateReply(reply),
	})
}

// sameLLMEndpoint reports whether two provider/base URL pairs resolve to the same
// endpoint after ConfigFrom's normalization (trimmed, endpoint suffix stripped;
// an empty base URL means the provider's canonical host). A saved API key may only
// be sent when the request's endpoint matches the one it was saved for.
func sameLLMEndpoint(provA, baseA, provB, baseB string, proxies ...string) bool {
	proxyA, proxyB := "", ""
	if len(proxies) == 2 {
		proxyA, proxyB = proxies[0], proxies[1]
	}
	a := agent.ConfigFrom(provA, "", baseA, "", proxyA)
	b := agent.ConfigFrom(provB, "", baseB, "", proxyB)
	return agent.SameEndpoint(a, b)
}

// truncateReply clips a connection-test reply for display. A model told to answer
// "OK" can still ramble (or think out loud); the UI only needs enough to show it
// really said something. Rune-based so multibyte text never splits mid-character.
func truncateReply(s string) string {
	const max = 200
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "…"
}

type createTaskReq struct {
	Name                 string   `json:"name,omitempty"` // optional task name; omitted/empty = unnamed
	CategoryID           *int64   `json:"category_id,omitempty"`
	Description          string   `json:"description"`
	Goal                 string   `json:"goal"`
	LLMProfileID         *int64   `json:"llm_profile_id,omitempty"`  // the LLM profile to run this task on; omitted/null = use the active profile
	LLMProfileIDs        []int64  `json:"llm_profile_ids,omitempty"` // ordered task-level profile chain; the first entry takes effect initially
	SourceTaskIDs        []string `json:"source_task_ids,omitempty"` // direct, read-only inherited source tasks
	CompanyIDs           []int64  `json:"company_ids,omitempty"`     // links the company scope and snapshots its current assets; does not copy assets or force intent generation
	TimeoutSeconds       int      `json:"timeout_seconds"`
	LLMRotate            *bool    `json:"llm_rotate"`                  // task-level timeout (seconds); 0/omitted = no limit
	PlanHeartbeatSeconds int      `json:"plan_heartbeat_seconds"`      // planner heartbeat interval (seconds); 0/omitted = default 600 (10min); floor = default = 600, lower values are raised to 600
	PlanQuietMode        *bool    `json:"plan_quiet_mode,omitempty"`   // planner quiet-mode switch (#86); omitted = default on; false = edge rounds always plan
	SeedFirstIntent      *bool    `json:"seed_first_intent,omitempty"` // issue one seed intent at creation (content = description + goal) so a worker can start right away without waiting for the first planner round; omitted/null = default off, the standard plan-then-execute flow. Pass true explicitly to enable (for CTF tasks often solved in one work, this skips the pre-start planner round).
	CoverageEnabled      *bool    `json:"coverage_enabled,omitempty"`  // asset coverage feature; omitted/null = default on (true). false = disables coverage calculation/display/auto-accumulated scope + hides add_task_scope/list_untested_assets. company links are unaffected.
	// InterceptRules: task-level asset interception/allow rules (entered at creation, stored in task_intercept_rules, never the global table).
	InterceptRules []taskInterceptRuleReq `json:"intercept_rules,omitempty"`
	// Credentials: test accounts declared at creation (#3). An empty password means
	// "agent generates": the agent registers that account and records it back.
	Credentials []taskCredentialReq `json:"credentials,omitempty"`
}

type taskCredentialReq struct {
	Domain   string `json:"domain"`
	Username string `json:"username"`
	Password string `json:"password"`
	Note     string `json:"note"`
}

func (s *Server) createTask(w http.ResponseWriter, r *http.Request) {
	var req createTaskReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if strings.TrimSpace(req.Description) == "" {
		req.Description = "Unnamed task"
	}
	if len(req.LLMProfileIDs) == 0 && req.LLMProfileID != nil {
		req.LLMProfileIDs = []int64{*req.LLMProfileID}
	}
	if err := s.validateTaskProfileIDs(req.LLMProfileIDs); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := goalGateCheck(req.Goal); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.TimeoutSeconds < 0 {
		req.TimeoutSeconds = 0
	}
	if len(req.SourceTaskIDs) > db.MaxTaskSourceCount {
		writeErr(w, 400, fmt.Sprintf("at most %d source tasks may be selected", db.MaxTaskSourceCount))
		return
	}
	sourceIDs := make([]int64, 0, len(req.SourceTaskIDs))
	seenSources := map[int64]bool{}
	for _, raw := range req.SourceTaskIDs {
		id, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
		if err != nil || id <= 0 || seenSources[id] {
			writeErr(w, 400, "invalid or duplicate source task id")
			return
		}
		if _, ok := s.m.Task(strconv.FormatInt(id, 10)); !ok {
			writeErr(w, 400, fmt.Sprintf("source task #%d not found", id))
			return
		}
		seenSources[id] = true
		sourceIDs = append(sourceIDs, id)
	}
	companyIDs, err := db.NormalizeTaskCompanyIDs(req.CompanyIDs)
	if err != nil {
		writeErr(w, 400, fmt.Sprintf("invalid linked companies: at most %d valid companies may be selected", db.MaxTaskCompanyCount))
		return
	}
	req.CompanyIDs = companyIDs
	interceptRules, err := buildTaskInterceptRules(req.InterceptRules)
	if err != nil {
		writeErr(w, 400, "invalid task-level intercept rules: "+err.Error())
		return
	}
	t, err := s.m.CreateTaskWithOptions(req.Description, req.Goal, db.TaskCreateOptions{
		Name: strings.TrimSpace(req.Name), CategoryID: req.CategoryID,
		SourceTaskIDs: sourceIDs, CompanyIDs: req.CompanyIDs, LLMProfileIDs: req.LLMProfileIDs,
		TimeoutSeconds: req.TimeoutSeconds, PlanHeartbeatSeconds: req.PlanHeartbeatSeconds, PlanQuietMode: req.PlanQuietMode,
		CoverageEnabled: req.CoverageEnabled,
		InterceptRules:  interceptRules,
		LLMRotate:       req.LLMRotate,
	})
	if err != nil {
		if errors.Is(err, db.ErrTaskCategoryInvalid) || errors.Is(err, db.ErrTaskCategoryNotFound) {
			writeErr(w, 400, "task category not found or invalid")
			return
		}
		if errors.Is(err, db.ErrTaskCompanyIDsInvalid) || errors.Is(err, db.ErrTaskCompanyNotFound) {
			writeErr(w, 400, "linked company not found or invalid")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	log.Printf("[task] created task #%s «%s» goal: %s", t.ID, req.Description, req.Goal)
	// Task credentials (#3): rows land after the task row commits; a bad entry
	// fails the whole request so the UI never shows a half-configured task.
	if len(req.Credentials) > 0 {
		taskNum, _ := strconv.ParseInt(t.ID, 10, 64)
		for _, c := range req.Credentials {
			if _, err := s.m.PG().UpsertTaskCredential(taskNum, db.TaskCredentialInput{
				Domain: c.Domain, Username: c.Username, Password: c.Password,
				Source: "user", Note: c.Note,
			}); err != nil {
				writeErr(w, 400, "invalid credential for "+c.Domain+": "+err.Error())
				return
			}
		}
	}
	// Shared post-create flow (seed + seed intent + background goal decomposition + engine.Run), reusing the same launchTask as spawn_task.
	// launchTask is async internally and never blocks the UI — goal decomposition visibly proceeds in the background.
	s.launchTask(t, req.Description+" "+req.Goal, req.SeedFirstIntent != nil && *req.SeedFirstIntent)
	writeJSON(w, 201, taskDTO(t, s.resolvedTaskStatus(t)))
}

func (s *Server) validateTaskProfileIDs(ids []int64) error {
	seen := map[int64]bool{}
	for _, id := range ids {
		if id <= 0 || seen[id] {
			return fmt.Errorf("invalid or duplicate LLM profile id")
		}
		seen[id] = true
		if _, _, err := s.loadProfileConfig(id); err != nil {
			return fmt.Errorf("LLM profile #%d not found or not usable (no API key for the key-requiring formats)", id)
		}
	}
	return nil
}

func (s *Server) updateTaskLLMProfiles(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	// Any lifecycle state (including terminal) may edit the chain: after the task ends, main-agent conversations still run on it,
	// and not switching when the model is unavailable would lock interactions of finished tasks too.
	before := t.llmStateSnapshot()
	var req struct {
		LLMProfileIDs      []int64 `json:"llm_profile_ids"`
		ActiveLLMProfileID *int64  `json:"active_llm_profile_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if err := s.validateTaskProfileIDs(req.LLMProfileIDs); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	active := int64(0)
	if req.ActiveLLMProfileID != nil {
		active = *req.ActiveLLMProfileID
	}
	reopened, err := s.m.ReplaceTaskLLMProfiles(t.ID, req.LLMProfileIDs, active)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	// Profile edits affect only subsequent LLM calls. Existing in-flight calls
	// retain their provider. Concurrency reconciliation treats ActiveLLMCalls as a
	// live slot and postpones an unavailable task's pause/queue transition until
	// the call returns; a nudge lets an idle running task resume promptly.
	t.Notify()
	go s.reconcileConcurrency()
	llmState := t.llmStateSnapshot()
	result := map[string]any{
		"id": t.ID, "llm_profile_ids": llmState.ProfileIDs,
		"active_llm_profile_id": llmState.ActiveID,
		"llm_failover_state":    llmState.FailoverState, "reopened_intents": reopened,
	}
	if !sameOptionalID(before.ActiveID, llmState.ActiveID) {
		event := s.emitManualTaskLLMSwitch(t, before.ActiveID, llmState.ActiveID)
		result["switch_event"] = activityDTO(event)
	}
	writeJSON(w, 200, result)
}

var (
	reURL    = regexp.MustCompile(`https?://[^\s'"]+`)
	reIPPort = regexp.MustCompile(`\b((?:\d{1,3}\.){3}\d{1,3})(?::(\d{1,5}))?`)
	reDomain = regexp.MustCompile(`\b((?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,})(?::(\d{1,5}))?`)
)

// parseTarget extracts a target (scheme, host, port) from free text, supporting
// full URLs, IP[:port] and domain[:port]. ok=false when nothing parseable.
func parseTarget(text string) (scheme, host string, port int, ok bool) {
	text = strings.TrimSpace(text)
	if m := reURL.FindString(text); m != "" {
		if u, err := url.Parse(m); err == nil && u.Hostname() != "" {
			scheme = strings.ToLower(u.Scheme)
			host = strings.ToLower(u.Hostname())
			port = portOr(u.Port(), defaultPort(scheme))
			return scheme, host, port, true
		}
	}
	if m := reIPPort.FindStringSubmatch(text); m != nil {
		host = m[1]
		port = portOr(m[2], 80)
		return schemeForPort(port), host, port, true
	}
	if m := reDomain.FindStringSubmatch(text); m != nil {
		host = strings.ToLower(m[1])
		if m[2] == "" {
			return "https", host, 443, true
		}
		port = portOr(m[2], 443)
		return schemeForPort(port), host, port, true
	}
	return "", "", 0, false
}

func portOr(s string, d int) int {
	if n, err := strconv.Atoi(s); err == nil && n > 0 {
		return n
	}
	return d
}
func defaultPort(scheme string) int {
	if scheme == "http" {
		return 80
	}
	return 443
}
func schemeForPort(p int) string {
	if p == 443 || p == 8443 {
		return "https"
	}
	return "http"
}

// llmHost returns the host of the configured LLM endpoint (to keep it out of scope).
func (s *Server) llmHost() string {
	s.cfgMu.Lock()
	base := s.llmCfg.BaseURL
	s.cfgMu.Unlock()
	if base == "" {
		return ""
	}
	if u, err := url.Parse(base); err == nil {
		return strings.ToLower(u.Hostname())
	}
	return ""
}

func (s *Server) seed(t *Task, text string) {
	scheme, host, port, ok := parseTarget(text)
	if !ok {
		log.Printf("[seed] task %s: could not parse a target host/IP from %q; no site created (configure scope manually)", t.ID, text)
		return
	}
	// P0-1 guard: never treat the configured LLM gateway as a target.
	if gw := s.llmHost(); gw != "" && host == gw {
		log.Printf("[seed] task %s: target %q is the LLM gateway; refusing it as a penetration-testing target", t.ID, host)
		return
	}

	u := scheme + "://" + host
	if !(scheme == "https" && port == 443) && !(scheme == "http" && port == 80) {
		u += ":" + strconv.Itoa(port)
	}
	var rootID int64
	if as := s.m.Assets(); as != nil {
		taskID, _ := strconv.ParseInt(t.ID, 10, 64)
		if net.ParseIP(host) != nil {
			rootID, _ = as.UpsertIP(db.UpsertIPReq{IP: host, TaskID: taskID})
		} else if scheme == "https" || scheme == "http" {
			rootID, _ = as.UpsertHTTPService(db.UpsertHTTPServiceReq{URL: u, TaskID: taskID})
		} else {
			rootID, _ = as.UpsertRootDomain(db.UpsertRootDomainReq{Domain: host, TaskID: taskID})
		}
		if rootID > 0 {
			_ = as.SetTaskAssetSource(taskID, rootID, "task", "initialized from the task description or goal", nil)
		}
	}
	// anchor the seeded assets to this task's begin root as lineage/provenance
	// (the asset graph is global and shared; anchoring no longer gates reads).
	if rootID > 0 {
		if begin, _ := t.Store.OriginFactID(); begin > 0 {
			_ = t.Store.Anchor(begin, rootID)
		}
	}
	log.Printf("[seed] task %s: target site %s", t.ID, u)
	// No Notify here: whether the first round fires is decided solely by engine.Run's HasActiveIntent (seed-intent tasks
	// skip the first round). seed runs before Run; a Notify here would buffer into the channel and be consumed when plannerLoop
	// starts, bypassing Run's gate → seed tasks would wrongly fire a first round.
}

// seedFirstIntent writes ONE open intent (summary = description + goal) into the task's
// frontier at creation, so a worker can claim and run it immediately without first
// waiting a planner round. Mirrors a planner top-level intent: it links from the
// origin fact (RelDerivedFrom) so it still traces back to a fact node. Best-effort —
// a failure just falls back to the normal planner-driven flow.
func (s *Server) seedFirstIntent(t *Task) {
	summary := fmt.Sprintf("Complete the task goal: %s (task: %s)", t.Goal, t.Description)
	id, err := t.Store.AddIntent(map[string]any{"summary": summary}, 8, nil, "seed")
	if err != nil {
		log.Printf("[seed] task %s: failed to issue seed intent: %v", t.ID, err)
		return
	}
	if origin, _ := t.Store.OriginFactID(); origin > 0 {
		_ = t.Store.Link(origin, db.RelDerivedFrom, id)
	}
	log.Printf("[seed] task %s: seed intent #%d issued", t.ID, id)
}

func (s *Server) getTask(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	dto := taskDTO(t, s.resolvedTaskStatus(t))
	metrics, err := s.m.PG().TaskListMetricsAll()
	if err != nil {
		log.Printf("[tasks] detail metrics query failed for %s — metrics zeroed: %v", t.ID, err)
	}
	s.applyTaskMetrics(&dto, t, metrics[t.ExpID])
	archiveBlockers, _ := s.m.PG().TaskArchiveBlockers()
	applyTaskArchiveBlocker(&dto, archiveBlockers)
	writeJSON(w, 200, dto)
}

// taskCoverage returns a task's rough asset test coverage (denominator/tested/backlog).
func (s *Server) taskCoverage(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	as := s.m.Assets()
	if as == nil {
		writeErr(w, 503, "asset store not enabled")
		return
	}
	// Asset coverage off → short-circuits {enabled:false}; the frontend hides the coverage card/progress accordingly.
	if !t.CoverageEnabled {
		writeJSON(w, 200, &db.Coverage{Enabled: false, ByType: []db.CoverageByType{}})
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	cov, err := as.TaskCoverageWithSources(taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	cov.Enabled = true
	ans := coverageAnswer{Coverage: cov}
	if ans.Ledger, err = s.taskCoverageLedger(t); err != nil {
		log.Printf("[coverage] ledger of task %s unavailable: %v", t.ID, err)
		ans.LedgerError = "coverage ledger unavailable"
	}
	writeJSON(w, 200, ans)
}

// taskCoverageGraph returns the force-directed asset coverage graph for a task:
// all in-scope assets (of every type) + the connecting root-domain/company nodes, each carrying tested/in_scope.
func (s *Server) taskCoverageGraph(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	as := s.m.Assets()
	if as == nil {
		writeErr(w, 503, "asset store not enabled")
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	g, err := as.BuildCoverageGraph(taskID, t.ExpID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, g)
}

// taskAssetRefs returns the intents / facts / findings in this task anchored to a
// given asset id — powers the coverage-graph node drawer's "linked intents / linked facts".
func (s *Server) taskAssetRefs(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	assetID, _ := strconv.ParseInt(r.URL.Query().Get("asset_id"), 10, 64)
	if assetID <= 0 {
		writeErr(w, 400, "asset_id required")
		return
	}
	refs, err := t.Store.AssetRefsWithSources(assetID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	intents := []CoverageAssetRefDTO{}
	facts := []CoverageAssetRefDTO{}
	findings := []CoverageAssetRefDTO{}
	for _, ref := range refs {
		dto := coverageAssetRefDTO(ref)
		switch ref.Kind {
		case "intent":
			intents = append(intents, dto)
		case "fact":
			facts = append(facts, dto)
		case "finding":
			findings = append(findings, dto)
		}
	}
	writeJSON(w, 200, map[string]any{"intents": intents, "facts": facts, "findings": findings})
}

// taskScopeList returns a task's scope rows (coverage denominator sources).
func (s *Server) taskScopeList(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	as := s.m.Assets()
	if as == nil {
		writeErr(w, 503, "asset store not enabled")
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	rows, err := as.ListTaskScopeWithSources(taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"scope": rows})
}

func (s *Server) taskScopeAdd(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	as := s.m.Assets()
	if as == nil {
		writeErr(w, 503, "asset store not enabled")
		return
	}
	var body struct {
		Kind   string `json:"kind"`
		Value  string `json:"value"`
		Reason string `json:"reason"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	ts, err := as.AddAgentScope(taskID, body.Kind, body.Value, body.Reason, "manual")
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, ts)
}

func (s *Server) taskScopeDelete(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	as := s.m.Assets()
	if as == nil {
		writeErr(w, 503, "asset store not enabled")
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	scopeID, err := strconv.ParseInt(r.PathValue("sid"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid scope id")
		return
	}
	deleted, err := as.DeleteTaskScope(taskID, scopeID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !deleted {
		writeErr(w, 404, "scope row not found")
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) frontier(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeJSON(w, 200, []any{})
		return
	}
	fr, _ := t.Store.Frontier(atoiDefault(r.URL.Query().Get("limit"), 100))
	writeJSON(w, 200, taskNodeDTOs(fr))
}

func (s *Server) findings(w http.ResponseWriter, r *http.Request) {
	// No task param → the global "Findings" page: read from the standalone findings table (findings survive task deletion).
	// With a task param → that task only (task overview/Findings tab), read from exploration_nodes (nodes live as long as the task does).
	q := r.URL.Query()
	taskParam := q.Get("task")
	if taskParam == "" {
		// With page/limit → server-side pagination {items,total,...}; without → a bare array (for dashboard aggregation,
		// same compat policy as the intents endpoint). Filtering/sorting is pushed down to SQL uniformly.
		if q.Get("page") == "" && q.Get("limit") == "" {
			fs, _ := s.m.pg.ListFindings(500)
			assets := s.resolveFindingAssets(fs)
			out := make([]FindingDTO, 0, len(fs))
			for _, f := range fs {
				out = append(out, findingFromDB(f, assets))
			}
			writeJSON(w, 200, out)
			return
		}
		page := findingPaginationParam(q.Get("page"), 1, 0)
		limit := findingPaginationParam(q.Get("limit"), 20, 200)
		fs, total, err := s.m.pg.ListFindingsPage(findingFilterFromRequest(r), page, limit)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		assets := s.resolveFindingAssets(fs)
		out := make([]FindingDTO, 0, len(fs))
		for _, f := range fs {
			out = append(out, findingFromDB(f, assets))
		}
		s.attachDetectionSummaries(r.Context(), out)
		writeJSON(w, 200, map[string]any{"items": out, "total": total, "page": page, "page_size": limit})
		return
	}
	paged := q.Get("paged") == "1"
	t := s.m.ResolveTask(taskParam)
	if t == nil {
		if paged {
			writeJSON(w, 200, taskFindingsPage{Items: []FindingDTO{}})
			return
		}
		writeJSON(w, 200, []any{})
		return
	}
	limit := taskNodelessPageMax
	var after *db.NodelessFindingsCursor
	if paged {
		limit = findingPaginationParam(q.Get("limit"), taskNodelessPageMax, taskNodelessPageMax)
		if c := q.Get("cursor"); c != "" {
			cur, err := db.ParseNodelessFindingsCursor(c)
			if err != nil {
				writeErr(w, 400, err.Error())
				return
			}
			after = &cur
		}
	}
	tid, _ := strconv.ParseInt(t.ID, 10, 64)
	sources, err := t.Store.DirectSourceStores()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if after != nil {
		// A continuation lists the next rows without a node only; the node findings came with the first page.
		page, err := s.taskNodelessPage(r.Context(), tid, sources, after, limit)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		s.attachDetectionSummaries(r.Context(), page.Items)
		writeJSON(w, 200, page)
		return
	}
	f, err := t.Store.ListByKind(db.KindFinding, 200)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	nodesLimited := len(f) >= 200
	meta, err := s.m.pg.FindingMetaByNodeID(tid)
	if err != nil {
		log.Printf("[findings] task=%s meta: %v", t.ID, err)
	}
	var aidSet []int64
	for _, m := range meta {
		aidSet = append(aidSet, m.AssetIDs...)
	}
	assets := s.resolveAssetIDs(aidSet)
	out := findingDTOsForTask(t, f, meta, assets)

	// Related-task findings are a live, read-only view. Provenance metadata lets
	// the task UI suppress mutation affordances while retaining stable ids.
	for _, source := range sources {
		nodes, listErr := source.Store.ListByKind(db.KindFinding, 200)
		if listErr != nil {
			writeErr(w, 500, listErr.Error())
			return
		}
		nodesLimited = nodesLimited || len(nodes) >= 200
		for _, node := range nodes {
			node.SourceTaskID = source.Task.TaskID
			node.Inherited = true
		}
		sourceMeta, metaErr := s.m.pg.FindingMetaByNodeID(source.Task.TaskID)
		if metaErr != nil {
			log.Printf("[findings] source_task=%d meta: %v", source.Task.TaskID, metaErr)
		}
		var sourceAssetIDs []int64
		for _, item := range sourceMeta {
			sourceAssetIDs = append(sourceAssetIDs, item.AssetIDs...)
		}
		out = append(out, findingDTOsForOwner(
			i64s(source.Task.TaskID),
			source.Task.Description,
			nodes,
			sourceMeta,
			s.resolveAssetIDs(sourceAssetIDs),
		)...)
	}
	// Findings without a node (ASM runs, #772), the task's own and its sources', one bounded page newest first.
	page, err := s.taskNodelessPage(r.Context(), tid, sources, nil, limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	out = append(out, page.Items...)
	s.attachDetectionSummaries(r.Context(), out)
	if !paged {
		// The bare array keeps its shape for existing clients; a cut is said in a header, never silently.
		var cut []string
		if nodesLimited {
			cut = append(cut, "nodes")
		}
		if page.NextCursor != "" {
			cut = append(cut, "nodeless")
		}
		if len(cut) > 0 {
			w.Header().Set("X-Artex-Findings-Limited", strings.Join(cut, ","))
		}
		writeJSON(w, 200, out)
		return
	}
	page.Items = out
	page.NodesLimited = nodesLimited
	writeJSON(w, 200, page)
}

// taskNodelessPageMax is the most findings without a node one page of the task view carries.
const taskNodelessPageMax = 200

// taskFindingsPage is the task view's paged response (GET /api/exploration/findings?task=<id>&paged=1). The first
// page holds the node findings (the task's and its sources', each list capped at 200 as before; NodesLimited says a cap
// was reached) and the first page of the findings without a node; NextCursor continues the latter (&cursor=), and a
// continuation holds those only. The totals count the findings without a node, so a client can say how many are shown.
type taskFindingsPage struct {
	Items            []FindingDTO `json:"items"`
	NextCursor       string       `json:"next_cursor,omitempty"`
	NodelessTotal    int          `json:"nodeless_total"`
	OwnNodelessTotal int          `json:"own_nodeless_total"`
	NodesLimited     bool         `json:"nodes_limited"`
	// NodelessVersion changes whenever the findings without a node of the task and its sources, or that set of tasks,
	// change (db.TaskFindingsWithoutNode). Pages loaded under another version are not current: a client drops
	// them and continues from the first page's cursor.
	NodelessVersion string `json:"nodeless_version"`
}

// taskNodelessPage lists one page of the findings without a graph node (ASM runs) of the task and its direct sources,
// which the node-based part of the task view cannot see (#772), and counts them. In the task view ID is a node id, so
// these get "f<finding id>" to keep the two from colliding; FindingID is the real id, as everywhere else. A source's
// rows are inherited and read-only.
func (s *Server) taskNodelessPage(ctx context.Context, taskID int64, sources []db.DirectSourceStore, after *db.NodelessFindingsCursor, limit int) (taskFindingsPage, error) {
	ids := []int64{taskID}
	for _, source := range sources {
		ids = append(ids, source.Task.TaskID)
	}
	res, err := s.m.pg.TaskFindingsWithoutNode(ctx, ids, after, limit)
	if err != nil {
		return taskFindingsPage{}, err
	}
	fs := res.Findings
	page := taskFindingsPage{Items: make([]FindingDTO, 0, len(fs)), OwnNodelessTotal: res.Counts[taskID], NodelessVersion: res.Version}
	for _, n := range res.Counts {
		page.NodelessTotal += n
	}
	if res.Next != nil {
		page.NextCursor = res.Next.String()
	}
	assets := s.resolveFindingAssets(fs)
	for _, f := range fs {
		d := findingFromDB(f, assets)
		d.ID = "f" + d.FindingID
		if f.TaskID != nil && *f.TaskID != taskID {
			d.SourceTaskID = i64s(*f.TaskID)
			d.Inherited = true
		}
		page.Items = append(page.Items, d)
	}
	return page, nil
}

// normFilter maps the frontend's "all" sentinel (and empty) to "" so the DB layer
// treats it as no filter.
func normFilter(v string) string {
	if v == "all" {
		return ""
	}
	return v
}

// resolveFindingAssets loads every asset anchored by the given findings, keyed by
// id, so each finding DTO can render its assets' labels.
func (s *Server) resolveFindingAssets(fs []*db.DBFinding) map[int64]*db.Asset {
	var ids []int64
	for _, f := range fs {
		ids = append(ids, f.AssetIDs...)
	}
	return s.resolveAssetIDs(ids)
}

// resolveAssetIDs de-dupes ids and loads their asset rows into an id→asset map.
func (s *Server) resolveAssetIDs(ids []int64) map[int64]*db.Asset {
	assets := map[int64]*db.Asset{}
	seen := map[int64]bool{}
	var uniq []int64
	for _, id := range ids {
		if id > 0 && !seen[id] {
			seen[id] = true
			uniq = append(uniq, id)
		}
	}
	if len(uniq) == 0 {
		return assets
	}
	list, err := s.m.pg.Assets().GetByIDs(uniq)
	if err != nil {
		log.Printf("[findings] resolve assets: %v", err)
	}
	for _, a := range list {
		assets[a.ID] = a
	}
	return assets
}

// findingStats serves the whole-table aggregates (stat cards + vuln-class filter)
// for the paginated Findings page.
func (s *Server) findingStats(w http.ResponseWriter, r *http.Request) {
	st, err := s.m.pg.FindingStats()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, st)
}

// getFinding returns one finding by its standalone-table id (DTO finding_id),
// with anchored assets resolved for display.
func (s *Server) getFinding(w http.ResponseWriter, r *http.Request) {
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	assets := s.resolveAssetIDs(f.AssetIDs)
	dto := findingFromDB(f, assets)
	if contextTaskID := strings.TrimSpace(r.URL.Query().Get("context_task")); contextTaskID != "" {
		contextTask := s.m.ResolveTask(contextTaskID)
		if contextTask == nil {
			writeErr(w, 404, "context task not found")
			return
		}
		sourceTaskID, inherited, allowed := findingProvenanceInTask(contextTask, f.TaskID)
		if !allowed {
			writeErr(w, 404, "finding not available in task context")
			return
		}
		dto.SourceTaskID = sourceTaskID
		dto.Inherited = inherited
	}
	s.attachDetectionSummary(r.Context(), &dto)
	writeJSON(w, 200, dto)
}

// findingsExport exports the Findings page's vulnerabilities.
//
//	scope   = filtered (keep the page filters) | all (everything) | selected (checked ids)
//	format  = md-single (one combined .md) | md-zip (one .md per vulnerability, zipped)
//	          | csv | json
//	ids     = comma-separated finding ids (required when scope=selected)
//	Filter params severity/status/vulnclass/task_id/q/sort match the list endpoint (used when scope=filtered).
func (s *Server) findingsExport(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	scope := q.Get("scope")
	format := q.Get("format")

	var ids []int64
	var filter db.FindingFilter
	switch scope {
	case "selected":
		for _, part := range strings.Split(q.Get("ids"), ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			id, err := strconv.ParseInt(part, 10, 64)
			if err != nil || id <= 0 {
				writeErr(w, 400, "bad finding id: "+part)
				return
			}
			ids = append(ids, id)
		}
		if len(ids) == 0 {
			writeErr(w, 400, "no findings selected")
			return
		}
	case "all":
		// empty filter = no conditions added.
	case "filtered", "":
		filter = findingFilterFromRequest(r)
	default:
		writeErr(w, 400, "bad scope: "+scope)
		return
	}

	fs, err := s.m.pg.ListFindingsForExport(filter, ids)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	// Detections are part of the exports only while the feature is on (issue 93); with it off no query is made
	// and every export is what it was before.
	detections, err := s.exportDetections(r.Context(), fs)
	if err != nil {
		writeErr(w, 500, "detections could not be loaded for the export")
		return
	}

	stage, err := os.MkdirTemp("", "artex-finding-export-")
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer os.RemoveAll(stage)
	if err = s.evidenceStore().StageFindingsExport(r.Context(), fs, stage, format == "md-zip"); err != nil {
		evidenceError(w, err)
		return
	}
	now := time.Now()
	stamp := now.Format("20060102-150405")
	setDownload := func(contentType, filename string) {
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	}

	switch format {
	case "md-single":
		setDownload("text/markdown; charset=utf-8", "findings-"+stamp+".md")
		_, _ = w.Write([]byte(report.FindingsMarkdown(fs, now, detections.options()...)))
	case "md-zip":
		path := filepath.Join(stage, "findings.zip")
		if err := buildFindingsEvidenceZip(path, fs, stage, now, detections.options()...); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		file, err := os.Open(path)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		defer file.Close()
		setDownload("application/zip", "findings-"+stamp+".zip")
		http.ServeContent(w, r, "findings.zip", now, file)
	case "csv":
		data, err := report.FindingsCSV(fs, detections.options()...)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		setDownload("text/csv; charset=utf-8", "findings-"+stamp+".csv")
		_, _ = w.Write(data)
	case "json":
		assets := s.resolveFindingAssets(fs)
		out := make([]FindingDTO, 0, len(fs))
		for _, f := range fs {
			for i := range f.TrafficBindings {
				f.TrafficBindings[i].Snapshot.ReqHead = ""
				f.TrafficBindings[i].Snapshot.RespHead = ""
			}
			dto := findingFromDB(f, assets)
			dto.Detections = detections.byFinding[f.ID]
			out = append(out, dto)
		}
		setDownload("application/json; charset=utf-8", "findings-"+stamp+".json")
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(out)
	default:
		writeErr(w, 400, "bad format: "+format)
	}
}

func findingProvenanceInTask(contextTask *Task, findingTaskID *int64) (sourceTaskID string, inherited, allowed bool) {
	if contextTask == nil || findingTaskID == nil {
		return "", false, false
	}
	contextID, err := strconv.ParseInt(contextTask.ID, 10, 64)
	if err != nil {
		return "", false, false
	}
	if *findingTaskID == contextID {
		return "", false, true
	}
	for _, sourceID := range contextTask.lifecycleSnapshot().SourceTaskIDs {
		if sourceID == *findingTaskID {
			return i64s(sourceID), true, true
		}
	}
	return "", false, false
}

// findingLineage returns the exploration sub-DAG from the task root to this
// finding's node — the finding node + all its ancestors + edges among them — so
// the detail page can show "how this finding was reached". Empty {nodes,edges}
// when the finding has no node/task (e.g. the originating task was deleted).
func (s *Server) findingLineage(w http.ResponseWriter, r *http.Request) {
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	empty := map[string]any{"nodes": []any{}, "edges": []any{}}
	if f.NodeID == nil || f.TaskID == nil {
		writeJSON(w, 200, empty)
		return
	}
	t := s.m.ResolveTask(i64s(*f.TaskID))
	if t == nil {
		writeJSON(w, 200, empty)
		return
	}
	nodes, edges, err := t.Store.FindingLineage(*f.NodeID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"nodes": taskNodeDTOs(nodes), "edges": edgeDTOs(edges)})
}

// patchFinding partially updates a finding: any subset of {status, severity, name,
// vulnclass, ticket_id}. The id is the standalone findings-table id (DTO finding_id).
// Severity edits are mirrored onto the originating exploration node so the per-task
// view stays in sync; the ticket id is operator metadata and is deliberately not
// (agents read the node payload). Returns the updated finding DTO.
func (s *Server) patchFinding(w http.ResponseWriter, r *http.Request) {
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	var body struct {
		Status    *string `json:"status"`
		Severity  *string `json:"severity"`
		Name      *string `json:"name"`
		VulnClass *string `json:"vulnclass"`
		TicketID  *string `json:"ticket_id"`
		// Assignee is tri-state (absent / null / id), see optionalAssignee. A smuggled assignee_username or role is ignored.
		Assignee optionalAssignee `json:"assignee_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if body.Status == nil && body.Severity == nil && body.Name == nil && body.VulnClass == nil && body.TicketID == nil && !body.Assignee.Set {
		writeErr(w, 400, "nothing to update: provide status/severity/name/vulnclass/ticket_id/assignee_id")
		return
	}
	// Validated before any write so a bad ticket id cannot leave a half-applied request.
	// The message is fixed: it must not echo the value.
	var ticketID string
	if body.TicketID != nil {
		var ok bool
		if ticketID, ok = db.NormalizeFindingTicketID(*body.TicketID); !ok {
			writeErr(w, 400, "invalid ticket_id: must be one line of text, at most 128 characters")
			return
		}
	}
	if body.Status != nil && !db.ValidFindingStatus(*body.Status) {
		writeErr(w, 400, "bad status: "+*body.Status)
		return
	}
	if body.Severity != nil && !db.ValidSeverity(*body.Severity) {
		writeErr(w, 400, "bad severity: "+*body.Severity)
		return
	}
	// The assignee goes first, after every field that can be refused by value has been checked: a refused assignee
	// (inactive account, inherited finding, no such finding) must leave status and the rest untouched.
	if body.Assignee.Set && !s.applyAssigneePatch(w, r, id, body.Assignee) {
		return
	}
	if body.Status != nil {
		// Use the notifying variant: the status update and the "status-change push event" land in the same transaction,
		// avoiding a window where the status changed but the push event was lost. Event-registration failure does not affect the status update,
		// so it is only logged, not reported to the caller.
		from, found, notified, err := s.m.pg.SetFindingStatusWithNotify(r.Context(), id, *body.Status)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if !found {
			writeErr(w, 404, "finding not found")
			return
		}
		if !notified && from != *body.Status {
			log.Printf("[notify] status-change event not registered finding=%d %s→%s (status was updated)", id, from, *body.Status)
		}
	}
	if body.Severity != nil {
		if !db.ValidSeverity(*body.Severity) {
			writeErr(w, 400, "bad severity: "+*body.Severity)
			return
		}
		n, err := s.m.pg.SetFindingSeverity(id, *body.Severity)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if n == 0 {
			writeErr(w, 404, "finding not found")
			return
		}
	}
	if body.Name != nil {
		n, err := s.m.pg.SetFindingName(id, strings.TrimSpace(*body.Name))
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if n == 0 {
			writeErr(w, 404, "finding not found")
			return
		}
	}
	if body.VulnClass != nil {
		n, err := s.m.pg.SetFindingVulnClass(id, strings.TrimSpace(*body.VulnClass))
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if n == 0 {
			writeErr(w, 404, "finding not found")
			return
		}
	}
	if body.TicketID != nil {
		n, err := s.m.pg.SetFindingTicketID(id, ticketID)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if n == 0 {
			writeErr(w, 404, "finding not found")
			return
		}
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	dto := findingFromDB(f, s.resolveAssetIDs(f.AssetIDs))
	s.attachDetectionSummary(r.Context(), &dto)
	writeJSON(w, 200, dto)
}

// deleteFinding removes a finding (findings row + originating exploration node).
// id is the standalone findings-table id (DTO finding_id).
func (s *Server) deleteFinding(w http.ResponseWriter, r *http.Request) {
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	n, err := s.m.pg.DeleteFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if n == 0 {
		writeErr(w, 404, "finding not found")
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": true, "id": id})
}

func (s *Server) intents(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		// Back-compat: bare list shape when the task can't be resolved.
		writeJSON(w, 200, []any{})
		return
	}
	q := r.URL.Query()
	limit := min(atoiDefault(q.Get("limit"), 300), 500)
	// No paging params → preserve the legacy bare-array response so existing callers
	// (and the poll) keep working unchanged.
	if q.Get("before") == "" && q.Get("page") == "" {
		in, err := t.Store.ListByKind(db.KindIntent, limit)
		if err != nil {
			log.Printf("[intents] task=%s limit=%d: %v", t.ID, limit, err)
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, taskNodeDTOs(in))
		return
	}
	// Paged form: ?before=<id> (or ?page as a marker) → {items, has_more} so the
	// worker session list can reach past the old fixed 300 boundary on scroll. It
	// also includes immutable intent results from directly related tasks; those
	// rows never participate in this task's frontier or claim path.
	before := int64(atoiDefault(q.Get("before"), 0))
	in, hasMore, err := taskIntentHistoryPage(t.Store, before, limit, false, 0)
	if err != nil {
		log.Printf("[intents] task=%s before=%d limit=%d: %v", t.ID, before, limit, err)
		writeErr(w, 500, err.Error())
		return
	}
	sources, err := t.Store.DirectSourceStores()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	for _, source := range sources {
		items, sourceMore, sourceErr := taskIntentHistoryPage(source.Store, before, limit, true, source.Task.TaskID)
		if sourceErr != nil {
			writeErr(w, 500, sourceErr.Error())
			return
		}
		in = append(in, items...)
		hasMore = hasMore || sourceMore
	}
	sort.Slice(in, func(i, j int) bool { return in[i].ID > in[j].ID })
	if len(in) > limit {
		in = in[:limit]
		hasMore = true
	}
	writeJSON(w, 200, map[string]any{"items": taskNodeDTOs(in), "has_more": hasMore})
}

func inheritedIntentResult(state string) bool {
	switch state {
	case "done", "blocked", "exhausted", "stopped":
		return true
	default:
		return false
	}
}

// inheritedGraphSnapshot exposes immutable source-task history without leaking
// work that is still open or running. Edges are filtered with the nodes so the
// response cannot contain dangling ids that reveal hidden live intent topology.
func inheritedGraphSnapshot(nodes []*db.Node, edges []db.Edge, sourceTaskID int64) ([]*db.Node, []db.Edge) {
	visible := make(map[int64]struct{}, len(nodes))
	filteredNodes := make([]*db.Node, 0, len(nodes))
	for _, node := range nodes {
		if node == nil || (node.Kind == db.KindIntent && !inheritedIntentResult(node.State)) {
			continue
		}
		node.SourceTaskID = sourceTaskID
		node.Inherited = true
		visible[node.ID] = struct{}{}
		filteredNodes = append(filteredNodes, node)
	}
	filteredEdges := make([]db.Edge, 0, len(edges))
	for _, edge := range edges {
		if _, ok := visible[edge.From]; !ok {
			continue
		}
		if _, ok := visible[edge.To]; !ok {
			continue
		}
		filteredEdges = append(filteredEdges, edge)
	}
	return filteredNodes, filteredEdges
}

// taskIntentHistoryPage returns one newest-first page for an exploration.
// A source may have many open/running intents, so keep paging until enough
// historical results are collected instead of leaking its frontier into the UI.
func taskIntentHistoryPage(store *db.ExplorationStore, before int64, limit int, inherited bool, sourceTaskID int64) ([]*db.Node, bool, error) {
	if !inherited {
		return store.ListByKindPage(db.KindIntent, before, limit)
	}
	batch := max(limit, 300)
	cursor := before
	out := make([]*db.Node, 0, limit+1)
	for {
		page, more, err := store.ListByKindPage(db.KindIntent, cursor, batch)
		if err != nil {
			return nil, false, err
		}
		for _, node := range page {
			if !inheritedIntentResult(node.State) {
				continue
			}
			node.SourceTaskID = sourceTaskID
			node.Inherited = true
			out = append(out, node)
			if len(out) > limit {
				return out[:limit], true, nil
			}
		}
		if !more || len(page) == 0 {
			return out, false, nil
		}
		cursor = page[len(page)-1].ID
	}
}

// explorationGraph returns the whole exploration chain (task graph) as nodes+edges.
func (s *Server) explorationGraph(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeJSON(w, 200, map[string]any{"nodes": []any{}, "edges": []any{}})
		return
	}
	nodes, err := t.Store.Nodes(2000)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	edges, err := t.Store.Edges(5000)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	sources, err := t.Store.DirectSourceStores()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	for _, source := range sources {
		sourceNodes, nodeErr := source.Store.Nodes(2000)
		if nodeErr != nil {
			writeErr(w, 500, nodeErr.Error())
			return
		}
		sourceEdges, edgeErr := source.Store.Edges(5000)
		if edgeErr != nil {
			writeErr(w, 500, edgeErr.Error())
			return
		}
		sourceNodes, sourceEdges = inheritedGraphSnapshot(sourceNodes, sourceEdges, source.Task.TaskID)
		nodes = append(nodes, sourceNodes...)
		edges = append(edges, sourceEdges...)
	}
	writeJSON(w, 200, map[string]any{"nodes": taskNodeDTOs(nodes), "edges": edgeDTOs(edges)})
}

// explorationNodes serves the broadcast board: this task's own exploration nodes as a
// paged time series (newest first unless ?order=asc), filterable by kind/state
// and a payload substring. Inherited nodes are deliberately out of scope — the
// board reports what this task is doing right now, and paging across the source
// tasks' stores would make the cursor meaningless.
// Response also carries the edges touching the page plus the neighbour nodes
// they point at, so each row can state where it came from and what it produced.
func (s *Server) explorationNodes(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	page := atoiDefault(q.Get("page"), 1)
	size := atoiDefault(q.Get("size"), 20)
	t := s.m.ResolveTask(q.Get("task"))
	if t == nil {
		writeJSON(w, 200, map[string]any{
			"items": []any{}, "total": 0, "page": page, "size": size,
			"edges": []any{}, "refs": map[string]any{},
		})
		return
	}
	filter := db.NodeFilter{
		Kinds:  csvValues(q.Get("kind")),
		States: csvValues(q.Get("state")),
		Query:  q.Get("q"),
		Asc:    q.Get("order") == "asc",
	}
	nodes, total, err := t.Store.NodesPage(filter, page, size)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	ids := make([]int64, 0, len(nodes))
	onPage := make(map[int64]bool, len(nodes))
	for _, n := range nodes {
		ids = append(ids, n.ID)
		onPage[n.ID] = true
	}
	edges, err := t.Store.EdgesTouching(ids)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	neighbourSet := map[int64]bool{}
	for _, e := range edges {
		if !onPage[e.From] {
			neighbourSet[e.From] = true
		}
		if !onPage[e.To] {
			neighbourSet[e.To] = true
		}
	}
	neighbourIDs := make([]int64, 0, len(neighbourSet))
	for id := range neighbourSet {
		neighbourIDs = append(neighbourIDs, id)
	}
	neighbours, err := t.Store.NodesByIDs(neighbourIDs)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	refs := make(map[string]TaskNodeDTO, len(neighbours))
	for _, n := range neighbours {
		refs[i64s(n.ID)] = taskNodeDTO(n)
	}
	writeJSON(w, 200, map[string]any{
		"items":  taskNodeDTOs(nodes),
		"total":  total,
		"page":   page,
		"size":   size,
		"edges":  edgeDTOs(edges),
		"refs":   refs,
		"assets": s.nodeAnchoredAssets(t, append(ids, neighbourIDs...)),
	})
}

// nodeAnchoredAssets resolves the exploration_anchors of the given nodes into
// display-ready asset labels, keyed by node id. Anchors are provenance decoration
// for the broadcast board — a failure here must not cost the caller its page, so errors are
// logged and degrade to "no assets".
func (s *Server) nodeAnchoredAssets(t *Task, nodeIDs []int64) map[string][]FindingAssetDTO {
	out := map[string][]FindingAssetDTO{}
	anchors, err := t.Store.NodeAssets(nodeIDs)
	if err != nil {
		log.Printf("[broadcast] node assets: %v", err)
		return out
	}
	var flat []int64
	for _, ids := range anchors {
		flat = append(flat, ids...)
	}
	assets := s.resolveAssetIDs(flat)
	for nodeID, ids := range anchors {
		if dtos := findingAssetDTOs(ids, assets); len(dtos) > 0 {
			out[i64s(nodeID)] = dtos
		}
	}
	return out
}

// csvValues splits a comma-separated query parameter, dropping empty entries.
func csvValues(s string) []string {
	out := []string{}
	for _, part := range strings.Split(s, ",") {
		if v := strings.TrimSpace(part); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// activity returns the worker execution step log (incremental via ?since=seq).
func (s *Server) activity(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeJSON(w, 200, map[string]any{"items": []any{}, "cursor": 0})
		return
	}
	since := int64(atoiDefault(r.URL.Query().Get("since"), 0))
	limit := atoiDefault(r.URL.Query().Get("limit"), 300)
	var intentPtr *int64
	if iv := r.URL.Query().Get("intent"); iv != "" {
		if n, err := strconv.ParseInt(iv, 10, 64); err == nil {
			intentPtr = &n
		}
	}
	var (
		items  []db.Activity
		cursor int64
		err    error
	)
	if intentPtr != nil {
		items, cursor, err = t.Store.ActivityListWithSources(*intentPtr, since, limit)
	} else {
		items, cursor, err = t.Store.ActivityList(nil, since, limit)
	}
	if err != nil {
		log.Printf("[activity] task=%s since=%d limit=%d intent=%v: %v", t.ID, since, limit, intentPtr, err)
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"items": activityDTOs(items), "cursor": cursor})
}

// parseActivitySession maps a stable session key (main | plan | intent:<ID>) to a
// DB session filter. Goal Agent + Planner both live under worker="planner" (the
// single Plan session); a Worker session is one intent, keyed by its node id.
func parseActivitySession(sess string) (db.ActivitySessionFilter, bool) {
	switch {
	case sess == "" || sess == "main":
		// bare "main" = the current segment; caller resolves MainSeg via the store.
		return db.ActivitySessionFilter{Main: true}, true
	case strings.HasPrefix(sess, "main:"):
		seg, err := strconv.Atoi(strings.TrimPrefix(sess, "main:"))
		if err != nil || seg < 0 {
			return db.ActivitySessionFilter{}, false
		}
		return db.ActivitySessionFilter{Main: true, MainSeg: &seg}, true
	case sess == "plan":
		return db.ActivitySessionFilter{Worker: "planner"}, true
	case strings.HasPrefix(sess, "intent:"):
		id, err := strconv.ParseInt(strings.TrimPrefix(sess, "intent:"), 10, 64)
		if err != nil {
			return db.ActivitySessionFilter{}, false
		}
		return db.ActivitySessionFilter{NodeID: &id}, true
	}
	return db.ActivitySessionFilter{}, false
}

// activitySessionStore resolves a worker session against the current task and
// its direct sources. Planner/main always stay local; inherited intent sessions
// are immutable history and use the source exploration only for reads.
func activitySessionStore(t *Task, filter db.ActivitySessionFilter) (*db.ExplorationStore, int64, error) {
	if filter.NodeID == nil {
		return t.Store, 0, nil
	}
	node, err := t.Store.GetNodeWithSources(*filter.NodeID)
	if err != nil {
		return nil, 0, err
	}
	if node == nil || node.Kind != db.KindIntent {
		return nil, 0, nil
	}
	if !node.Inherited {
		return t.Store, 0, nil
	}
	if !inheritedIntentResult(node.State) {
		return nil, 0, nil
	}
	sources, err := t.Store.DirectSourceStores()
	if err != nil {
		return nil, 0, err
	}
	for _, source := range sources {
		if source.Task.TaskID == node.SourceTaskID {
			return source.Store, source.Task.TaskID, nil
		}
	}
	return nil, 0, nil
}

// activityHistory serves one reverse-paginated page of a session's activity history.
// The latest page (no ?before) opens a session; ?before=<id> pulls the older page on
// scroll-up. snapshot_cursor is the TASK-level max id at query time — the client uses
// it to open the single task SSE at since=snapshot_cursor so history (id<=cursor) and
// the live tail (id>cursor) meet with no gap and no overlap.
func (s *Server) activityHistory(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	q := r.URL.Query()
	sess := q.Get("session")
	filter, ok := parseActivitySession(sess)
	if !ok {
		writeErr(w, 400, "bad session")
		return
	}
	if filter.Main && filter.MainSeg == nil { // bare "main" → the current segment
		seg, err := t.Store.CurrentMainSeg()
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		filter.MainSeg = &seg
	}
	before := int64(atoiDefault(q.Get("before"), 0))
	limit := min(atoiDefault(q.Get("limit"), 200), 500) // cap so one request can't pull an unbounded slice
	store, sourceTaskID, err := activitySessionStore(t, filter)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if store == nil {
		writeErr(w, 404, "session not found")
		return
	}
	// The browser tails only this task's broadcaster. Keep the SSE join cursor
	// local even when the opened worker transcript comes from a related task.
	snapshot, err := t.Store.ActivityMaxID()
	if err != nil {
		log.Printf("[activity/history] task=%s session=%s snapshot: %v", t.ID, sess, err)
		writeErr(w, 500, err.Error())
		return
	}
	var items []db.Activity
	var hasMore bool
	if sourceTaskID > 0 {
		// Source sessions are readable only while the intent remains terminal. The
		// DB query also removes model reasoning/accounting rows from inherited data.
		items, hasMore, err = store.ActivityPageForTerminalIntent(*filter.NodeID, before, limit)
	} else {
		items, hasMore, err = store.ActivityPage(filter, before, limit)
	}
	if err != nil {
		log.Printf("[activity/history] task=%s session=%s before=%d limit=%d: %v", t.ID, sess, before, limit, err)
		writeErr(w, 500, err.Error())
		return
	}
	if sourceTaskID > 0 {
		for i := range items {
			items[i].SourceTaskID = sourceTaskID
			items[i].Inherited = true
		}
	}
	earliest := before
	if len(items) > 0 {
		earliest = items[0].ID
	}
	writeJSON(w, 200, map[string]any{
		"items":           activityDTOs(items),
		"snapshot_cursor": snapshot,
		"earliest_cursor": earliest,
		"has_more":        hasMore,
	})
}

// tokenStats returns per-worker token usage (input/output/cache read/write) for a
// task — main agent, planner, and each work#N.
func (s *Server) tokenStats(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeJSON(w, 200, map[string]any{
			"workers":  []db.TokenUsage{},
			"sessions": []db.SessionTokenUsage{},
			"total":    tokenTotalDTO(db.TokenUsage{}),
		})
		return
	}
	stats, err := t.Store.TokenStatsByWorker()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	sessions, err := t.Store.TokenStatsBySession()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	total, err := t.Store.TokenTotal() // whole-task total (all agents)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"workers": stats, "sessions": sessions, "total": tokenTotalDTO(total)})
}

// tokenDailyStats returns global token consumption aggregated by calendar day
// (UTC) across all tasks for the past ?days=N days (default 30).
func (s *Server) tokenDailyStats(w http.ResponseWriter, r *http.Request) {
	days := atoiDefault(r.URL.Query().Get("days"), 30)
	if s.m.pg == nil {
		writeJSON(w, 200, []any{})
		return
	}
	buckets, err := s.m.pg.TokenDailyAll(days)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if buckets == nil {
		buckets = []db.DailyTokenBucket{}
	}
	writeJSON(w, 200, buckets)
}

// conversationTokens returns per-conversation token summaries so the dashboard can
// merge chat (conversation) usage into its per-profile / daily token stats — which
// otherwise count only task (exploration) usage.
func (s *Server) conversationTokens(w http.ResponseWriter, r *http.Request) {
	if s.m.pg == nil {
		writeJSON(w, 200, []any{})
		return
	}
	rows, err := s.m.pg.ConversationTokenSummaries()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, rows)
}

// streamActivity is the live SSE tail: it replays history after ?since=<seq>, then
// pushes each newly appended activity for the task. The seq cursor makes history +
// live join gap-free; on reconnect the client passes its last seq to catch any
// dropped events. Optional ?intent=<id> scopes the stream to one worker session.
// getLogs returns recent backend log lines (Seq > since), newest-last.
func (s *Server) getLogs(w http.ResponseWriter, r *http.Request) {
	since := int64(atoiDefault(r.URL.Query().Get("since"), 0))
	limit := atoiDefault(r.URL.Query().Get("limit"), 500)
	lines, cursor := logSink.recent(since, limit)
	writeJSON(w, 200, map[string]any{"items": lines, "cursor": cursor})
}

// getLogsHistory returns older log lines from the DB (before a given db_id).
// GET /api/logs/history?before=<db_id>&limit=200
// Returns {items:[LogLine], has_more: bool}.
func (s *Server) getLogsHistory(w http.ResponseWriter, r *http.Request) {
	if s.m.pg == nil {
		writeJSON(w, 200, map[string]any{"items": []any{}, "has_more": false})
		return
	}
	before := int64(atoiDefault(r.URL.Query().Get("before"), 0))
	limit := atoiDefault(r.URL.Query().Get("limit"), 200)
	if limit > 500 {
		limit = 500
	}
	// If no before given, return the most recent DB rows (mirrors ring restore).
	var (
		rows []*db.DBLog
		err  error
	)
	if before <= 0 {
		rows, err = s.m.pg.RecentLogs(limit)
	} else {
		rows, err = s.m.pg.ListLogsBefore(before, limit)
	}
	if err != nil {
		writeErr(w, 500, "db: "+err.Error())
		return
	}
	items := make([]LogLine, 0, len(rows))
	for _, r := range rows {
		items = append(items, LogLine{
			DBID:  r.ID,
			TS:    r.CreatedAt.Format(time.RFC3339),
			Level: r.Level,
			Tag:   r.Tag,
			Text:  r.Text,
		})
	}
	writeJSON(w, 200, map[string]any{"items": items, "has_more": len(rows) == limit})
}

// streamLogs is the live SSE tail of the backend log: replays history after
// ?since=<seq>, then pushes each new line.
func (s *Server) streamLogs(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, 500, "streaming unsupported")
		return
	}
	since := int64(atoiDefault(r.URL.Query().Get("since"), 0))
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store") // an event stream is never stored; a query token may name it (#970)
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	ch, unsub := logSink.subscribe()
	defer unsub()
	send := func(l LogLine) {
		b, _ := json.Marshal(l)
		fmt.Fprintf(w, "data: %s\n\n", b)
		flusher.Flush()
	}
	lines, cursor := logSink.recent(since, 1000)
	for _, l := range lines {
		send(l)
	}
	if cursor > since {
		since = cursor
	}
	flusher.Flush()

	// The stream ends when the account's sessions end (disable, delete, password change) and at the first periodic
	// re-check that finds the account unusable, not only when the client goes away.
	ctx, stop := s.openStream(r)
	defer stop()
	ping := time.NewTicker(20 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case l, ok := <-ch:
			if !ok {
				return
			}
			if l.Seq <= since {
				continue
			}
			since = l.Seq
			send(l)
		case <-ping.C:
			fmt.Fprint(w, ": ping\n\n")
			flusher.Flush()
		}
	}
}

func (s *Server) streamActivity(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, 500, "streaming unsupported")
		return
	}
	var intentPtr *int64
	if iv := r.URL.Query().Get("intent"); iv != "" {
		if n, err := strconv.ParseInt(iv, 10, 64); err == nil {
			intentPtr = &n
		}
	}
	// Cursor precedence: the browser's automatic reconnect sends Last-Event-ID (the
	// last id it received) — trust it over the query so an auto-reconnect resumes
	// exactly where it dropped. A fresh/manual connect has no header and passes
	// since=<snapshot_cursor> from the history page instead.
	since := int64(atoiDefault(r.URL.Query().Get("since"), 0))
	if le := r.Header.Get("Last-Event-ID"); le != "" {
		if n, err := strconv.ParseInt(le, 10, 64); err == nil {
			since = n
		}
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store") // an event stream is never stored; a query token may name it (#970)
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no") // disable proxy buffering

	// Subscribe BEFORE replaying history so events in between aren't lost; dedup the
	// overlap by skipping channel events whose id was already replayed.
	ch, unsub := s.engine.Broadcaster().Subscribe(t.ID)
	defer unsub()

	// Emit a standard SSE id: line so the browser echoes it as Last-Event-ID on
	// auto-reconnect (see cursor precedence above).
	sendSSE := func(a db.Activity) {
		b, _ := json.Marshal(activityDTO(a))
		fmt.Fprintf(w, "id: %d\ndata: %s\n\n", a.ID, b)
		flusher.Flush()
	}

	// Compensate the DB backlog after `since` in batches until caught up. This is the
	// gap between the history snapshot and the live tail — NOT the first-page history
	// (that's the /activity/history endpoint). A long task can have far more than one
	// batch, so loop instead of a single fixed read; on a query error log it and close
	// so the client reconnects and retries from its last id (broadcast is lossy — the
	// DB is the source of truth). The Broadcaster keeps buffering live events meanwhile;
	// the id<=since skip below drops any that this replay already covered.
	const replayBatch = 500
	for {
		items, cursor, err := t.Store.ActivityList(intentPtr, since, replayBatch)
		if err != nil {
			log.Printf("[activity/stream] task=%s replay since=%d: %v", t.ID, since, err)
			return
		}
		for _, a := range items {
			sendSSE(a)
		}
		if cursor > since {
			since = cursor
		}
		if len(items) < replayBatch {
			break
		}
	}
	flusher.Flush()

	// The stream ends when the account's sessions end (disable, delete, password change) and at the first periodic
	// re-check that finds the account unusable, not only when the client goes away.
	ctx, stop := s.openStream(r)
	defer stop()
	ping := time.NewTicker(20 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case a, ok := <-ch:
			if !ok {
				return
			}
			if a.ID <= since {
				continue // already replayed
			}
			if intentPtr != nil && (a.NodeID == nil || *a.NodeID != *intentPtr) {
				continue // scoped session: only this intent's steps
			}
			since = a.ID
			sendSSE(a)
		case <-ping.C:
			fmt.Fprint(w, ": ping\n\n")
			flusher.Flush()
		}
	}
}

// activityDetail lazily returns the full detail blob for one step.
func (s *Server) activityDetail(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "no task")
		return
	}
	seq, _ := strconv.ParseInt(r.PathValue("seq"), 10, 64)
	d, err := taskActivityDetail(t, seq)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"detail": d})
}

// taskActivityDetail keeps the legacy local-task behavior (including thinking
// rows), while inherited details are restricted to terminal worker intents.
// This prevents a guessed global activity id from exposing source planner/main
// or in-flight transcripts.
func taskActivityDetail(t *Task, seq int64) (string, error) {
	return t.Store.ActivityDetailWithSources(seq)
}

func (s *Server) getTraffic(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeJSON(w, 200, map[string]any{"enabled": false, "exchanges": []any{}})
		return
	}
	q := r.URL.Query()
	page := atoiDefault(q.Get("page"), 0)
	size := atoiDefault(q.Get("size"), 100)
	ex, matched, _ := tr.Page(traffic.PageQuery{
		Host:    q.Get("host"),
		Method:  q.Get("method"),
		Query:   q.Get("q"),
		Body:    q.Get("body"),
		Path:    q.Get("path"),
		Status:  q.Get("status"),
		RespMin: int64(atoiDefault(q.Get("resp_min"), -1)),
		RespMax: int64(atoiDefault(q.Get("resp_max"), -1)),
		Sort:    q.Get("sort"),
		Order:   q.Get("order"),
	}, page, size)
	count, _ := tr.Count() // global total, for the stat card
	proxyView, proxyCreds := s.trafficProxyView(r)
	writeJSON(w, 200, map[string]any{
		"enabled":   s.m.TrafficEnabled(), // reflect the capture toggle
		"proxy":     proxyView,
		"count":     count,   // total recorded (unfiltered)
		"total":     matched, // rows matching the current filter (for pagination)
		"page":      page,
		"size":      size,
		"exchanges": trafficDTOs(ex),
		// Whether the shown global proxy has credentials (never the credentials, GHSA-vh6w).
		"proxy_has_credentials": proxyCreds,
		// #656 cleanup states and recording status (traffic/maintenance.go).
		"maintenance": tr.Maintenance(),
	})
}

// getTrafficMaintenance reports the #656 cleanup states of the traffic store
// (logical, index, physical) and whether recording is paused for maintenance.
func (s *Server) getTrafficMaintenance(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeJSON(w, 200, map[string]any{"enabled": false})
		return
	}
	writeJSON(w, 200, tr.Maintenance())
}

// startTrafficPhysicalCleanup is the administrator's maintenance-window action:
// it starts the pending physical cleanup (VACUUM) of the traffic store, which
// pauses recording while it runs. Progress and the count of observations not
// recorded are reported by GET /api/traffic/maintenance.
//
// With {"force": true} it is the explicit forced cleanup (#670 F1): it puts a
// cleanup reported done or not needed back to pending and starts it, with the
// same disk check and recording pause. Every request is audited.
func (s *Server) startTrafficPhysicalCleanup(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 409, "traffic recording is not enabled")
		return
	}
	var req struct {
		Force bool `json:"force"`
	}
	if r.Body != nil {
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeErr(w, 400, "invalid JSON body")
			return
		}
	}
	start := tr.StartPhysicalCleanup
	action := "start"
	if req.Force {
		start, action = tr.ForcePhysicalCleanup, "force"
	}
	err := start()
	_ = s.auditTrafficMaintenance(r, action, err) // a failed write is logged
	switch {
	case errors.Is(err, traffic.ErrCleanupNotPending), errors.Is(err, traffic.ErrCleanupBusy), errors.Is(err, traffic.ErrCleanupNotReady):
		writeErr(w, 409, err.Error())
	case errors.Is(err, traffic.ErrCleanupNoSpace):
		writeErr(w, 507, err.Error())
	case err != nil:
		writeErr(w, 500, err.Error())
	default:
		writeJSON(w, 202, tr.Maintenance())
	}
}

const trafficMaintenanceAuditSetting = "traffic_maintenance_audit"

// trafficMaintenanceAuditMax bounds the audit list in the settings table.
const trafficMaintenanceAuditMax = 50

// auditTrafficMaintenance records an administrator's physical-cleanup request
// (actor, action, outcome) in the server log and in a bounded settings list.
func (s *Server) auditTrafficMaintenance(r *http.Request, action string, err error) error {
	ev := map[string]any{"action": action, "by": operatorSubject(r), "at": time.Now().UTC().Format(time.RFC3339), "ok": err == nil}
	if err != nil {
		ev["error"] = err.Error()
	}
	raw, _ := json.Marshal(ev)
	log.Printf("[traffic] [audit] physical cleanup %s", raw)
	// The append runs under a row lock (db.UpdateSettingLocked), so concurrent
	// requests never overwrite each other's entries.
	werr := s.m.pg.UpdateSettingLocked(trafficMaintenanceAuditSetting, func(old string, ok bool) (string, error) {
		var list []map[string]any
		if ok {
			_ = json.Unmarshal([]byte(old), &list) // an unreadable list starts over; the log keeps every entry
		}
		list = append(list, ev)
		if len(list) > trafficMaintenanceAuditMax {
			list = list[len(list)-trafficMaintenanceAuditMax:]
		}
		b, merr := json.Marshal(list)
		return string(b), merr
	})
	if werr != nil {
		log.Printf("[traffic] [audit] ERROR: the audit entry of physical cleanup %q was not stored: %v", action, werr)
	}
	return werr
}

// getTrafficHosts returns distinct recorded hosts with counts, for the page's
// target picker (pick a host → filter the list, then delete it).
func (s *Server) getTrafficHosts(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeJSON(w, 200, map[string]any{"hosts": []any{}})
		return
	}
	hosts, err := tr.Hosts()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"hosts": hosts})
}

// deleteTraffic removes recorded traffic for every host containing the query's
// host substring (the page's host filter is substring-based, so what you
// filtered is what gets deleted): index rows + each host's file tree, then
// garbage-collects blobs no remaining exchange references. Empty host → 400.
// Returns the number of exchanges deleted.
func (s *Server) deleteTraffic(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 404, "traffic disabled")
		return
	}
	host := strings.TrimSpace(r.URL.Query().Get("host"))
	if host == "" {
		writeErr(w, 400, "missing host")
		return
	}
	n, err := tr.DeleteHost(host)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": n})
}

// deleteTrafficHosts removes traffic for a set of EXACT hosts (JSON body
// {"hosts": [...]}) — the batch path for the page's multi-select delete. Exact
// match, so picking "api.example.com" never sweeps "api.example.com.cn".
// Returns the number of exchanges deleted.
func (s *Server) deleteTrafficHosts(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 404, "traffic disabled")
		return
	}
	var req struct {
		Hosts []string `json:"hosts"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid body")
		return
	}
	hosts := make([]string, 0, len(req.Hosts))
	for _, h := range req.Hosts {
		if h = strings.TrimSpace(h); h != "" {
			hosts = append(hosts, h)
		}
	}
	if len(hosts) == 0 {
		writeErr(w, 400, "missing hosts")
		return
	}
	n, err := tr.DeleteHostsExact(hosts)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": n})
}

// deleteAllTraffic purges every recorded exchange, then compacts the index so
// the space is actually returned to the filesystem — an emptied index is the one
// moment a full rewrite is cheap. Evidence already bound to a finding lives in
// the evidence store and is deliberately left alone. Returns the number of
// exchanges deleted and the bytes of index reclaimed.
func (s *Server) deleteAllTraffic(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 404, "traffic disabled")
		return
	}
	n, reclaimed, err := tr.DeleteAll()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": n, "reclaimed": reclaimed})
}

// getTrafficExchange returns the full raw request/response of one exchange,
// read on demand from the traffic tree (bodies are not in the paged list).
func (s *Server) getTrafficExchange(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 404, "traffic disabled")
		return
	}
	id := r.URL.Query().Get("id")
	if id == "" {
		writeErr(w, 400, "missing id")
		return
	}
	req, resp, err := tr.Get(id)
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"req": req, "resp": resp})
}

// getTrafficBlob streams one oversized body by its sha256. Bodies past the inline
// threshold are not carried by the exchange endpoint — it returns a preview plus
// an "@blob sha256:<hash>" pointer — so this is how the UI fetches them whole.
// Streamed rather than buffered: these are the bodies too large to hold in memory.
func (s *Server) getTrafficBlob(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 404, "traffic disabled")
		return
	}
	hash := strings.TrimSpace(r.URL.Query().Get("hash"))
	if hash == "" {
		writeErr(w, 400, "missing hash")
		return
	}
	f, size, err := tr.Blob(hash)
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", hash+".bin"))
	if _, err := io.Copy(w, f); err != nil {
		log.Printf("[traffic] blob %s download interrupted: %v", hash, err)
	}
}

// getSettings returns the runtime app settings the UI toggles. The Brave API key
// is returned as a boolean presence flag (brave_key_set), never the value itself,
// so the UI can show "configured" without echoing the secret back.
func (s *Server) getSettings(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.settingsPayload())
}

func (s *Server) settingsPayload() map[string]any {
	on, backend, braveKey, tavilyKey, _ := s.m.WebSearch()
	pyStored, _, _ := s.m.pg.GetSetting(settingPythonInterp)
	concOn, concLimit := s.m.ConcurrencyLimit()
	if concLimit == 0 {
		concLimit = defaultConcurrencyLimit // when off, still echo a sane default to the UI
	}
	shownProxy := traffic.MaskProxyUserinfo(s.m.GlobalProxy())
	payload := map[string]any{
		"traffic_capture":          s.m.TrafficEnabled(),
		"agent_traffic_binding":    s.m.pg.GetBool(settingAgentTrafficBinding, false),
		"llm_record":               s.m.LLMRecordEnabled(),
		"web_search_enabled":       on,
		"web_search_backend":       backend,
		"brave_key_set":            strings.TrimSpace(braveKey) != "",
		"tavily_key_set":           strings.TrimSpace(tavilyKey) != "",
		"web_search_proxy":         s.shownWebSearchProxy(),     // dedicated egress proxy (http/https/socks5), empty = direct; credentials masked
		"web_search_proxy_error":   s.m.WebSearchProxyError(),   // why searches through it are disabled, or ""
		"global_proxy":             shownProxy,                  // global egress proxy (http/https/socks5) for server-side target traffic, not sandboxed task commands; empty = direct; credentials masked (GHSA-vh6w)
		"global_proxy_error":       s.m.GlobalProxyError(),      // why requests through the global proxy are refused, or ""
		"python_interpreter":       strings.TrimSpace(pyStored), // user/auto-set value (empty = use runtime detection)
		"workers":                  s.m.Workers(),               // number of concurrent worker agents (default 3); applies to tasks started afterwards
		"task_concurrency_enabled": concOn,                      // task concurrency cap switch (default off)
		"task_concurrency_limit":   concLimit,                   // max simultaneously running tasks (default 5 when enabled)
		// LLM failover pool. Default off; when on, agents on the global active profile automatically
		// switch to the next profile when the current one is unavailable. bind_fallback only matters when the pool is on (default off).
		"llm_pool_enabled":       s.m.LLMPoolEnabled(),
		"llm_pool_bind_fallback": s.m.LLMPoolBindFallback(),
		// operation-constraint injection scope (default both on): splices this task's allow/deny constraints into the matching agents' system prompts.
		"constraints_inject_planner": s.constraintInjectPlanner(),
		"constraints_inject_worker":  s.constraintInjectWorker(),
		// Experimental: noa model-driven context compaction (default off). When on, noa takes over context
		// compaction for the platform's four agent kinds, replacing built-in compaction; read once per run, applies to runs started afterwards.
		"noa_compaction": s.m.NoaCompactionEnabled(),
		// Vulnerability IM push global settings. Channels are standalone resources managed via /api/notify/*;
		// only the three items that "apply to all channels" live here.
		"notify_enabled":             s.m.pg.GetBool(settingNotifyEnabled, true),
		"notify_public_base_url":     notifyPublicBaseURL(s.m.pg),
		"notify_digest_interval_min": notifyDigestIntervalMin(s.m.pg),
		// Automatic detection (issue 92). Stored always, acts only with ARTEX_DETECTION=on. When both triggers are on,
		// only the after-retest one applies.
		"detection_auto":                s.m.pg.GetBool(settingDetectionAuto, false),
		"detection_auto_after_retest":   s.m.pg.GetBool(settingDetectionAutoAfterRetest, false),
		"detection_auto_retry":          s.m.pg.GetBool(settingDetectionAutoRetry, false),
		"detection_auto_max_concurrent": detectionAutoMax(s.m.pg),
	}
	for k, v := range userAgentPayload() {
		payload[k] = v
	}
	return payload
}

// shownWebSearchProxy is the web_search_proxy value GET /api/settings returns.
func (s *Server) shownWebSearchProxy() string {
	_, _, _, _, proxy := s.m.WebSearch()
	return traffic.MaskProxyUserinfo(proxy) // credentials masked (GHSA-vh6w)
}

// notifyPublicBaseURL reads the external address used in push backlinks.
func notifyPublicBaseURL(pg *db.DB) string {
	v, _, _ := pg.GetSetting(settingNotifyPublicBaseURL)
	return v
}

// notifyDigestIntervalMin reads the digest interval (minutes), falling back to the default when invalid or unset.
// Echo the default instead of an empty string so the UI can fill the effective value into the input.
func notifyDigestIntervalMin(pg *db.DB) int {
	v, ok, _ := pg.GetSetting(settingNotifyDigestMinutes)
	if !ok {
		return notifyDefaultDigestMinutes
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n <= 0 {
		return notifyDefaultDigestMinutes
	}
	return n
}

// pgDetectPython re-runs interpreter detection, stores + returns it.
func (s *Server) pgDetectPython(w http.ResponseWriter, r *http.Request) {
	p := detectPython()
	if p == "" {
		writeErr(w, 404, "no python detected (neither python3 nor python is on PATH)")
		return
	}
	if err := s.m.pg.SetSetting(settingPythonInterp, p); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"python_interpreter": p})
}

// putSettings applies a settings change. Toggling traffic_capture rebuilds the
// agents (applyLLM) so the new proxy/traffic-tools/prompt state takes hold — when
// off, agents get no proxy config, no traffic tools, and no proxy prompt content.
func (s *Server) putSettings(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TrafficCapture      *bool `json:"traffic_capture"`
		AgentTrafficBinding *bool `json:"agent_traffic_binding"`
		LLMRecord           *bool `json:"llm_record"` // LLM recording switch (default off); takes effect immediately, no agent rebuild needed
		// Web search. WebSearchEnabled/Backend toggle the tool + backend; BraveKey/TavilyKey
		// are optional — omit (null) to leave a stored key untouched, send "" to clear.
		WebSearchEnabled *bool   `json:"web_search_enabled"`
		WebSearchBackend *string `json:"web_search_backend"`
		BraveKey         *string `json:"brave_search_api_key"`
		TavilyKey        *string `json:"tavily_search_api_key"`
		WebSearchProxy   *string `json:"web_search_proxy"`   // dedicated egress proxy (http/https/socks5); null = keep, "" = clear
		GlobalProxy      *string `json:"global_proxy"`       // global egress proxy (http/https/socks5); null = keep, "" = clear (direct)
		PythonInterp     *string `json:"python_interpreter"` // python interpreter path for the custom script tool
		Workers          *int    `json:"workers"`            // number of concurrent worker agents (>0); applies to tasks started afterwards
		// task concurrency cap: max simultaneously "running" tasks. Off = unlimited; on, new tasks beyond the cap queue and start automatically as slots free up.
		ConcurrencyEnabled *bool `json:"task_concurrency_enabled"`
		ConcurrencyLimit   *int  `json:"task_concurrency_limit"`
		// LLM failover pool switch + the "fall back to the pool chain even when a bound profile fails" switch. Both need the
		// provider chain rebuilt to take effect, via the changed → applyLLM path below.
		LLMPoolEnabled      *bool `json:"llm_pool_enabled"`
		LLMPoolBindFallback *bool `json:"llm_pool_bind_fallback"`
		// operation-constraint injection scope switches (default both on); take effect immediately (planner/worker read them every round), no agent rebuild needed.
		ConstraintsInjectPlanner *bool `json:"constraints_inject_planner"`
		ConstraintsInjectWorker  *bool `json:"constraints_inject_worker"`
		// Experimental: noa context compaction switch (default off); read per run, applies to runs started afterwards, no agent rebuild needed.
		NoaCompaction *bool `json:"noa_compaction"`
		// Vulnerability IM push global settings. The delivery engine re-reads all three every round, so changes
		// take effect immediately with no agent rebuild or restart.
		NotifyEnabled    *bool   `json:"notify_enabled"`
		NotifyBaseURL    *string `json:"notify_public_base_url"`
		NotifyDigestMins *int    `json:"notify_digest_interval_min"`
		// Detection engine model profile (issue #94): null = keep, 0 = clear (fall back to the task's, then the active profile).
		DetectionLLMProfileID *int64 `json:"detection_llm_profile_id"`
		// Automatic detection trigger (issue 92): null = keep. Takes effect on the next scheduler tick.
		DetectionAuto            *bool `json:"detection_auto"`
		DetectionAutoAfterRetest *bool `json:"detection_auto_after_retest"`
		DetectionAutoRetry       *bool `json:"detection_auto_retry"`
		DetectionAutoMax         *int  `json:"detection_auto_max_concurrent"`
		userAgentPatch
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	// User-Agent settings first: they are validated as a whole and nothing is stored when one part
	// is refused. They apply to the next request without a restart or an agent rebuild.
	if req.userAgentPatch.any() {
		invalid, failed := s.applyUserAgentPatch(req.userAgentPatch)
		if invalid != nil {
			writeErr(w, 400, invalid.Error())
			return
		}
		if failed != nil {
			writeErr(w, 500, failed.Error())
			return
		}
	}
	if req.DetectionLLMProfileID != nil {
		id := *req.DetectionLLMProfileID
		if id < 0 {
			writeErr(w, 400, "detection_llm_profile_id must be a profile id, or 0 to clear it")
			return
		}
		if id > 0 {
			if p, err := s.m.pg.ProfileByID(id); err != nil || p == nil {
				writeErr(w, 400, "detection_llm_profile_id names no LLM profile")
				return
			}
		}
		val := ""
		if id > 0 {
			val = strconv.FormatInt(id, 10)
		}
		if err := s.m.pg.SetSetting("detection_llm_profile_id", val); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.DetectionAuto != nil || req.DetectionAutoAfterRetest != nil || req.DetectionAutoRetry != nil || req.DetectionAutoMax != nil {
		refusal, err := s.patchDetectionAutoSettings(req.DetectionAuto, req.DetectionAutoAfterRetest, req.DetectionAutoRetry, req.DetectionAutoMax)
		if refusal != "" {
			writeErr(w, 400, refusal)
			return
		}
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.ConstraintsInjectPlanner != nil {
		if err := s.m.pg.SetBool(settingConstraintsInjectPlanner, *req.ConstraintsInjectPlanner); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.ConstraintsInjectWorker != nil {
		if err := s.m.pg.SetBool(settingConstraintsInjectWorker, *req.ConstraintsInjectWorker); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.NoaCompaction != nil {
		// The resolver is read per run; toggling takes effect immediately for runs started afterwards, no applyLLM rebuild needed.
		if err := s.m.SetNoaCompaction(*req.NoaCompaction); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	// Push global settings: the delivery engine re-reads them every round, so they take effect immediately without a restart.
	if req.NotifyEnabled != nil {
		if err := s.m.pg.SetBool(settingNotifyEnabled, *req.NotifyEnabled); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.NotifyBaseURL != nil {
		// Trim trailing slashes uniformly: backlinks are joined with fmt.Sprintf("%s/function/..."),
		// and a trailing slash would produce double-slash paths like "//function/...".
		base := trimTrailingSlash(strings.TrimSpace(*req.NotifyBaseURL))
		if base != "" && !strings.HasPrefix(base, "http://") && !strings.HasPrefix(base, "https://") {
			writeErr(w, 400, "backlink base URL must start with http:// or https://")
			return
		}
		if err := s.m.pg.SetSetting(settingNotifyPublicBaseURL, base); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.NotifyDigestMins != nil {
		// 1-minute floor: any shorter period equals realtime push, in which case the channel should just be set to realtime mode.
		if *req.NotifyDigestMins < 1 || *req.NotifyDigestMins > 24*60 {
			writeErr(w, 400, "digest interval must be between 1 and 1440 minutes")
			return
		}
		if err := s.m.pg.SetSetting(settingNotifyDigestMinutes, strconv.Itoa(*req.NotifyDigestMins)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.Workers != nil {
		if err := s.m.SetWorkers(*req.Workers); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}
	if req.ConcurrencyEnabled != nil || req.ConcurrencyLimit != nil {
		// Partial PUT: fields not supplied fall back to current values, so changing one doesn't reset the other.
		curOn, curLimit := s.m.ConcurrencyLimit()
		if curLimit == 0 {
			curLimit = defaultConcurrencyLimit
		}
		on, limit := curOn, curLimit
		if req.ConcurrencyEnabled != nil {
			on = *req.ConcurrencyEnabled
		}
		if req.ConcurrencyLimit != nil {
			limit = *req.ConcurrencyLimit
		}
		if err := s.m.SetConcurrency(on, limit); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		// Reconcile immediately: turning off releases all queued tasks, raising the cap backfills starts — no need to wait for the next tick.
		go s.reconcileConcurrency()
	}
	if req.PythonInterp != nil {
		if err := s.m.pg.SetSetting(settingPythonInterp, strings.TrimSpace(*req.PythonInterp)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.LLMRecord != nil {
		// The recorder reads this flag on every call; toggling takes effect immediately, no applyLLM rebuild needed.
		if err := s.m.SetLLMRecordEnabled(*req.LLMRecord); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	// Deferred: a request refused on a later field still applies what it has already saved to the running engine.
	changed := false
	apply := func() {
		// rebuild agents so the new proxy/tools/prompt/web-search and failover pool take hold. The settings are
		// saved; an engine that cannot be built stops and says why in load_error.
		if changed {
			changed = false
			s.reapplyActiveProfile()
		}
	}
	defer apply()
	if req.LLMPoolEnabled != nil {
		if err := s.m.SetLLMPoolEnabled(*req.LLMPoolEnabled); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		changed = true // the provider chain itself changes shape → rebuild
	}
	if req.LLMPoolBindFallback != nil {
		if err := s.m.SetLLMPoolBindFallback(*req.LLMPoolBindFallback); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		changed = true
	}
	if req.LLMPoolEnabled != nil || req.LLMPoolBindFallback != nil {
		// Pinned tasks' planner/worker and per-profile chat agents hold providers
		// built under the OLD switch state — drop them so they pick up the new one.
		s.invalidateProfileAgents()
	}
	if req.AgentTrafficBinding != nil {
		if err := s.m.pg.SetBool(settingAgentTrafficBinding, *req.AgentTrafficBinding); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.TrafficCapture != nil {
		if err := s.m.SetTrafficEnabled(*req.TrafficCapture); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		changed = true
	}
	if req.GlobalProxy != nil {
		// Validation failure (bad scheme/host) is a client error, not a 500.
		raw, err := s.globalProxyToStore(*req.GlobalProxy) // the masked form sent back keeps the credentials (GHSA-vh6w)
		// An unusable stored value sent back as its placeholder stays as it is: nothing to validate or apply.
		kept := raw == s.m.GlobalProxy() && s.m.GlobalProxyError() != ""
		if err == nil && !kept {
			err = s.m.SetGlobalProxy(raw)
		}
		s.registerTargetPolicy() // the direct retry follows the proxy even if a later step failed
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		changed = true // capture-off egress is baked into agents at build time → rebuild
	}
	if req.WebSearchEnabled != nil || req.WebSearchBackend != nil || req.BraveKey != nil || req.TavilyKey != nil || req.WebSearchProxy != nil {
		// Fill unspecified fields from current state so a partial PUT doesn't reset them.
		on, backend, _, _, storedSearchProxy := s.m.WebSearch()
		if req.WebSearchProxy != nil { // GET /api/settings shows it masked (GHSA-vh6w)
			p, err := unmaskProxy(*req.WebSearchProxy, storedSearchProxy)
			if err != nil {
				writeErr(w, 400, err.Error())
				return
			}
			req.WebSearchProxy = &p
			// An unusable stored value sent back as shown stays as it is (web search stays disabled).
			if p != "" && p == strings.TrimSpace(storedSearchProxy) && s.m.WebSearchProxyError() != "" {
				req.WebSearchProxy = nil
			}
		}
		if req.WebSearchEnabled != nil {
			on = *req.WebSearchEnabled
		}
		if req.WebSearchBackend != nil {
			backend = *req.WebSearchBackend
		}
		if err := s.m.SetWebSearch(on, backend, req.BraveKey, req.TavilyKey, req.WebSearchProxy); err != nil {
			if errors.Is(err, ErrInvalidWebSearchProxy) {
				writeErr(w, 400, ErrInvalidWebSearchProxy.Error()) // fixed text: the value may carry credentials
				return
			}
			writeErr(w, 500, err.Error())
			return
		}
		changed = true
	}
	apply()
	writeJSON(w, 200, s.settingsPayload())
}

// testWebSearch runs a real "test" search with the given (or currently saved)
// backend/proxy/key to verify the config can actually reach a search backend —
// mirroring testLLM. Backend/proxy come from the request (so the form's unsaved
// edits are tested); empty API keys fall back to stored values so the user need
// not retype them, but only on the saved proxy route (see webSearchTestRoute).
// Always 200 with {ok, error?, count?, backend?}.
func (s *Server) testWebSearch(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Backend   string `json:"web_search_backend"`
		Proxy     string `json:"web_search_proxy"`
		BraveKey  string `json:"brave_search_api_key"`
		TavilyKey string `json:"tavily_search_api_key"`
	}
	// Empty body is fine — fall back entirely to the saved config below.
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && err != io.EOF {
		writeErr(w, 400, "bad json")
		return
	}
	// Proxy is taken from the form as-is (empty = direct), so testing reflects exactly what's shown — including an
	// intentional "clear proxy to test direct" before saving. Which secrets may travel on that route, and how an
	// unsaved proxy is checked, is decided in runWebSearchTest (GHSA-rp7j).
	_, _, _, _, storedSearchProxy := s.m.WebSearch()
	proxy, err := unmaskProxy(req.Proxy, storedSearchProxy) // shown masked (GHSA-vh6w)
	if err != nil {
		failure := wsFailure(wsCodeInvalidProxy, req.Backend)
		failure["error"] = err.Error() // fixed text, never the submitted value
		writeJSON(w, 200, failure)
		return
	}
	writeJSON(w, 200, s.runWebSearchTest(r.Context(), req.Backend, proxy, req.BraveKey, req.TavilyKey))
}

// mainSessions lists the task's main-agent conversation segments (newest-first) and
// the current one. The frontend renders these as switchable sessions under Main Agent.
func (s *Server) mainSessions(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	list, err := t.Store.ListMainSessions()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	current := 0
	if len(list) > 0 {
		current = list[0].Seq // newest-first
	}
	writeJSON(w, 200, map[string]any{"sessions": list, "current": current})
}

// newMainSession starts a fresh main-agent conversation segment. Only the segment
// counter advances — the task's exploration graph, assets and goal are untouched, so
// the main agent continues over the same task with a clean transcript/context.
func (s *Server) newMainSession(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	if s.engine.IsDeleting(t.ID) {
		writeErr(w, 409, "task is being deleted; cannot create a new session")
		return
	}
	m, err := t.Store.NewMainSession()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"seq": m.Seq, "created_at": rfc3339(m.CreatedAt), "current": m.Seq})
}

func (s *Server) chat(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "no active task")
		return
	}
	if s.engine.IsDeleting(t.ID) {
		writeErr(w, 409, errTaskChatDeleting.Error())
		return
	}
	// Note: a paused task does not block main-agent conversations. The main-agent orchestration session is independent of the
	// planner/worker pause; chat continues while paused (pausing only aborts the turn in flight — see control()).
	var req struct {
		Message     string           `json:"message"`
		Attachments []chatAttachment `json:"attachments,omitempty"` // files uploaded via method 1 (paths relative to the task work dir)
		Seg         *int             `json:"seg,omitempty"`         // target main-session segment; omitted = newest segment
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	agentMessage, ok := s.prepareChatMentionMessage(w, req.Message)
	if !ok {
		return
	}
	mode, reply, err := s.startTaskChat(t, taskChatTurn{Message: req.Message, AgentMessage: agentMessage, Attachments: req.Attachments, Seg: req.Seg, Initiator: initiatorOf(r)})
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	if mode == "llm" {
		writeJSON(w, 202, map[string]any{"status": "accepted", "mode": "llm"})
		return
	}
	writeJSON(w, 200, map[string]any{"reply": reply, "mode": "rule"})
}

// taskChatTurn is one human message to a task's main agent, from the web chat
// or from a chat bridge. Both write into the same main-agent conversation.
type taskChatTurn struct {
	Message      string           // the text shown in the transcript
	AgentMessage string           // the text the agent receives (with mention snapshots); "" = Message
	Attachments  []chatAttachment // files uploaded via method 1
	Seg          *int             // target main-session segment; nil = newest segment
	// Done, when set, is called once an LLM turn has ended and the task is
	// free for the next message, with the agent's final answer or the reason
	// the turn ended without one. Rule mode does not call it: startTaskChat
	// returns that reply directly.
	Done func(answer string, err error)
	// Initiator is who sent the message (#673): an account's request, or none (a chat bridge).
	Initiator sandbox.Initiator
}

var (
	errTaskChatDeleting = errors.New("task is being deleted; cannot send a new message")
	errTaskChatBusy     = errors.New("the main agent is still processing the previous message, please wait")
)

// startTaskChat admits one turn for t's main agent. With an LLM it starts the
// turn in the background and returns mode "llm"; the steps and the answer
// stream to the web UI as activity, and turn.Done receives the answer. Without
// one it answers with the rule handler and returns mode "rule" and the reply.
// It fails with errTaskChatDeleting or errTaskChatBusy.
func (s *Server) startTaskChat(t *Task, turn taskChatTurn) (mode, reply string, err error) {
	agentMessage := turn.AgentMessage
	if agentMessage == "" {
		agentMessage = turn.Message
	}
	// Admission is serialized with deletion's chat cancellation. Mark every chat
	// turn busy before its first activity/file write, including rule-mode turns.
	// If deletion wins the race, the second barrier check rejects this request.
	s.chatMu.Lock()
	if s.engine.IsDeleting(t.ID) {
		s.chatMu.Unlock()
		return "", "", errTaskChatDeleting
	}
	if s.chatBusy[t.ID] {
		s.chatMu.Unlock()
		return "", "", errTaskChatBusy
	}
	ctx, cancel := context.WithCancelCause(sandbox.WithInitiator(s.ctx, turn.Initiator))
	ctx = intercept.WithReviewContext(ctx, "", intercept.ReviewBackground{Source: intercept.BackgroundUserMessage, Text: turn.Message})
	s.chatBusy[t.ID] = true
	s.chatCancel[t.ID] = cancel
	s.chatMu.Unlock()

	// The turn belongs to whichever main-agent segment the user is chatting in (any
	// segment is interactive, like the top-level chat conversations). Stamp every
	// mainagent row with it so this turn's transcript + activity land in that segment.
	// Missing seg (older clients) falls back to the newest segment.
	mainSeg := 0
	if turn.Seg != nil && *turn.Seg >= 0 {
		mainSeg = *turn.Seg
	} else {
		mainSeg, _ = t.Store.CurrentMainSeg()
	}
	segPtr := &mainSeg

	// Persist + broadcast the human turn so the main-agent orchestration session survives page
	// reloads and updates live: the conversation lives in the activity stream as
	// worker="mainagent" (the per-task activity table, replayed via SSE). With
	// attachments, the activity's Detail carries {text, attachments} so the transcript
	// renders attachment cards.
	humanTurn := userActivityWithAttachments("mainagent", turn.Message, turn.Attachments)
	humanTurn.MainSeg = segPtr
	s.engine.emitActivity(t, humanTurn)
	var ma *agent.MainAgent
	if s.taskRuntimeAvailable(t, "mainagent") {
		ma = s.agentsForTask(t).main
	}
	if ma != nil {
		// Run the agent on a per-turn cancellable ctx (NOT r.Context()): the turn can
		// take minutes (multi-tool loop), and binding it to the request lifecycle meant
		// a page reload / proxy timeout cancelled it mid-run ("context canceled"). The
		// steps + final answer stream back live via SSE (worker="mainagent"), so the
		// handler returns immediately and the browser never needs to hold the request.
		// Manager.Close cancels the turn and waits for it: it writes under the data directory.
		ctx, done, ok := s.engine.enter(ctx)
		if !ok {
			s.finishTaskChat(t.ID, cancel)
			return "", "", errShuttingDown
		}
		go func() {
			defer done() // runs after the turn's last write, turn.Done included
			var answer string
			var turnErr error
			defer func() {
				s.finishTaskChat(t.ID, cancel)
				if turn.Done != nil {
					turn.Done(answer, turnErr)
				}
			}()
			// emit every step (thinking/tool_use/tool_result/text/result) so the main
			// agent session shows its work live, like worker/planner. The final answer
			// is the captured "result" step — no separate reply emit (would duplicate).
			emit := func(rec db.Activity) {
				rec.MainSeg = segPtr
				s.engine.emitActivity(t, rec)
			}
			maTaskID, _ := strconv.ParseInt(t.ID, 10, 64)
			resume := func() { s.reviveTask(t) } // set_goals added a goal → pulls the task back to running
			// Splice the list of [absolute paths] of uploaded attachments into the message sent to the agent; it uses them to open files via Read/Bash.
			// taskDir = the agent's working directory (CWD), consistent with chatUpload's target dir and ensureRunDir.
			taskDir := filepath.Join(s.m.dir, "tasks", t.ID)
			agentMsg := composeAgentMessage(agentMessage, turn.Attachments, taskDir)
			s.engine.BeginLLMCall(t.ID)
			out, err := ma.Chat(taskSessionCtx(ctx, t, "mainagent", emit), maTaskID, mainSeg, s.m.Assets(), t.Store, t.Goal, agentMsg, emit, t.Notify, resume,
				func(texts []string) { t.NotifyGoalFrom(db.OriginMainAgent, texts) },
				func(texts []string) { t.NotifyHintFrom(db.OriginMainAgent, texts) })
			s.engine.EndLLMCall(t.ID)
			answer = out
			if err != nil {
				turnErr = err
				if ctx.Err() == nil {
					s.engine.emitActivity(t, db.Activity{Worker: "mainagent", Kind: "text", IsError: true, Summary: "(main agent error: " + err.Error() + ")", MainSeg: segPtr})
				} else {
					// Stopped by the user, paused with the task, or the server
					// is shutting down: report why rather than the bare cancel.
					turnErr = context.Cause(ctx)
				}
			}
		}()
		return "llm", "", nil
	}
	reply = s.fallbackChat(t, turn.Message)
	s.engine.emitActivity(t, db.Activity{Worker: "mainagent", Kind: "text", Summary: reply, MainSeg: segPtr})
	s.finishTaskChat(t.ID, cancel)
	return "rule", reply, nil
}

func (s *Server) cancelTaskChat(taskID string, cause error) bool {
	s.chatMu.Lock()
	cancel := s.chatCancel[taskID]
	if cancel != nil {
		cancel(cause)
	}
	s.chatMu.Unlock()
	return cancel != nil
}

func (s *Server) finishTaskChat(taskID string, cancel context.CancelCauseFunc) {
	cancel(agent.AbortChatTurnFinished)
	s.chatMu.Lock()
	delete(s.chatBusy, taskID)
	delete(s.chatCancel, taskID)
	s.chatMu.Unlock()
}

// taskChatStatus reports the authoritative state of the task's main-agent turn.
// Activity timestamps are not a reliable proxy because a tool or LLM call may run
// for minutes without emitting an intermediate frame.
func (s *Server) taskChatStatus(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.PathValue("id"))
	if t == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	s.chatMu.Lock()
	running := s.chatBusy[t.ID]
	s.chatMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]bool{"running": running})
}

// stopChat aborts the in-flight main-agent turn for a task (manual stop button).
// Mirrors pgStopConversation: cancels only the current turn; planner/workers are
// unaffected and continue running. The user can send a new message immediately.
func (s *Server) stopChat(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.PathValue("id"))
	if t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.cancelTaskChat(t.ID, agent.AbortChatStoppedByUser) {
		writeJSON(w, 200, map[string]any{"status": "idle"})
		return
	}
	writeJSON(w, 200, map[string]any{"status": "stopping"})
}

// fallbackChat is the no-LLM human-steering handler: simple commands + situation summary.
func (s *Server) fallbackChat(t *Task, msg string) string {
	m := strings.TrimSpace(msg)
	lower := strings.ToLower(m)
	switch {
	case strings.HasPrefix(m, "intent") || strings.HasPrefix(lower, "intent"):
		text := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(m, "intent"), "intent"))
		_, _ = t.Store.AddIntent(map[string]any{"summary": text}, 9, nil, db.OriginOperator)
		return "Injected one high-priority intent: " + text
	case strings.HasPrefix(m, "hint") || strings.HasPrefix(lower, "hint"):
		text := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(m, "hint"), "hint"))
		_, _ = t.Store.AddNode(db.KindHint, map[string]any{"text": text}, 0, "active", db.OriginOperator, nil)
		return "Hint recorded; the planner will read it next time: " + text
	default:
		assetCounts, _ := s.m.Assets().CountsByType()
		assets := 0
		for _, c := range assetCounts {
			assets += c
		}
		fnd, _ := t.Store.ListByKind(db.KindFinding, 1000)
		fr, _ := t.Store.Frontier(1000)
		return fmt.Sprintf("(rule mode, no LLM configured) Current situation: assets %d, open intents %d, confirmed findings %d.\nAvailable commands: \"intent ...\" injects an intent, \"hint ...\" leaves the planner a hint.", assets, len(fr), len(fnd))
	}
}

func (s *Server) getReport(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "no active task")
		return
	}
	findings, _ := t.Store.ListByKind(db.KindFinding, 1000) // pure vulnerabilities (facts are a separate KindFact and never enter the report)
	counts := map[string]int{}
	for _, ty := range []string{"root_domain", "ip", "subdomain", "app", "service", "endpoint"} {
		ns, _ := s.m.Assets().QueryByType(ty, 100000, 0)
		if len(ns) > 0 {
			counts[ty] = len(ns)
		}
	}
	in := report.Input{
		Title: t.Description, Goal: t.Goal, GeneratedAt: time.Now(),
		AssetCounts: counts, Findings: findings,
	}
	if t.CoverageEnabled {
		var err error
		if in.Coverage, err = s.taskCoverageLedger(t); err != nil {
			log.Printf("[report] coverage ledger of task %s unavailable: %v", t.ID, err)
			in.CoverageUnavailable = true
		}
	}
	var err error
	if in.Detections, err = s.taskReportDetections(r.Context(), t, findings); err != nil {
		log.Printf("[report] detections of task %s unavailable: %v", t.ID, err)
		writeErr(w, 500, "detections could not be loaded for the report")
		return
	}
	md := report.Markdown(in)
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.WriteHeader(200)
	_, _ = w.Write([]byte(md))
}

func (s *Server) getAudit(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeJSON(w, 200, []any{})
		return
	}
	writeJSON(w, 200, map[string]any{"entries": t.Guard.Audit(), "attributions": t.Guard.Attributions()})
}

// gc is a no-op stub (GC not yet implemented in the new asset store).
func (s *Server) gc(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"removed": 0})
}

// --- utils ---

// CORSOriginsEnv lists the web origins (comma-separated, exact scheme://host[:port]) that may call the API from a
// browser page of another origin. Unset means none: the panel is served by the same origin as the API, so no CORS header
// is needed, and a page on a foreign origin cannot read a response. Added for #239 D15; it replaces a fixed
// Access-Control-Allow-Origin: *.
const CORSOriginsEnv = "ARTEX_CORS_ORIGINS"

// corsAllowlist parses CORSOriginsEnv. An entry that is not an exact origin (a path, a wildcard, an unknown scheme) is
// dropped, so "*" in the variable never turns into allow-everything.
func corsAllowlist(raw string) map[string]bool {
	out := map[string]bool{}
	for _, e := range strings.Split(raw, ",") {
		e = strings.TrimSpace(e)
		u, err := url.Parse(e)
		if e == "" || err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.Host != strings.TrimSpace(u.Host) ||
			strings.ContainsAny(u.Host, "*@") || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
			continue
		}
		out[u.Scheme+"://"+strings.ToLower(u.Host)] = true
	}
	return out
}

// cors answers cross-origin browser requests only for the origins in CORSOriginsEnv. Without a match it adds no
// Access-Control-* header, so the browser withholds the response from the foreign page; same-origin requests (the
// panel) do not need one. The preflight of a foreign origin is answered 204 and carries no permission.
func cors(next http.Handler) http.Handler {
	allowed := corsAllowlist(os.Getenv(CORSOriginsEnv))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Vary", "Origin")
		if o := r.Header.Get("Origin"); o != "" && allowed[strings.ToLower(o)] {
			w.Header().Set("Access-Control-Allow-Origin", o)
			w.Header().Set("Access-Control-Allow-Methods", "GET,POST,PUT,PATCH,DELETE,OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(204)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]any{"error": msg})
}

func atoiDefault(s string, d int) int {
	if n, err := strconv.Atoi(s); err == nil {
		return n
	}
	return d
}

// onSandboxUnavailable fail-closes a task whose sandbox runner is unavailable. Engine.Pause is the immediate in-memory barrier; the
// pause is then persisted (tasks.paused/paused_at) so it survives a restart exactly like a user pause (issue 188). Persisting takes
// concMu and waits for the task operation barrier, so it runs off the calling worker goroutine.
func (s *Server) onSandboxUnavailable(taskID string, err error) {
	if _, perr := strconv.ParseInt(taskID, 10, 64); perr != nil {
		// Not a task: a retest's own sandbox (retest-<id>, #774). Its call fails; no task is paused.
		log.Printf("[sandbox] runner unavailable for %s (%v); the call is refused (no local fallback)", taskID, err)
		return
	}
	log.Printf("[sandbox] runner unavailable for task %s (%v): pausing task (no local fallback)", taskID, err)
	cause := agent.Causef(agent.AbortPausedRunnerUnavailable.Code, agent.AbortPausedRunnerUnavailable.Short, "%s: %v", agent.AbortPausedRunnerUnavailable.Text, err)
	s.engine.Pause(taskID, cause)
	go func() {
		if perr := s.persistSandboxPause(taskID, cause); perr != nil {
			log.Printf("[sandbox] task %s stays paused in memory only; persisting the pause failed: %v", taskID, perr)
		}
	}()
}

// persistSandboxPause records the platform-triggered pause in the DB. On failure the in-memory pause is kept (fail-closed).
func (s *Server) persistSandboxPause(taskID string, cause error) error {
	t, ok := s.m.Task(taskID)
	if !ok || t == nil {
		return fmt.Errorf("task %s not found", taskID)
	}
	if _, err := s.applyTaskControlWithCause(t, "pause", cause); err != nil {
		if t.lifecycleSnapshot().Paused {
			return nil // already persistently paused (user or concurrent pause)
		}
		return err
	}
	return nil
}
