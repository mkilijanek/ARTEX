package server

import (
	"net/http"
	"os"
)

// Secret-free read variants for analysts (docs/design-analyst-accounts.md section 1.3). The Functions pages (Dashboard,
// Chat, Tasks, LLM Recording) need to know which profiles and agents exist and a few switches; the routes that serve
// that to the administrator (/api/llm/profiles, /api/agents, /api/settings, /api/mcp, /api/skills, /api/tools) carry key
// hints, base URLs, proxies, prompts and environment, so they are administrator-only. These routes return names and
// identifiers only, never a key hint, base URL, proxy, environment value or prompt text. A variant is a separate
// route, never a query parameter on the admin route: one pattern has one class.

type optionProfileDTO struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Model     string `json:"model"`
	Format    string `json:"format"`
	IsDefault bool   `json:"is_default"`
}

type optionAgentDTO struct {
	Key         string `json:"key"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Role        string `json:"role"`
	Enabled     bool   `json:"enabled"`
	Builtin     bool   `json:"builtin"`
}

// GET /api/options/llm-profiles
func (s *Server) optionsLLMProfiles(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	ps, err := pg.ListProfiles()
	if err != nil {
		writeErr(w, 500, "Could not read the profiles")
		return
	}
	out := make([]optionProfileDTO, 0, len(ps))
	for _, p := range ps {
		out = append(out, optionProfileDTO{ID: i64s(p.ID), Name: p.Name, Model: p.Model, Format: p.Format, IsDefault: p.IsDefault})
	}
	writeJSON(w, 200, map[string]any{"profiles": out})
}

// GET /api/options/agents
func (s *Server) optionsAgents(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	ags, err := pg.ListAgents()
	if err != nil {
		writeErr(w, 500, "Could not read the agents")
		return
	}
	out := make([]optionAgentDTO, 0, len(ags))
	for _, a := range ags {
		out = append(out, optionAgentDTO{Key: a.Key, Name: a.Name, Description: a.Description, Role: a.Role, Enabled: a.Enabled, Builtin: a.Builtin})
	}
	writeJSON(w, 200, map[string]any{"agents": out})
}

// GET /api/options/summary — the switches and counts the Dashboard, the LLM Recording page and the Tasks page read.
// The writes stay administrator-only (PUT /api/settings).
func (s *Server) optionsSummary(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	concOn, concLimit := s.m.ConcurrencyLimit()
	if concLimit == 0 {
		concLimit = defaultConcurrencyLimit
	}
	counts := map[string]int{}
	if ags, err := pg.ListAgents(); err == nil {
		counts["agents"] = len(ags)
	}
	if ms, err := pg.ListMCP(); err == nil {
		counts["mcp_servers"] = len(ms)
	}
	if ts, err := pg.ListTools(); err == nil {
		counts["tools"] = len(ts)
		enabled := 0
		for _, t := range ts {
			if t.Enabled {
				enabled++
			}
		}
		counts["tools_enabled"] = enabled
	}
	counts["skills"] = countSkillDirs(s.skillDir)
	writeJSON(w, 200, map[string]any{
		"traffic_capture":          s.m.TrafficEnabled(),
		"llm_record":               s.m.LLMRecordEnabled(),
		"task_concurrency_enabled": concOn,
		"task_concurrency_limit":   concLimit,
		"counts":                   counts,
	})
}

// countSkillDirs counts the skill directories (one per skill) without reading their content.
func countSkillDirs(dir string) int {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	n := 0
	for _, e := range entries {
		if e.IsDir() {
			n++
		}
	}
	return n
}
