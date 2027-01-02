package server

import (
	"errors"
	"log"
	"net/http"
	"strings"

	"github.com/mkilijanek/artex/db"
)

// startDetectionAgent starts a run on the agent path: one run and one conversation, a second start while the run is
// active answers with the same run (202 then 200). The checks run before anything is created.
func (s *Server) startDetectionAgent(w http.ResponseWriter, r *http.Request, findingID int64, notes string) {
	pg := s.m.pg
	a, err := pg.GetAgentByKey(db.FindingDetectionAgentKey)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if a == nil || !a.Enabled {
		writeErr(w, 409, "the detection agent does not exist or is not enabled; configure detector under Agent management")
		return
	}
	// A binding under Agent management has no effect on this agent: the tool profile is fixed in code. The start is
	// still refused with the names, so that the configuration is not mistaken for what the agent can do.
	if foreign, err := s.detectorForeignBindings(a); err != nil {
		writeErr(w, 500, err.Error())
		return
	} else if len(foreign) > 0 {
		writeErr(w, 409, "the detection agent runs under a fixed tool profile and cannot use bound tools, skills or MCP servers; unbind: "+strings.Join(foreign, ", "))
		return
	}
	if _, err := s.chatAgentFor(&db.Conversation{AgentKey: a.Key}); err != nil {
		writeErr(w, 503, err.Error())
		return
	}
	proxies, err := s.detectionLLMProxies(a.Key)
	if err != nil {
		// An unread route may be the recording proxy, which would record the key and the prompts: refuse.
		log.Printf("[detect] the model route of agent %q could not be checked: %v", a.Key, err)
		writeErr(w, 503, "the LLM route of the detection agent could not be checked; nothing was started")
		return
	}
	for _, proxy := range proxies {
		if proxyIsRecording(proxy, s.det.recordingProxy()) {
			writeErr(w, 409, "the LLM profile routes through the traffic recording proxy and cannot be used for detection")
			return
		}
	}
	if s.ctx.Err() != nil {
		writeErr(w, 503, "server is shutting down")
		return
	}
	run, c, created, err := pg.CreateFindingDetection(r.Context(), db.CreateDetectionInput{FindingID: findingID, Path: "agent", Notes: notes})
	var limit *db.DetectionLimitError
	switch {
	case errors.Is(err, db.ErrFindingNotFound):
		writeErr(w, 404, "finding not found")
		return
	case errors.As(err, &limit):
		writeErr(w, 400, err.Error())
		return
	case errors.Is(err, db.ErrDetectionRunLimit), errors.Is(err, db.ErrDetectionArchiveActive):
		writeErr(w, 409, err.Error())
		return
	case err != nil:
		writeErr(w, 500, err.Error())
		return
	}
	code := http.StatusOK
	if created {
		code = http.StatusAccepted
		busyKey := s.convBusyKey(c.ID)
		s.chatMu.Lock()
		s.chatBusy[busyKey] = true
		s.chatMu.Unlock()
		s.runConversation(c, db.DetectionInitialMessage(findingID, notes), busyKey)
	}
	writeJSON(w, code, run)
}

// detectionLLMProxies is every proxy a model call of agentKey's conversation can take: the selected profile's, or the
// running engine's and the active profile's, plus the failover pool members' where the pool applies.
func (s *Server) detectionLLMProxies(agentKey string) ([]string, error) {
	eff, err := s.effectiveProfileForAgent(agentKey, nil)
	if err != nil {
		return nil, err
	}
	// Read with their errors: a setting that cannot be read is not "off", the routes are then unknown.
	on := map[string]bool{}
	for _, key := range []string{settingLLMPoolOn, settingLLMPoolBindFallback} {
		v, ok, err := s.m.pg.GetSetting(key)
		if err != nil {
			return nil, err
		}
		on[key] = ok && (v == "true" || v == "1") // as db.GetBool
	}
	var proxies []string
	pooled := on[settingLLMPoolOn]
	if eff != nil {
		// A profile without a key gets this far only with the binding fall-back, whose members are checked below.
		cfg, _, err := s.loadProfileConfig(*eff)
		if err != nil && !errors.Is(err, errLLMProfileNoKey) {
			return nil, err
		}
		proxies = append(proxies, cfg.Proxy)
		pooled = pooled && on[settingLLMPoolBindFallback]
	} else {
		p, err := s.m.pg.ActiveProfile()
		if err != nil {
			return nil, err
		}
		if p != nil {
			proxies = append(proxies, p.Proxy)
		}
		if _, cfg, ok := s.globalProvider(); ok {
			proxies = append(proxies, cfg.Proxy)
		}
	}
	if pooled {
		members, err := s.m.pg.PoolProfiles()
		if err != nil {
			return nil, err
		}
		for _, p := range members {
			proxies = append(proxies, p.Proxy)
		}
	}
	return proxies, nil
}
