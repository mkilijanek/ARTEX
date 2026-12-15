package server

import (
	"context"
	"log"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/mkilijanek/artex/asm"
)

// Finding check mapping (#468 [ASM-CORE-F3], ADR 0022 C1 and C2).
//
// Every finding is reported by the model (asm_record_finding). A finding becomes resolvable by coverage only when the
// server can tie it to a deterministic check that observed it in this run: asmFindingCheck stores that check and its
// exact coverage target in the finding (asm.Finding.Coverage, findings.json), and the next runs' diffs resolve the
// finding only after RemovalAfterRuns qualifying misses of that check on that target (asm.Diff).
//
//   - Tie. The finding names a TCP port, its class has a capable check (asm.FindingChecks), and this run's coverage
//     manifest has an entry of that check for an endpoint of the asset on that port, keyed exactly as the tool keys it
//     (asmEndpointTarget: the asset, one of its recorded addresses, the port, and the scheme for http and path), with a
//     positive observation (an ok attempt). The most specific capable check with such an entry is taken.
//   - No tie. No port, a UDP port, a class no check re-tests, no observing entry, or several observing targets of that
//     check (the finding could be about either): no mapping. The finding is then carried over as no_target and never
//     resolved by coverage. Nothing is inferred for a finding later: a finding keeps the mapping of the run that last
//     reported it, and a finding written before #468 has none.
//   - Producer. Every finding is judged by the model (asm.FindingProducerModel): no check emits a finding by itself, so
//     no class is asm.FindingProducerCheck today. A clean run of the check proves nothing about such a finding unless
//     the model looked at the check's result again (ADR 0022 C1): a miss counts only when an ok or empty attempt of
//     the (check, target) in that run came from a model-driven tool call (asmModelAttempt). An attempt of the
//     deterministic executor (evidence "work-..." or "scan-...", asm_fingerprint.go and asm_discovery.go) or one without
//     an evidence reference never does: an executor-only or LLM-off run carries the finding over unchanged, as
//     unverified producer_not_run.
//   - Identity. The mapping is an attribute; the finding id (asm.Fingerprint) is unchanged.

// asmFindingCheck is the check mapping of a finding of class on port/proto of asset a in a run of schedule scheduleID
// whose coverage manifest is man, or nil when the finding cannot be tied to one check target (see above).
func asmFindingCheck(scheduleID int64, a asm.Asset, class asm.FindingClass, port int, proto string, man asm.CoverageManifest) *asm.FindingCheck {
	if port < 1 || port > 65535 || (strings.TrimSpace(proto) != "" && !strings.EqualFold(strings.TrimSpace(proto), "tcp")) {
		return nil
	}
	var ips []netip.Addr
	for _, s := range a.IPs {
		if ip, err := netip.ParseAddr(strings.TrimSpace(s)); err == nil && ip.Zone() == "" && !slices.Contains(ips, ip.Unmap()) {
			ips = append(ips, ip.Unmap())
		}
	}
	if _, lit, ok := asm.NormalizeHost(a.Host); ok && lit.IsValid() && !slices.Contains(ips, lit.Unmap()) {
		ips = append(ips, lit.Unmap())
	}
	host := a.Key()
	for _, check := range asm.FindingChecks(class) {
		schemes := []string{""}
		if check == asm.CheckHTTP || check == asm.CheckPath {
			schemes = []string{"http", "https"}
		}
		var targets []string
		for _, ip := range ips {
			for _, scheme := range schemes {
				k := asmEndpointTarget(scheduleID, host, ip, port, scheme)
				if k == "" || slices.Contains(targets, k) {
					continue
				}
				if e, ok := asmCovLookup(man, check, k); ok && e.Observed {
					targets = append(targets, k)
				}
			}
		}
		switch len(targets) {
		case 0:
			continue // the next, less specific capable check
		case 1:
			return &asm.FindingCheck{Version: asm.FindingCheckVersion, Class: class, Check: check, Target: targets[0], Producer: asm.FindingProducerModel}
		}
		return nil // ambiguous: the finding cannot be tied to one target
	}
	return nil
}

// asmModelToolUseRE is the form of the tool use id of a model's tool call, as the LLM provider issues it and the Norma
// SDK passes it through unchanged to actool.ToolContext.ToolUseID (asmTool): "toolu_..." (Anthropic) or "call_..."
// (OpenAI chat completions and responses), within asmEvidenceRefRE's characters and length.
var asmModelToolUseRE = regexp.MustCompile(`^(toolu|call)_[A-Za-z0-9_-]{1,120}$`)

// asmModelAttempt is asm.DiffOptions.ModelAttempt: whether a coverage attempt was made by a model-driven tool call. It is
// an allow-list: the attempt's evidence reference must be a model tool use id (asmModelToolUseRE), which the coverage of
// a model call carries (asmTool, asmCallCov.settle). Anything else is not the model's: the deterministic executors'
// references ("work-...", "scan-..." through asmGatedCall), an attempt without a reference, any other or future form
// (a deterministic caller with its own prefix), and the ids of a provider of another form, whose model findings then
// stay unresolved rather than risk a false resolution.
func asmModelAttempt(a asm.CoverageAttempt) bool {
	return asmModelToolUseRE.MatchString(a.Evidence)
}

// asmFindingCheckOf reads the run's coverage manifest and returns asmFindingCheck for the finding. A manifest that
// cannot be read leaves the finding unmapped (no_target): never resolved by coverage, never wrongly resolved.
func (s *Server) asmFindingCheckOf(ctx context.Context, ses *asmSession, a asm.Asset, class asm.FindingClass, port int, proto string) *asm.FindingCheck {
	if port < 1 || len(asm.FindingChecks(class)) == 0 {
		return nil // nothing to look up
	}
	man, err := s.m.pg.ASMRunCoverage(ctx, ses.run.ID)
	if err != nil {
		log.Printf("[asm] run=%d finding check mapping: %v; the finding stays unmapped (%s)", ses.run.ID, err, asm.AbsenceReasonNoTarget)
		return nil
	}
	return asmFindingCheck(ses.run.ScheduleID, a, class, port, proto, man)
}
