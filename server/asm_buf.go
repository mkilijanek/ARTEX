package server

import (
	"bytes"
	"context"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// asmRunBuf is the state of one running ASM run, kept in memory (ADR 0018 section 6: "buffer and write at the end").
// Phase 3 rewrote actions.log, assets.json and findings.json in the database on every tool call, a cost that grows with
// the square of the number of calls. The tools now change this buffer and the run's end writes the artifacts once.
// The counters stay in the database (a few bytes per call), so a run in progress still shows its progress.
//
// A buffer lives from the run's first tool call (or the runner's start) until the runner finishes the run. A server
// that dies in between loses it; the run is then failed as interrupted (asm_run.go).
type asmRunBuf struct {
	mu       sync.Mutex
	assets   []asm.Asset
	findings []asm.Finding
	classes  map[string]string // finding id -> finding class (asm.Finding has no class field; the findings table has vulnclass)
	log      []byte
	logCut   bool
	closed   bool                    // the run has been finalised: nothing more is recorded
	scans    map[string]*asmPortScan // host key -> what its port scans covered (#381); in memory only
	// observed maps the key of an owned IP literal to the time of the run's first stored observation of it (asmNoteObserved):
	// the start of its presence epoch. An owned literal without an entry is listed only (asm.SplitListed, ADR 0022 C7,
	// #386). A buffer rebuilt from the database reads it back from the run's stored observations.
	observed map[string]time.Time
	// Projection divergence detection (asm_divergence.go, review B1); in memory only, never an artifact input.
	// lastScan maps an address and port (asmScanKey) to what the run's last completed scan of that address found: true
	// open, false closed. diverged holds the keys of the values the run observed changed under one observation key.
	lastScan map[string]bool
	diverged map[string]bool
}

// noteEndpointScan records what a completed port scan of address ip found: ports maps a port to open (true) or closed
// (false); a port whose result says nothing (a cut dial, a timeout of a filtered host) is not in it. Nothing is recorded
// once the run is finalised.
func (b *asmRunBuf) noteEndpointScan(ip netip.Addr, ports map[int]bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed || !ip.IsValid() {
		return
	}
	if b.lastScan == nil {
		b.lastScan = map[string]bool{}
	}
	for p, open := range ports {
		if k, ok := asmScanKey(ip, p, "tcp"); ok {
			b.lastScan[k] = open
		}
	}
}

// noteDiverged records a value the run observed changed (asmNoteConflict). Nothing is recorded once the run is
// finalised.
func (b *asmRunBuf) noteDiverged(key string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return
	}
	if b.diverged == nil {
		b.diverged = map[string]bool{}
	}
	b.diverged[key] = true
}

// divergedLocked lists, sorted, the run's projection divergences (asm_divergence.go): the values it observed changed,
// and each stored port_open (open, asmProjection.open) whose address's last completed scan in the run found the port
// closed. The caller holds b.mu.
func (b *asmRunBuf) divergedLocked(open []asmOpenEndpoint) []string {
	var out []string
	for k := range b.diverged {
		out = append(out, k)
	}
	seen := map[string]bool{}
	for _, e := range open {
		k, ok := asmScanKey(e.ip, e.port, e.proto)
		if !ok {
			continue
		}
		if isOpen, scanned := b.lastScan[k]; !scanned || isOpen || seen[e.asset+" "+k] {
			continue
		}
		seen[e.asset+" "+k] = true
		out = append(out, e.asset+" "+k+": open in the projection, closed in the run's last scan of the address")
	}
	slices.Sort(out)
	return out
}

// noteObserved records that the run stored an observation of the owned IP literal key at at, keeping the earliest.
// Nothing is recorded once the run is finalised.
func (b *asmRunBuf) noteObserved(key string, at time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed || at.IsZero() {
		return
	}
	if b.observed == nil {
		b.observed = map[string]time.Time{}
	}
	if cur, ok := b.observed[key]; !ok || at.Before(cur) {
		b.observed[key] = at.UTC()
	}
}

// presentLocked applies the listed rule (asm.SplitListed) to what was recorded: the assets that are present (an owned IP
// literal only once the run observed it, with its first_seen at that observation) and the owned IP literals the run
// listed without observing them. Every artifact and diff input takes the present assets; the listed ones never appear
// in assets.json (owner decision on #386 of 2026-12-23, Q1).
func (b *asmRunBuf) presentLocked() (present, listed []asm.Asset) {
	return asm.SplitListed(b.assets, b.observed)
}

// presentSnapshot is snapshot with only the present assets (presentLocked): what assets.json shows of a running run.
func (b *asmRunBuf) presentSnapshot() asm.Snapshot {
	b.mu.Lock()
	defer b.mu.Unlock()
	present, _ := b.presentLocked()
	return asm.Snapshot{Assets: present, Findings: slices.Clone(b.findings)}
}

// asmPortScan is what the port scans of one host in a run covered: the ports whose dial completed, and whether any
// scan of the host stopped early (FILTERED, window, rate limit, stop). A stopped scan did not cover its port set (ADR
// 0022 C1, #428), so the host then names no scanned port at all, not even the ones it probed.
type asmPortScan struct {
	ports   map[int]bool
	stopped bool
}

// notePortScan records one finished port scan of host. Nothing is recorded once the run is finalised.
func (b *asmRunBuf) notePortScan(host string, ports []int, stopped bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return
	}
	if b.scans == nil {
		b.scans = map[string]*asmPortScan{}
	}
	sc := b.scans[host]
	if sc == nil {
		sc = &asmPortScan{ports: map[int]bool{}}
		b.scans[host] = sc
	}
	sc.stopped = sc.stopped || stopped
	for _, p := range ports {
		sc.ports[p] = true
	}
}

// scannedPortsLocked is asm.DiffOptions.ScannedPorts: the ports each host's scans covered, sorted, for every host none
// of whose scans stopped early. A buffer rebuilt after a restart has none: no port absence is then qualified.
func (b *asmRunBuf) scannedPortsLocked() map[string][]int {
	out := map[string][]int{}
	for host, sc := range b.scans {
		if sc.stopped {
			continue
		}
		ps := make([]int, 0, len(sc.ports))
		for p := range sc.ports {
			ps = append(ps, p)
		}
		slices.Sort(ps)
		out[host] = ps
	}
	return out
}

// asmLogCap is the size of actions.log kept in memory and stored (ADR 6: 16 MiB, then truncated with a flag).
const asmLogCap = db.ASMActionsLogMaxBytes

const asmLogCutMarker = "[actions.log is at its size cap; later lines were dropped]\n"

func (b *asmRunBuf) appendLog(line string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.logCut {
		return
	}
	if len(b.log)+len(line)+len(asmLogCutMarker) > asmLogCap {
		b.log = append(b.log, asmLogCutMarker...)
		b.logCut = true
		return
	}
	b.log = append(b.log, line...)
}

func (b *asmRunBuf) logBytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return bytes.Clone(b.log)
}

// snapshot is a copy of what was recorded.
func (b *asmRunBuf) snapshot() asm.Snapshot {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.snapshotLocked()
}

func (b *asmRunBuf) snapshotLocked() asm.Snapshot {
	return asm.Snapshot{Assets: slices.Clone(b.assets), Findings: slices.Clone(b.findings)}
}

// mutate runs fn on the recorded assets and findings under the buffer's lock. It refuses once the run is finalised.
func (b *asmRunBuf) mutate(fn func(assets *[]asm.Asset, findings *[]asm.Finding, classes map[string]string) error) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return refuse(asmReasonNotRunning, "the run has ended or has not started")
	}
	if b.classes == nil {
		b.classes = map[string]string{}
	}
	return fn(&b.assets, &b.findings, b.classes)
}

func (b *asmRunBuf) classOf(id string) string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.classes[id]
}

// asmBuf returns the buffer of a run, created on first use from whatever artifacts the run already has (a run built by
// a test, or one the buffer of which was lost) and closed at once when the run is no longer running.
func (s *Server) asmBuf(ctx context.Context, runID int64) (*asmRunBuf, error) {
	rt := s.asmRT()
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if b := rt.bufs[runID]; b != nil {
		return b, nil
	}
	if rt.bufs == nil {
		rt.bufs = map[int64]*asmRunBuf{}
	}
	if len(rt.bufs) > 64 {
		for id, b := range rt.bufs {
			b.mu.Lock()
			done := b.closed
			b.mu.Unlock()
			if done && !rt.active[id] {
				delete(rt.bufs, id)
			}
		}
	}
	b := &asmRunBuf{classes: map[string]string{}}
	run, err := s.m.pg.GetASMRun(ctx, runID)
	if err != nil {
		return nil, err
	}
	b.closed = run.Status != db.ASMRunRunning && run.Status != db.ASMRunQueued
	read := func(name string) []byte {
		a, err := s.m.pg.GetASMRunArtifact(ctx, runID, name)
		if err != nil || a.Truncated {
			return nil
		}
		return a.Content
	}
	if snap, err := asm.ParseSnapshot(read("assets.json"), read("findings.json")); err == nil {
		b.assets, b.findings = snap.Assets, snap.Findings
	}
	if !b.closed {
		// The presence epochs of the owned IP literals are the run's stored observations of them: the same rule as a
		// live buffer (asmNoteObserved), so a rebuilt buffer lists exactly what the durable model does.
		if b.observed, err = s.asmObservedLiterals(ctx, run.ScheduleID, runID); err != nil {
			return nil, err
		}
	}
	b.log = read("actions.log")
	if len(b.log) > asmLogCap {
		b.log, b.logCut = b.log[:asmLogCap], true
	}
	rt.bufs[runID] = b
	return b, nil
}

// asmDropBuf forgets the buffer of a finished run and closes its call ledger (asm_agent.go): a call that returns later
// is late and does not rebuild the buffer from the database.
func (s *Server) asmDropBuf(runID int64) {
	rt := s.asmRT()
	rt.mu.Lock()
	delete(rt.bufs, runID)
	delete(rt.covLost, runID)
	rt.mu.Unlock()
	rt.dropLedger(runID)
}

// asmFlush writes the buffered actions.log of a run to its artifact and, while the run is not finalised, assets.json and
// findings.json too. A finalised run's assets.json and findings.json were written by asmFinalize and must not be
// overwritten by a later buffer. It is the end of the runner's work for actions.log, and a read barrier for a test.
func (s *Server) asmFlush(ctx context.Context, runID int64) error {
	return s.asmFlushFiles(ctx, runID, true)
}

// asmFlushFiles is asmFlush; withAssets false leaves assets.json out (a run failed because its projection, the producer
// of assets.json, could not be built: the buffer's copy is not stored in its place, #386).
func (s *Server) asmFlushFiles(ctx context.Context, runID int64, withAssets bool) error {
	b, err := s.asmBuf(ctx, runID)
	if err != nil {
		return err
	}
	b.mu.Lock()
	present, _ := b.presentLocked()
	snap, closed := asm.Snapshot{Assets: present, Findings: slices.Clone(b.findings)}, b.closed
	logb := bytes.Clone(b.log)
	b.mu.Unlock()
	files := map[string][]byte{"actions.log": logb}
	if !closed {
		if files["assets.json"], err = asm.MarshalAssets(snap.Assets); err != nil {
			return err
		}
		if files["findings.json"], err = asm.MarshalFindings(snap.Findings); err != nil {
			return err
		}
		if !withAssets {
			delete(files, "assets.json")
		}
	}
	return s.m.pg.WithASMRun(ctx, runID, func(t *db.ASMRunTx) error {
		for name, content := range files {
			if _, err := t.PutArtifact(name, content); err != nil {
				return err
			}
		}
		return nil
	})
}
