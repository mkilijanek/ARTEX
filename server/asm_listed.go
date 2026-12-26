package server

import (
	"fmt"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// Listed owned IP literals of a run (ADR 0022 section 2.4, "C7 listed record for an owned IP literal", owner decisions on
// #386 of 2026-12-23, Q1 to Q5).
//
// asm_record_asset records an owned IP literal in the run's buffer: the address belongs to the defined scope. That is
// all a listing says. It is not presence: the literal is present only from the run's first stored observation of it
// (an open port, a service, a TLS handshake, an HTTP answer; asmNoteObserved), which starts its presence epoch, so its
// first_seen in assets.json is that observation's time, never the listing's. A literal the run listed without observing
// it is in no artifact of the run (assets.json, changes.json, the live view), is no new asset and no miss: Diff carries
// a baseline entry of it unchanged (asm.DiffOptions.Listed). The listing itself, with its time, is stored apart from
// the observations, once, in the finalize transaction (db.ASMRunTx.RecordListed): every owned literal the run recorded,
// observed or not. The listing feeds no coverage entry, no probe plan, no scope decision and no finding.

// asmListedSource is the source of a stored listing: the tool that recorded the literal.
const asmListedSource = "asm_record_asset"

// asmWriteListed stores, in the finalize transaction t, every owned IP literal of the run's buffer cur with its listing
// time (the time it was first recorded in the run). An error leaves the transaction to roll back.
func (s *Server) asmWriteListed(t *db.ASMRunTx, cur []asm.Asset) error {
	if _, err := t.RecordListed(asmListedSource, asmListedInputs(cur)); err != nil {
		return fmt.Errorf("store the run's listed addresses: %w", err)
	}
	return nil
}

// asmListedInputs are the listings of the run's buffer cur: every owned IP literal, with the time it was first recorded.
func asmListedInputs(cur []asm.Asset) []db.ASMListedInput {
	var in []db.ASMListedInput
	for _, a := range cur {
		if asm.IsOwnedIPLiteral(a) {
			in = append(in, db.ASMListedInput{Address: a.Key(), ListedAt: a.FirstSeen})
		}
	}
	return in
}

// asmProjectedListed are the keys of the addresses a run listed that its projection has no asset for: listed without a
// qualifying observation, the durable counterpart of the buffer's listed literals (asm.DiffOptions.Listed).
func asmProjectedListed(listed []db.ASMRunListed, assets []asm.Asset) []string {
	have := map[string]bool{}
	for _, a := range assets {
		have[a.Key()] = true
	}
	var out []asm.Asset
	for _, l := range listed {
		a := asm.Asset{Host: l.Address, Ownership: asm.OwnershipOwned}
		if !have[a.Key()] {
			out = append(out, a)
		}
	}
	return asm.ListedKeys(out)
}
