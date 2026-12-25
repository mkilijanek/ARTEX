package asm

import (
	"slices"
	"time"
)

// Listed owned IP literals (ADR 0022 section 2.4, "C7 listed record for an owned IP literal", owner decisions on #386
// of 2026-12-23, Q1 to Q5).
//
// An owned IP literal (an address the guard classified as owned, recorded by asm_record_asset) is listed: the address
// belongs to the defined scope. Listing is scope membership only. It is not evidence of presence, not coverage, not a
// miss, and it has no effect on first_seen, last_seen, missed_runs, new_assets, removal or the resolution of a
// finding. The literal is present in a run only once the run made a qualifying observation of it (an open port, a
// service, a TLS handshake or an HTTP answer: the durable observations a probe writes for it); its presence epoch,
// and so its first_seen in assets.json when it is new, starts at the first such observation. Listing time and
// observation time are kept apart: the listing is stored in its own table, never in assets.json.
//
// One rule for both producers of the Diff input (Q4): the run's buffer (SplitListed) and the projection of the durable
// model (which has no row for a literal before its first qualifying observation).

// IsOwnedIPLiteral reports whether a is an owned asset whose host is an IP address.
func IsOwnedIPLiteral(a Asset) bool {
	if a.Ownership != OwnershipOwned {
		return false
	}
	_, ip, ok := NormalizeHost(a.Host)
	return ok && ip.IsValid()
}

// SplitListed applies the listed rule to a run's recorded assets. observed maps the key of an owned IP literal to the
// time of the run's first qualifying observation of it. An owned IP literal without an entry is listed only: it is
// returned in listed and left out of present. An owned IP literal with an entry is present, with FirstSeen set to that
// time (the start of its presence epoch). Every other asset is present unchanged. The input is not modified and the
// order of each output follows the input.
func SplitListed(assets []Asset, observed map[string]time.Time) (present, listed []Asset) {
	present = make([]Asset, 0, len(assets))
	for _, a := range assets {
		if !IsOwnedIPLiteral(a) {
			present = append(present, a)
			continue
		}
		at, ok := observed[a.Key()]
		if !ok || at.IsZero() {
			listed = append(listed, a)
			continue
		}
		a.FirstSeen = at.UTC()
		present = append(present, a)
	}
	return present, listed
}

// ListedKeys are the asset keys of listed, sorted and without duplicates: DiffOptions.Listed.
func ListedKeys(listed []Asset) []string {
	out := make([]string, 0, len(listed))
	for _, a := range listed {
		out = append(out, a.Key())
	}
	slices.Sort(out)
	return slices.Compact(out)
}
