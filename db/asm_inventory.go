package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/mkilijanek/artex/asm"
)

// Durable, schedule-scoped assets, endpoints and observations (migration 5015, issue #383 [ASM-CORE-M2], parent #246
// step 4, ADR 0022 decision 4).
//
// The layer is storage only: no route, no network operation, no scope decision. Keys are recomputed here with
// asm.AssetKey and asm.EndpointKey from the identities, so a caller cannot store a key that does not belong to the
// schedule and the identity it names. An observation carries only a fixed, typed set of fields per kind (numbers, enums,
// digests, addresses and host names), bounded to ASMObservationFieldsMaxBytes; anything else (headers, titles, banners,
// certificate text) stays behind the opaque evidence reference.
//
// Contract of RecordASMObservation:
//   - One transaction: the asset upsert, the endpoint upsert (for an endpoint observation) and the observation insert
//     commit together or not at all.
//   - Idempotent on replay: the observation key is (schedule, run, subject kind, subject key, kind, source) (migration
//     5023, issue #542). A delivery whose key exists with the same basis, fields, evidence reference and observed_at is a
//     no-op that writes nothing (Replay is true); the same key with other content is ErrASMObservationConflict and writes
//     nothing.
//   - Source-specific observations are kept side by side (ADR 0022 C7): another source's observation of the same subject
//     and kind in the same run is its own row, whether or not its content agrees, and neither row replaces the other.
//   - first_seen and last_seen of the asset and the endpoint only move outwards (LEAST/GREATEST), whatever the arrival
//     order. The classification of the asset (ownership, third_party, external_hosting) is an assumption of the server,
//     not an observation: it is taken from a delivery whose observed_at is at or after the stored last_seen, so an older,
//     out-of-order delivery never rolls it back.
//   - Observed evidence and inference are separate: the basis column is 'inferred' exactly for the hint kinds
//     (service_hint: a service name guessed from the port number, which is not proof) and 'observed' for every other kind.
//     The caller does not choose it.
//   - Concurrency: the deliveries of one schedule are serialized by a transaction-scoped advisory lock taken first; the
//     inventory rows follow. A transaction the database aborts as a deadlock or serialization failure is retried as a
//     whole, at most asmInventoryAttempts times, then fails with ErrASMInventoryAborted.
//   - Only a running run is written (#386, owner decision 5 of 2026-12-24). Under the schedule lock the run row is locked
//     FOR SHARE and its status checked in the same transaction (lockASMRunRunning). A queued, ended (complete, partial,
//     failed) or skipped run is ErrASMRunNotRunning and nothing is written: no observation, and no asset or endpoint
//     upsert. A write racing finalize either commits before finalize locks the run (and is part of the run) or waits for
//     finalize to commit and is then refused. A refused write is an error, never a replay and never coverage.
//   - Trust: like the API inventory, the repository is not an authority for authorization or coverage. The caller (the
//     gated ASM path, #384) must have authorized the target before it records what it saw.

// ASMObservationConflictError is ErrASMObservationConflict (errors.Is) with the fields of the observation stored under
// the key (as the database reads them back: numbers are float64; nil when they cannot be decoded). A caller compares the
// two to tell a repeat that differs only in time or evidence reference from a changed value (review B1 on #386).
type ASMObservationConflictError struct {
	Stored map[string]any
}

func (e *ASMObservationConflictError) Error() string { return ErrASMObservationConflict.Error() }

func (e *ASMObservationConflictError) Unwrap() error { return ErrASMObservationConflict }

var (
	// ErrASMObservationInvalid: the input is not a valid, sanitized observation (unknown kind, a field that is not
	// allow-listed for the kind, a value out of bounds, fields over the byte cap, a bad identity or evidence reference).
	ErrASMObservationInvalid = errors.New("asm inventory: invalid observation")
	// ErrASMObservationConflict: the observation key (the same source's observation of the subject and kind in the run)
	// exists with other content.
	ErrASMObservationConflict = errors.New("asm inventory: conflicting observation")
	// An ErrASMObservationConflict from RecordASMObservation is an *ASMObservationConflictError, which carries the fields
	// of the observation the run already stored under the key.
	// ErrASMInventoryNotFound: the schedule does not exist, or the run does not belong to the schedule.
	ErrASMInventoryNotFound = errors.New("asm inventory: schedule or run not found")
	// ErrASMInventoryAborted: the database aborted the transaction on every attempt. Nothing was written.
	ErrASMInventoryAborted = errors.New("asm inventory: write aborted by the database after retries")
)

const (
	// ASMObservationFieldsMaxBytes bounds the canonical JSON encoding of the fields of one observation. The column has a
	// wider backstop (2048 bytes of the jsonb text form, which adds spaces).
	ASMObservationFieldsMaxBytes = 1024

	asmInventoryAttempts = 3
	// asmInventoryLockClass is the first key of the advisory lock that serializes the writes of one schedule ("ASMI").
	asmInventoryLockClass = 0x41534d49

	asmMaxAddrs = 32

	// ASMObservationMaxOmittedAddrs bounds the omitted field of a dns_a or dns_aaaa observation: the addresses of one
	// family the resolution returned beyond the stored set (at most 32, and within ASMObservationFieldsMaxBytes). A DNS
	// message is at most 65,535 bytes and an A record takes at least 16 of them, so a larger count is implausible.
	ASMObservationMaxOmittedAddrs = 4096
)

var (
	asmSourceRE   = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)
	asmServiceRE  = regexp.MustCompile(`^[a-z0-9][a-z0-9._+-]{0,63}$`)
	asmProductRE  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._+/-]{0,127}$`)
	asmVersionRE  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+~:-]{0,63}$`)
	asmTLSVersion = map[string]bool{"TLS1.0": true, "TLS1.1": true, "TLS1.2": true, "TLS1.3": true}
)

// asmFieldRule validates one allow-listed field and returns its canonical value.
type asmFieldRule func(v any) (any, bool)

// asmKindSpec is the fixed definition of an observation kind: its subject, its basis and its allow-listed fields
// (required fields are named in required).
type asmKindSpec struct {
	subject  string // asset|endpoint
	basis    string // observed|inferred
	fields   map[string]asmFieldRule
	required []string
}

// asmObservationKinds is the closed set of observation kinds; the migration's CHECK has the same list.
var asmObservationKinds = map[string]asmKindSpec{
	// omitted (#386, owner decision D3-a of 2026-12-24): how many distinct addresses of the family the resolution returned
	// beyond the stored addrs, which the writer truncated to the limit; absent (every observation before it) means the
	// set is complete. Never 0: a complete set carries no field. addrs may be empty only with omitted (D3-a.2): every
	// address of the family was left out, which states that the family is incomplete, never presence, absence, coverage
	// or a name that does not exist (asmCheckAddrs).
	"dns_a":        {subject: "asset", basis: "observed", fields: map[string]asmFieldRule{"addrs": asmAddrList(true), "omitted": asmIntRule(1, ASMObservationMaxOmittedAddrs)}, required: []string{"addrs"}},
	"dns_aaaa":     {subject: "asset", basis: "observed", fields: map[string]asmFieldRule{"addrs": asmAddrList(false), "omitted": asmIntRule(1, ASMObservationMaxOmittedAddrs)}, required: []string{"addrs"}},
	"dns_cname":    {subject: "asset", basis: "observed", fields: map[string]asmFieldRule{"target": asmHostRule}, required: []string{"target"}},
	"ct_name":      {subject: "asset", basis: "observed", fields: map[string]asmFieldRule{}},
	"port_open":    {subject: "endpoint", basis: "observed", fields: map[string]asmFieldRule{}},
	"service":      {subject: "endpoint", basis: "observed", fields: map[string]asmFieldRule{"name": asmMatch(asmServiceRE), "product": asmMatch(asmProductRE), "version": asmMatch(asmVersionRE)}, required: []string{"name"}},
	"service_hint": {subject: "endpoint", basis: "inferred", fields: map[string]asmFieldRule{"name": asmMatch(asmServiceRE)}, required: []string{"name"}},
	"tls":          {subject: "endpoint", basis: "observed", fields: map[string]asmFieldRule{"fingerprint": asmMatch(apiDigestRE), "not_after": asmTimeRule, "protocols": asmTLSProtocols, "ciphers": asmTLSCiphers, "san_count": asmIntRule(0, 10000)}},
	// http: status is the response to the requested URL (the root); final_status, optional (#386 owner decision D1 of
	// 2026-12-25), the status of the final same-host hop after redirects. An observation without final_status (every
	// earlier one) holds the final status only when redirect_count is 0. No redirect URL is stored (ADR 0022 C7).
	"http": {subject: "endpoint", basis: "observed", fields: map[string]asmFieldRule{"status": asmIntRule(100, 599), "redirect_count": asmIntRule(0, 20),
		"final_status": asmIntRule(100, 599)}, required: []string{"status"}},
}

func asmMatch(re *regexp.Regexp) asmFieldRule {
	return func(v any) (any, bool) {
		s, ok := v.(string)
		return s, ok && re.MatchString(s)
	}
}

func asmIntRule(lo, hi int64) asmFieldRule {
	return func(v any) (any, bool) {
		var n int64
		switch x := v.(type) {
		case int:
			n = int64(x)
		case int64:
			n = x
		case float64:
			if x != math.Trunc(x) || math.IsInf(x, 0) || x < float64(lo) || x > float64(hi) {
				return nil, false
			}
			n = int64(x)
		case json.Number:
			i, err := x.Int64()
			if err != nil {
				return nil, false
			}
			n = i
		default:
			return nil, false
		}
		return n, n >= lo && n <= hi
	}
}

func asmHostRule(v any) (any, bool) {
	s, ok := v.(string)
	if !ok {
		return nil, false
	}
	h, _, ok := asm.NormalizeHost(s)
	return h, ok && len(h) <= 255
}

func asmTimeRule(v any) (any, bool) {
	s, ok := v.(string)
	if !ok {
		return nil, false
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return nil, false
	}
	return t.UTC().Format(time.RFC3339), true
}

func asmStrings(v any) ([]string, bool) {
	switch x := v.(type) {
	case []string:
		return x, true
	case []any:
		out := make([]string, 0, len(x))
		for _, e := range x {
			s, ok := e.(string)
			if !ok {
				return nil, false
			}
			out = append(out, s)
		}
		return out, true
	}
	return nil, false
}

// asmAddrList accepts 0..asmMaxAddrs IP addresses of one family, without a zone, and returns them in canonical form. An
// empty list is valid only with an omitted count (asmCheckAddrs).
func asmAddrList(v4 bool) asmFieldRule {
	return func(v any) (any, bool) {
		in, ok := asmStrings(v)
		if !ok || len(in) > asmMaxAddrs {
			return nil, false
		}
		out := make([]string, 0, len(in))
		for _, s := range in {
			a, err := netip.ParseAddr(s)
			if err != nil || a.Zone() != "" {
				return nil, false
			}
			a = a.Unmap()
			if a.Is4() != v4 {
				return nil, false
			}
			out = append(out, a.String())
		}
		return out, true
	}
}

func asmTLSProtocols(v any) (any, bool) {
	in, ok := asmStrings(v)
	if !ok || len(in) > len(asmTLSVersion) {
		return nil, false
	}
	for _, s := range in {
		if !asmTLSVersion[s] {
			return nil, false
		}
	}
	return in, true
}

// asmTLSCipherRE is one negotiated suite of a protocol version: the version and the suite's standard name
// (crypto/tls.CipherSuiteName, or its 0xXXXX form for a suite Go does not name). A fixed vocabulary, no certificate or
// server text.
var asmTLSCipherRE = regexp.MustCompile(`^TLS1\.[0-3] (TLS_[A-Z0-9_]{1,64}|0x[0-9A-F]{4})$`)

// asmTLSCiphers is the suite each accepted protocol version negotiated, at most one per version.
func asmTLSCiphers(v any) (any, bool) {
	in, ok := asmStrings(v)
	if !ok || len(in) > len(asmTLSVersion) {
		return nil, false
	}
	seen := map[string]bool{}
	for _, s := range in {
		if !asmTLSCipherRE.MatchString(s) {
			return nil, false
		}
		ver, _, _ := strings.Cut(s, " ")
		if !asmTLSVersion[ver] || seen[ver] {
			return nil, false
		}
		seen[ver] = true
	}
	return in, true
}

// ASMAssetInput is the asset an observation is about: the host and the server's classification of it.
type ASMAssetInput struct {
	Host            string
	Ownership       string // asm.OwnershipOwned or asm.OwnershipUnverified
	ThirdParty      bool
	ExternalHosting bool
}

// ASMEndpointInput is the endpoint an endpoint observation is about (see asm.EndpointIdentity).
type ASMEndpointInput struct {
	IP        netip.Addr
	Port      int
	Transport string // tcp|udp
	Scheme    string // ''|http|https
	VHost     string
}

// ASMObservationInput is one observation of one run. Endpoint is nil for an asset observation.
type ASMObservationInput struct {
	ScheduleID  int64
	RunID       int64
	Asset       ASMAssetInput
	Endpoint    *ASMEndpointInput
	Kind        string
	Source      string // the check or provider that produced it, [a-z0-9_]{1,64}
	Fields      map[string]any
	EvidenceRef string // opaque reference of the restricted evidence, never evidence content
	ObservedAt  time.Time
}

// ASMObservationResult names the keys the observation was stored under.
type ASMObservationResult struct {
	AssetKey    string
	EndpointKey string // empty for an asset observation
	Replay      bool   // the exact observation was already stored; nothing was written
}

type asmPrepared struct {
	in          ASMObservationInput
	spec        asmKindSpec
	host        string
	assetKey    string
	endpointKey string
	ip          string
	vhost       string
	fields      []byte
	observedAt  time.Time
}

// prepareASMObservation validates the input completely before any database access.
func prepareASMObservation(in ASMObservationInput) (*asmPrepared, error) {
	bad := func(what string) error { return fmt.Errorf("%w: %s", ErrASMObservationInvalid, what) }
	p := &asmPrepared{in: in}
	if in.ScheduleID <= 0 || in.RunID <= 0 {
		return nil, bad("schedule or run")
	}
	spec, ok := asmObservationKinds[in.Kind]
	if !ok {
		return nil, bad("unknown kind")
	}
	p.spec = spec
	if !asmSourceRE.MatchString(in.Source) {
		return nil, bad("source")
	}
	if !apiEvidence.MatchString(in.EvidenceRef) {
		return nil, bad("evidence reference")
	}
	if in.ObservedAt.IsZero() {
		return nil, bad("observed_at")
	}
	// The column has microsecond precision; comparing a replay needs the stored value.
	p.observedAt = in.ObservedAt.UTC().Truncate(time.Microsecond)
	if in.Asset.Ownership != asm.OwnershipOwned && in.Asset.Ownership != asm.OwnershipUnverified {
		return nil, bad("ownership")
	}
	if in.Asset.Ownership == asm.OwnershipOwned && (in.Asset.ThirdParty || in.Asset.ExternalHosting) {
		return nil, bad("an owned asset cannot be third party or externally hosted")
	}
	key, err := asm.AssetKey(in.ScheduleID, in.Asset.Host)
	if err != nil {
		return nil, bad("asset host")
	}
	h, _, _ := asm.NormalizeHost(in.Asset.Host)
	if len(h) > 255 {
		return nil, bad("asset host")
	}
	p.assetKey, p.host = key, h
	if (spec.subject == "endpoint") != (in.Endpoint != nil) {
		return nil, bad("the kind does not match the subject")
	}
	if e := in.Endpoint; e != nil {
		ek, err := asm.EndpointKey(asm.EndpointIdentity{ScheduleID: in.ScheduleID, AssetKey: key, IP: e.IP, Port: e.Port,
			Transport: e.Transport, Scheme: e.Scheme, VHost: e.VHost})
		if err != nil {
			return nil, bad("endpoint identity")
		}
		p.endpointKey = ek
		p.ip = e.IP.Unmap().String()
		if e.VHost != "" {
			// EndpointKey accepted it, so it normalizes.
			p.vhost, _, _ = asm.NormalizeHost(e.VHost)
			if len(p.vhost) > 255 {
				return nil, bad("endpoint virtual host")
			}
		}
	}
	canon := make(map[string]any, len(in.Fields))
	for name, v := range in.Fields {
		rule, ok := spec.fields[name]
		if !ok {
			return nil, bad("field " + name + " is not allowed for " + in.Kind)
		}
		cv, ok := rule(v)
		if !ok {
			return nil, bad("field " + name)
		}
		canon[name] = cv
	}
	for _, name := range spec.required {
		if _, ok := canon[name]; !ok {
			return nil, bad("missing field " + name)
		}
	}
	if !asmCheckAddrs(in.Kind, canon) {
		return nil, bad("field addrs: empty without an omitted count")
	}
	b, err := json.Marshal(canon)
	if err != nil {
		return nil, bad("fields")
	}
	if len(b) > ASMObservationFieldsMaxBytes {
		return nil, bad("fields over the byte cap")
	}
	p.fields = b
	return p, nil
}

// RecordASMObservation stores one observation and upserts its asset (and endpoint) in one transaction. See the contract
// at the top of this file.
func (d *DB) RecordASMObservation(ctx context.Context, in ASMObservationInput) (ASMObservationResult, error) {
	p, err := prepareASMObservation(in)
	if err != nil {
		return ASMObservationResult{}, err
	}
	for attempt := 1; ; attempt++ {
		res, err := d.recordASMObservationOnce(ctx, p)
		if err == nil || !apiRetryable(err) || ctx.Err() != nil {
			return res, err
		}
		if attempt >= asmInventoryAttempts {
			return ASMObservationResult{}, fmt.Errorf("%w (%d attempts): %v", ErrASMInventoryAborted, attempt, err)
		}
		select {
		case <-ctx.Done():
			return ASMObservationResult{}, ctx.Err()
		case <-time.After(time.Duration(attempt) * 20 * time.Millisecond):
		}
	}
}

func (d *DB) recordASMObservationOnce(ctx context.Context, p *asmPrepared) (res ASMObservationResult, err error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return ASMObservationResult{}, err
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()
	// Lock order: the schedule advisory lock, then the run row (FOR SHARE), then the asset, the endpoint and the
	// observation rows.
	if err = lockASMInventory(ctx, tx, p.in.ScheduleID); err != nil {
		return ASMObservationResult{}, err
	}
	if err = lockASMRunRunning(ctx, tx, p.in.ScheduleID, p.in.RunID); err != nil {
		return ASMObservationResult{}, err
	}
	if res, err = recordASMObservationTx(ctx, tx, p); err != nil {
		return res, err
	}
	err = tx.Commit()
	if err != nil {
		err = mapASMInventoryError(err)
	}
	return res, err
}

// lockASMInventory takes the transaction-scoped advisory lock that serializes the inventory writes of one schedule.
func lockASMInventory(ctx context.Context, tx *sql.Tx, scheduleID int64) error {
	_, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1, $2)`, int32(asmInventoryLockClass), int32(scheduleID))
	return err
}

// lockASMRunRunning locks the run row of the schedule FOR SHARE and refuses a run that is not running (#386, owner
// decision 5 of 2026-12-24): ErrASMInventoryNotFound when the run does not exist or belongs to another schedule,
// ErrASMRunNotRunning when it is queued, ended or skipped. The lock is held until tx ends, so the check and the write are
// atomic: FOR SHARE conflicts with finalize's FOR UPDATE (db.WithASMRun) and with the plain UPDATE of FailASMRun. A
// write that holds the lock first commits before the run can end, and is part of the run; a write that waits re-reads
// the ended row after the end committed (READ COMMITTED) and is refused. No row is stored for a run that has ended.
func lockASMRunRunning(ctx context.Context, tx *sql.Tx, scheduleID, runID int64) error {
	var status string
	err := tx.QueryRowContext(ctx, `SELECT status FROM asm_runs WHERE id = $1 AND schedule_id = $2 FOR SHARE`, runID, scheduleID).Scan(&status)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return ErrASMInventoryNotFound
	case err != nil:
		return err
	case status != ASMRunRunning:
		return fmt.Errorf("%w (run %d is %s)", ErrASMRunNotRunning, runID, status)
	}
	return nil
}

// recordASMObservationTx writes one prepared observation in tx, which holds the schedule's inventory lock. It neither
// commits nor rolls back: on an error the caller must roll back. It does not check the run's status: RecordASMObservation
// does (lockASMRunRunning), and the legacy import writes the history of ended runs on purpose.
func recordASMObservationTx(ctx context.Context, tx *sql.Tx, p *asmPrepared) (res ASMObservationResult, err error) {
	in := p.in
	res = ASMObservationResult{AssetKey: p.assetKey, EndpointKey: p.endpointKey}
	subjectKey := p.assetKey
	var endpointKey *string
	if p.endpointKey != "" {
		subjectKey = p.endpointKey
		endpointKey = &p.endpointKey
	}
	var runOK bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM asm_runs WHERE id = $1 AND schedule_id = $2)`, in.RunID, in.ScheduleID).Scan(&runOK); err != nil {
		return res, err
	}
	if !runOK {
		err = ErrASMInventoryNotFound
		return res, err
	}
	var same bool
	var storedFields []byte
	switch qerr := tx.QueryRowContext(ctx, `SELECT basis = $6 AND fields = $8::jsonb AND evidence_ref = $9 AND observed_at = $10, fields
FROM asm_observations WHERE schedule_id = $1 AND run_id = $2 AND subject_kind = $3 AND subject_key = $4 AND kind = $5 AND source = $7`,
		in.ScheduleID, in.RunID, p.spec.subject, subjectKey, in.Kind, p.spec.basis, in.Source, string(p.fields), in.EvidenceRef, p.observedAt).Scan(&same, &storedFields); {
	case qerr == nil:
		if !same {
			ce := &ASMObservationConflictError{}
			if json.Unmarshal(storedFields, &ce.Stored) != nil {
				ce.Stored = nil
			}
			err = ce
			return res, err
		}
		res.Replay = true // nothing was written
		return res, nil
	case !errors.Is(qerr, sql.ErrNoRows):
		err = qerr
		return res, err
	}
	// The classification follows the newest delivery; first/last seen only move outwards.
	if _, err = tx.ExecContext(ctx, `INSERT INTO asm_assets AS a (schedule_id, asset_key, host, ownership, third_party, external_hosting, first_seen, last_seen)
VALUES ($1, $2, $3, $4, $5, $6, $7, $7)
ON CONFLICT (schedule_id, asset_key) DO UPDATE SET
  ownership        = CASE WHEN EXCLUDED.last_seen >= a.last_seen THEN EXCLUDED.ownership ELSE a.ownership END,
  third_party      = CASE WHEN EXCLUDED.last_seen >= a.last_seen THEN EXCLUDED.third_party ELSE a.third_party END,
  external_hosting = CASE WHEN EXCLUDED.last_seen >= a.last_seen THEN EXCLUDED.external_hosting ELSE a.external_hosting END,
  first_seen       = LEAST(a.first_seen, EXCLUDED.first_seen),
  last_seen        = GREATEST(a.last_seen, EXCLUDED.last_seen)`,
		in.ScheduleID, p.assetKey, p.host, in.Asset.Ownership, in.Asset.ThirdParty, in.Asset.ExternalHosting, p.observedAt); err != nil {
		return res, mapASMInventoryError(err)
	}
	if e := in.Endpoint; e != nil {
		if _, err = tx.ExecContext(ctx, `INSERT INTO asm_endpoints AS e (schedule_id, endpoint_key, asset_key, ip, port, transport, scheme, vhost, first_seen, last_seen)
VALUES ($1, $2, $3, $4::inet, $5, $6, $7, $8, $9, $9)
ON CONFLICT (schedule_id, endpoint_key) DO UPDATE SET
  first_seen = LEAST(e.first_seen, EXCLUDED.first_seen),
  last_seen  = GREATEST(e.last_seen, EXCLUDED.last_seen)`,
			in.ScheduleID, p.endpointKey, p.assetKey, p.ip, e.Port, e.Transport, e.Scheme, p.vhost, p.observedAt); err != nil {
			return res, mapASMInventoryError(err)
		}
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO asm_observations (schedule_id, run_id, subject_kind, subject_key, kind, asset_key, endpoint_key, basis, source, fields, evidence_ref, observed_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::jsonb, $11, $12)`,
		in.ScheduleID, in.RunID, p.spec.subject, subjectKey, in.Kind, p.assetKey, endpointKey, p.spec.basis, in.Source, string(p.fields), in.EvidenceRef, p.observedAt); err != nil {
		return res, mapASMInventoryError(err)
	}
	return res, nil
}

// mapASMInventoryError turns a foreign key violation (a schedule or run that does not exist or belongs elsewhere) into
// ErrASMInventoryNotFound and leaves the others.
func mapASMInventoryError(err error) error {
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.Code == "23503" {
		return ErrASMInventoryNotFound
	}
	return err
}

// ---- read side (#386 [ASM-CORE-M3], ADR 0022 C7) ---------------------------------------------------------------------

// ASMRunObservation is one stored observation of a run, with the asset (and endpoint) it is about: the input of the
// assets.json projection (server/asm_projection.go). The asset classification and its first/last seen are the
// schedule-wide values of the asset row, not of this run. Endpoint fields are zero for an asset observation.
type ASMRunObservation struct {
	Host            string
	Ownership       string
	ThirdParty      bool
	ExternalHosting bool
	AssetFirstSeen  time.Time
	AssetLastSeen   time.Time

	EndpointKey string // empty for an asset observation
	IP          netip.Addr
	Port        int
	Transport   string
	Scheme      string
	VHost       string

	Kind        string
	Basis       string // observed|inferred
	Source      string
	Fields      map[string]any
	EvidenceRef string
	ObservedAt  time.Time
}

// ListASMRunObservations returns the observations of one run of a schedule in a fixed order (host, kind, endpoint key,
// then source in byte order, so that the rows of several sources for one subject and kind come in the same order on
// every read, #542). Every source's row is returned. A run of another schedule has none.
func (d *DB) ListASMRunObservations(ctx context.Context, scheduleID, runID int64) ([]ASMRunObservation, error) {
	return listASMRunObservations(ctx, d, scheduleID, runID)
}

// RunObservations is ListASMRunObservations of the locked run, read in its transaction (the producer of assets.json,
// server asmFinalize, #386). RecordASMObservation locks the run row FOR SHARE and checks its status
// (lockASMRunRunning), which conflicts with the FOR UPDATE this transaction holds: a write of this run either committed
// before the lock was granted (and is read here) or waits for this transaction to end and is then refused with
// ErrASMRunNotRunning, because the run has ended (#612, owner decision 5): it is never stored for the ended run, not
// merely left out of this read. The read is one consistent cut of the run's observations. The schedule's inventory
// lock is deliberately not taken here: a waiting writer holds it.
func (t *ASMRunTx) RunObservations() ([]ASMRunObservation, error) {
	return listASMRunObservations(t.ctx, t.tx, t.Run.ScheduleID, t.Run.ID)
}

// asmQuerier is what *DB and *sql.Tx share for a read of several rows, so a read is one statement in both.
type asmQuerier interface {
	asmRowQuerier
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

func listASMRunObservations(ctx context.Context, q asmQuerier, scheduleID, runID int64) ([]ASMRunObservation, error) {
	rows, err := q.QueryContext(ctx, `SELECT a.host, a.ownership, a.third_party, a.external_hosting, a.first_seen, a.last_seen,
  COALESCE(o.endpoint_key, ''), COALESCE(host(e.ip), ''), COALESCE(e.port, 0), COALESCE(e.transport, ''), COALESCE(e.scheme, ''),
  COALESCE(e.vhost, ''), o.kind, o.basis, o.source, o.fields::text, o.evidence_ref, o.observed_at
FROM asm_observations o
JOIN asm_assets a ON a.schedule_id = o.schedule_id AND a.asset_key = o.asset_key
LEFT JOIN asm_endpoints e ON e.schedule_id = o.schedule_id AND e.endpoint_key = o.endpoint_key
WHERE o.schedule_id = $1 AND o.run_id = $2
ORDER BY a.host, o.kind, COALESCE(o.endpoint_key, ''), o.source COLLATE "C"`, scheduleID, runID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ASMRunObservation
	for rows.Next() {
		var r ASMRunObservation
		var ip, fields string
		if err := rows.Scan(&r.Host, &r.Ownership, &r.ThirdParty, &r.ExternalHosting, &r.AssetFirstSeen, &r.AssetLastSeen,
			&r.EndpointKey, &ip, &r.Port, &r.Transport, &r.Scheme, &r.VHost, &r.Kind, &r.Basis, &r.Source, &fields,
			&r.EvidenceRef, &r.ObservedAt); err != nil {
			return nil, err
		}
		if ip != "" {
			if r.IP, err = netip.ParseAddr(ip); err != nil {
				return nil, err
			}
		}
		if err := json.Unmarshal([]byte(fields), &r.Fields); err != nil {
			return nil, err
		}
		r.AssetFirstSeen, r.AssetLastSeen, r.ObservedAt = r.AssetFirstSeen.UTC(), r.AssetLastSeen.UTC(), r.ObservedAt.UTC()
		out = append(out, r)
	}
	return out, rows.Err()
}

// asmCheckAddrs is the rule across the fields of a dns_a or dns_aaaa observation (owner decision D3-a.2 on #386, 2026-12-24):
// an empty addrs is valid only with omitted (at least 1, asmIntRule). Such an observation says only that every address
// of the family the resolution returned was left out; it is never presence, absence, coverage or NXDOMAIN.
func asmCheckAddrs(kind string, canon map[string]any) bool {
	if kind != "dns_a" && kind != "dns_aaaa" {
		return true
	}
	addrs, _ := canon["addrs"].([]string)
	if len(addrs) > 0 {
		return true
	}
	_, ok := canon["omitted"]
	return ok
}
