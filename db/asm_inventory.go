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
//   - Idempotent on replay: the observation key is (schedule, run, subject kind, subject key, kind). A delivery whose key
//     exists with the same basis, source, fields, evidence reference and observed_at is a no-op that writes nothing
//     (Replay is true); the same key with other content is ErrASMObservationConflict and writes nothing.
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
//   - Trust: like the API inventory, the repository is not an authority for authorization or coverage. The caller (the
//     gated ASM path, #384) must have authorized the target before it records what it saw.

var (
	// ErrASMObservationInvalid: the input is not a valid, sanitized observation (unknown kind, a field that is not
	// allow-listed for the kind, a value out of bounds, fields over the byte cap, a bad identity or evidence reference).
	ErrASMObservationInvalid = errors.New("asm inventory: invalid observation")
	// ErrASMObservationConflict: the observation key exists with other content.
	ErrASMObservationConflict = errors.New("asm inventory: conflicting observation")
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
	"dns_a":        {subject: "asset", basis: "observed", fields: map[string]asmFieldRule{"addrs": asmAddrList(true)}, required: []string{"addrs"}},
	"dns_aaaa":     {subject: "asset", basis: "observed", fields: map[string]asmFieldRule{"addrs": asmAddrList(false)}, required: []string{"addrs"}},
	"dns_cname":    {subject: "asset", basis: "observed", fields: map[string]asmFieldRule{"target": asmHostRule}, required: []string{"target"}},
	"ct_name":      {subject: "asset", basis: "observed", fields: map[string]asmFieldRule{}},
	"port_open":    {subject: "endpoint", basis: "observed", fields: map[string]asmFieldRule{}},
	"service":      {subject: "endpoint", basis: "observed", fields: map[string]asmFieldRule{"name": asmMatch(asmServiceRE), "product": asmMatch(asmProductRE), "version": asmMatch(asmVersionRE)}, required: []string{"name"}},
	"service_hint": {subject: "endpoint", basis: "inferred", fields: map[string]asmFieldRule{"name": asmMatch(asmServiceRE)}, required: []string{"name"}},
	"tls":          {subject: "endpoint", basis: "observed", fields: map[string]asmFieldRule{"fingerprint": asmMatch(apiDigestRE), "not_after": asmTimeRule, "protocols": asmTLSProtocols, "san_count": asmIntRule(0, 10000)}},
	"http":         {subject: "endpoint", basis: "observed", fields: map[string]asmFieldRule{"status": asmIntRule(100, 599), "redirect_count": asmIntRule(0, 20)}, required: []string{"status"}},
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

// asmAddrList accepts 1..asmMaxAddrs IP addresses of one family, without a zone, and returns them in canonical form.
func asmAddrList(v4 bool) asmFieldRule {
	return func(v any) (any, bool) {
		in, ok := asmStrings(v)
		if !ok || len(in) == 0 || len(in) > asmMaxAddrs {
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
	in := p.in
	res = ASMObservationResult{AssetKey: p.assetKey, EndpointKey: p.endpointKey}
	subjectKey := p.assetKey
	var endpointKey *string
	if p.endpointKey != "" {
		subjectKey = p.endpointKey
		endpointKey = &p.endpointKey
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return res, err
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()
	// Lock order: the schedule advisory lock, then the asset, the endpoint and the observation rows.
	if _, err = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1, $2)`, int32(asmInventoryLockClass), int32(in.ScheduleID)); err != nil {
		return res, err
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
	switch qerr := tx.QueryRowContext(ctx, `SELECT basis = $6 AND source = $7 AND fields = $8::jsonb AND evidence_ref = $9 AND observed_at = $10
FROM asm_observations WHERE schedule_id = $1 AND run_id = $2 AND subject_kind = $3 AND subject_key = $4 AND kind = $5`,
		in.ScheduleID, in.RunID, p.spec.subject, subjectKey, in.Kind, p.spec.basis, in.Source, string(p.fields), in.EvidenceRef, p.observedAt).Scan(&same); {
	case qerr == nil:
		if !same {
			err = ErrASMObservationConflict
			return res, err
		}
		res.Replay = true
		err = tx.Commit() // nothing was written
		return res, err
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
	err = tx.Commit()
	if err != nil {
		err = mapASMInventoryError(err)
	}
	return res, err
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

// ---- read side and legacy import (#386 [ASM-CORE-M3], ADR 0022 C7) ----------------------------------------------------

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

// ListASMRunObservations returns the observations of one run of a schedule in a fixed order (host, kind, endpoint key).
// A run of another schedule has none.
func (d *DB) ListASMRunObservations(ctx context.Context, scheduleID, runID int64) ([]ASMRunObservation, error) {
	rows, err := d.QueryContext(ctx, `SELECT a.host, a.ownership, a.third_party, a.external_hosting, a.first_seen, a.last_seen,
  COALESCE(o.endpoint_key, ''), COALESCE(host(e.ip), ''), COALESCE(e.port, 0), COALESCE(e.transport, ''), COALESCE(e.scheme, ''),
  COALESCE(e.vhost, ''), o.kind, o.basis, o.source, o.fields::text, o.evidence_ref, o.observed_at
FROM asm_observations o
JOIN asm_assets a ON a.schedule_id = o.schedule_id AND a.asset_key = o.asset_key
LEFT JOIN asm_endpoints e ON e.schedule_id = o.schedule_id AND e.endpoint_key = o.endpoint_key
WHERE o.schedule_id = $1 AND o.run_id = $2
ORDER BY a.host, o.kind, COALESCE(o.endpoint_key, '')`, scheduleID, runID)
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

// ErrASMLegacyArtifactInvalid: the assets.json of the newest complete run is missing, truncated or not a valid
// inventory. The import is refused and writes nothing.
var ErrASMLegacyArtifactInvalid = errors.New("asm legacy import: the stored assets.json cannot be imported")

// ASMLegacyImportResult counts what ImportLegacyASMAssets did with the entries of the artifact.
type ASMLegacyImportResult struct {
	// RunID is the run whose assets.json was read; 0 when the schedule has no complete run (nothing to import).
	RunID int64 `json:"run_id"`
	// Inserted: owned assets that had no row and now have one, with the artifact's own first_seen and last_seen.
	Inserted int `json:"inserted"`
	// Extended: rows that existed and whose first_seen moved earlier or last_seen later.
	Extended int `json:"extended"`
	// Unchanged: rows that already covered the artifact's times (a repeated import lands here).
	Unchanged int `json:"unchanged"`
	// SkippedUnverified: candidates (ownership unverified, third party, external hosting). The live path (#384) stores no
	// row for them either.
	SkippedUnverified int `json:"skipped_unverified"`
	// SkippedNoTimes: entries without a usable first_seen/last_seen pair (zero, or first after last). No time is
	// invented for them.
	SkippedNoTimes int `json:"skipped_no_times"`
}

type asmLegacyRow struct {
	key, host   string
	first, last time.Time
}

// ImportLegacyASMAssets imports the asset history of a schedule's legacy assets.json into asm_assets: the artifact of
// the newest complete run (the baseline, which carries first_seen through every earlier run by asm.Diff). It is run
// explicitly (an admin route), never at startup.
//
// Contract (ADR 0022 C7):
//   - Only asm_assets rows are written, and only for owned hosts, with the host, the artifact's ownership and the
//     artifact's own first_seen and last_seen. No observation, endpoint, coverage row or evidence reference is written:
//     the legacy ports are not tied to an address, so an endpoint identity would be invented, and an observation row
//     would state a fact as observed by a run. An imported row is so recognisable as one without observations; its
//     coverage is unverified because no coverage row exists for it (C1: no entry, unverified absence).
//   - An existing row keeps its classification (it follows the newest live observation, #384); its first_seen only
//     moves earlier and its last_seen only later. An import repeated, or run after live observations, changes nothing
//     the artifact does not extend.
//   - All or nothing: a missing, truncated or unparsable artifact, or an entry with an invalid host or ownership, is
//     ErrASMLegacyArtifactInvalid and nothing is written. The writes are one transaction under the schedule's inventory
//     lock.
func (d *DB) ImportLegacyASMAssets(ctx context.Context, scheduleID int64) (ASMLegacyImportResult, error) {
	var res ASMLegacyImportResult
	if _, err := d.GetASMSchedule(ctx, scheduleID); err != nil {
		return res, err
	}
	run, err := d.LatestCompleteASMRun(ctx, scheduleID, 0)
	if err != nil || run == nil {
		return res, err
	}
	res.RunID = run.ID
	art, err := d.GetASMRunArtifact(ctx, run.ID, "assets.json")
	if errors.Is(err, ErrASMNotFound) {
		return res, fmt.Errorf("%w: run %d has no assets.json", ErrASMLegacyArtifactInvalid, run.ID)
	}
	if err != nil {
		return res, err
	}
	if art.Truncated {
		return res, fmt.Errorf("%w: the assets.json of run %d is truncated", ErrASMLegacyArtifactInvalid, run.ID)
	}
	snap, err := asm.ParseSnapshot(art.Content, nil)
	if err != nil {
		return res, fmt.Errorf("%w: run %d: %v", ErrASMLegacyArtifactInvalid, run.ID, err)
	}
	var rows []asmLegacyRow
	for _, a := range snap.Assets {
		h, _, ok := asm.NormalizeHost(a.Host)
		key, kerr := asm.AssetKey(scheduleID, a.Host)
		if !ok || kerr != nil || len(h) > 255 {
			return res, fmt.Errorf("%w: run %d: an entry has an invalid host", ErrASMLegacyArtifactInvalid, run.ID)
		}
		switch {
		case a.Ownership != asm.OwnershipOwned && a.Ownership != asm.OwnershipUnverified:
			return res, fmt.Errorf("%w: run %d: an entry has an invalid ownership", ErrASMLegacyArtifactInvalid, run.ID)
		case a.Ownership != asm.OwnershipOwned || a.ThirdParty || a.ExternalHosting:
			res.SkippedUnverified++
			continue
		}
		first, last := a.FirstSeen.UTC().Truncate(time.Microsecond), a.LastSeen.UTC().Truncate(time.Microsecond)
		if a.FirstSeen.IsZero() || a.LastSeen.IsZero() || first.After(last) {
			res.SkippedNoTimes++
			continue
		}
		rows = append(rows, asmLegacyRow{key: key, host: h, first: first, last: last})
	}
	for attempt := 1; ; attempt++ {
		r := res
		err := d.importLegacyASMAssetsOnce(ctx, scheduleID, rows, &r)
		if err == nil {
			return r, nil
		}
		if !apiRetryable(err) || ctx.Err() != nil {
			return res, err
		}
		if attempt >= asmInventoryAttempts {
			return res, fmt.Errorf("%w (%d attempts): %v", ErrASMInventoryAborted, attempt, err)
		}
		select {
		case <-ctx.Done():
			return res, ctx.Err()
		case <-time.After(time.Duration(attempt) * 20 * time.Millisecond):
		}
	}
}

func (d *DB) importLegacyASMAssetsOnce(ctx context.Context, scheduleID int64, rows []asmLegacyRow, res *ASMLegacyImportResult) (err error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()
	if _, err = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1, $2)`, int32(asmInventoryLockClass), int32(scheduleID)); err != nil {
		return err
	}
	for _, r := range rows {
		var inserted bool
		qerr := tx.QueryRowContext(ctx, `INSERT INTO asm_assets AS a (schedule_id, asset_key, host, ownership, third_party, external_hosting, first_seen, last_seen)
VALUES ($1, $2, $3, 'owned', false, false, $4, $5)
ON CONFLICT (schedule_id, asset_key) DO UPDATE SET
  first_seen = LEAST(a.first_seen, EXCLUDED.first_seen),
  last_seen  = GREATEST(a.last_seen, EXCLUDED.last_seen)
WHERE a.first_seen > EXCLUDED.first_seen OR a.last_seen < EXCLUDED.last_seen
RETURNING (xmax = 0)`, scheduleID, r.key, r.host, r.first, r.last).Scan(&inserted)
		switch {
		case errors.Is(qerr, sql.ErrNoRows):
			res.Unchanged++
		case qerr != nil:
			err = mapASMInventoryError(qerr)
			return err
		case inserted:
			res.Inserted++
		default:
			res.Extended++
		}
	}
	err = tx.Commit()
	return err
}
