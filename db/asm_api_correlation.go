package db

import (
	"context"
	"database/sql"
	"errors"
)

// APIAuthority is the scheme, host, port and virtual host shared by the origins of one correlation group (#431): an
// observed operation is correlated only with declared operations of origins of its own authority.
type APIAuthority struct {
	Scheme string
	Host   string
	Port   int
	VHost  string
}

// APICorrelationGroup is the stored part of one authority a correlation needs: every origin of the authority and its
// operations. A group over the bound is cut (Truncated) and its operations are then in no particular order: a truncated
// group is not correlated, so which operations were read does not matter.
type APICorrelationGroup struct {
	Authority  APIAuthority
	Origins    []APIOriginRow
	Operations []APIOperationRow
	Truncated  bool
}

// LoadAPICorrelationGroups reads, in one read-only REPEATABLE READ transaction, the correlation groups of the given
// authorities that have at least one import origin: an origin with a base path other than "/" that serves a declared
// operation of its own service. Any other authority (only root origins, or base paths without such an import) cannot
// correlate, and its operations are not read. Each group holds at most maxOperations operations; a group with more is cut and
// Truncated. The origin lookup uses asm_api_origins_identity_uq (schedule_id, scheme, host, port, ...) and the operation
// read uses asm_api_operations_origin_idx (schedule_id, origin_id).
func (d *DB) LoadAPICorrelationGroups(ctx context.Context, scheduleID int64, authorities []APIAuthority, maxOperations int) ([]APICorrelationGroup, error) {
	if maxOperations < 1 {
		return nil, errors.New("invalid correlation bound")
	}
	if len(authorities) == 0 {
		return nil, nil
	}
	tx, err := d.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var groups []APICorrelationGroup
	seen := map[APIAuthority]bool{}
	for _, a := range authorities {
		if seen[a] {
			continue
		}
		seen[a] = true
		g := APICorrelationGroup{Authority: a}
		// keyed: a base-path origin that serves a declared operation of its own service (the import's shape). Only a group
		// with one can correlate; any other group is not read further.
		r, err := tx.QueryContext(ctx, `SELECT o.origin_id, o.scheme, o.host, o.port, o.base_path, o.vhost, o.first_seen_at, o.last_seen_at,
  o.base_path <> '/' AND EXISTS (SELECT 1 FROM asm_api_operations p WHERE p.schedule_id = o.schedule_id AND p.origin_id = o.origin_id
    AND p.service_id = o.origin_id AND p.kind = 'declared_template')
FROM asm_api_origins o WHERE o.schedule_id = $1 AND o.scheme = $2 AND o.host = $3 AND o.port = $4 AND o.vhost = $5 ORDER BY o.origin_id`,
			scheduleID, a.Scheme, a.Host, a.Port, a.VHost)
		if err != nil {
			return nil, err
		}
		based := false
		var ids []string
		for r.Next() {
			var o APIOriginRow
			var keyed bool
			if err = r.Scan(&o.ID, &o.Scheme, &o.Host, &o.Port, &o.BasePath, &o.VHost, &o.FirstSeenAt, &o.LastSeenAt, &keyed); err != nil {
				r.Close()
				return nil, err
			}
			based = based || keyed
			g.Origins = append(g.Origins, o)
			ids = append(ids, o.ID)
		}
		if err = r.Err(); err != nil {
			r.Close()
			return nil, err
		}
		r.Close()
		if !based {
			continue
		}
		r, err = tx.QueryContext(ctx, `SELECT operation_id, service_id, origin_id, method, kind, safe_path,
documented_first_at, documented_last_at, observed_first_at, observed_last_at
FROM asm_api_operations WHERE schedule_id = $1 AND origin_id = ANY($2) LIMIT $3`,
			scheduleID, pqStringArray(ids), maxOperations+1)
		if err != nil {
			return nil, err
		}
		for r.Next() {
			var o APIOperationRow
			if err = r.Scan(&o.ID, &o.ServiceID, &o.OriginID, &o.Method, &o.Kind, &o.SafePath, &o.DocumentedFirstAt, &o.DocumentedLastAt,
				&o.ObservedFirstAt, &o.ObservedLastAt); err != nil {
				r.Close()
				return nil, err
			}
			g.Operations = append(g.Operations, o)
		}
		if err = r.Err(); err != nil {
			r.Close()
			return nil, err
		}
		r.Close()
		if len(g.Operations) > maxOperations {
			g.Operations = g.Operations[:maxOperations]
			g.Truncated = true
		}
		groups = append(groups, g)
	}
	return groups, tx.Commit()
}

// GetAPIOrigin reads one stored origin of the schedule by its primary key; ErrAPINotFound when there is none.
func (d *DB) GetAPIOrigin(ctx context.Context, scheduleID int64, originID string) (*APIOriginRow, error) {
	if !apiDigestRE.MatchString(originID) {
		return nil, ErrAPINotFound
	}
	var o APIOriginRow
	err := d.QueryRowContext(ctx, `SELECT origin_id, scheme, host, port, base_path, vhost, first_seen_at, last_seen_at
FROM asm_api_origins WHERE schedule_id = $1 AND origin_id = $2`, scheduleID, originID).
		Scan(&o.ID, &o.Scheme, &o.Host, &o.Port, &o.BasePath, &o.VHost, &o.FirstSeenAt, &o.LastSeenAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrAPINotFound
	}
	if err != nil {
		return nil, err
	}
	return &o, nil
}
