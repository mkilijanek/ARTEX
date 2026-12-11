package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
)

func ArchiveEvidenceSnapshots(snapshot *TaskArchiveSnapshot) ([]TrafficEvidenceSnapshot, error) {
	var out []TrafficEvidenceSnapshot
	if rawRowCount(snapshot.Tables["traffic_evidence_snapshots"]) == 0 {
		return out, nil
	}
	if snapshot.FormatVersion < 3 {
		return nil, ErrTaskArchiveFormatMismatch
	}
	err := json.Unmarshal(snapshot.Tables["traffic_evidence_snapshots"], &out)
	return out, err
}

func restoreFindingTrafficTx(tx *sql.Tx, snapshot *TaskArchiveSnapshot) error {
	snapshots, err := ArchiveEvidenceSnapshots(snapshot)
	if err != nil {
		return err
	}
	allowed := map[string]bool{}
	for _, v := range snapshots {
		if allowed[v.ID] {
			return errors.New("duplicate archived evidence snapshot")
		}
		allowed[v.ID] = true
		if err = InsertEvidenceSnapshotTx(tx, v); err != nil {
			return err
		}
	}
	rows, err := decodeArchiveRows(snapshot.Tables["finding_traffic_bindings"])
	if err != nil {
		return err
	}
	if len(rows) > 0 && snapshot.FormatVersion < 3 {
		return ErrTaskArchiveFormatMismatch
	}
	for _, row := range rows {
		fid, ok := jsonInt64(row["finding_id"])
		if !ok {
			return errors.New("invalid archived evidence finding id")
		}
		sid, _ := row["snapshot_id"].(string)
		role, _ := row["role"].(string)
		if !allowed[sid] || !ValidTrafficRole(role) {
			return errors.New("invalid archived evidence binding")
		}
		var owned bool
		if err = tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM findings WHERE id=$1 AND task_id=$2)`, fid, snapshot.TaskID).Scan(&owned); err != nil {
			return err
		}
		if !owned {
			return fmt.Errorf("evidence references finding outside archived task: %d", fid)
		}
	}
	if len(rows) > 0 {
		raw, _ := json.Marshal(rows)
		if _, err = tx.Exec(`INSERT INTO finding_traffic_bindings SELECT * FROM json_populate_recordset(NULL::finding_traffic_bindings,$1::json)`, string(raw)); err != nil {
			return err
		}
		_, err = tx.Exec(`UPDATE traffic_evidence_snapshots s SET unreferenced_at=NULL WHERE EXISTS(SELECT 1 FROM finding_traffic_bindings b WHERE b.snapshot_id=s.id)`)
	}
	return err
}

func normalizeArchivedFindingVersions(raw json.RawMessage) (json.RawMessage, error) {
	rows, err := decodeArchiveRows(raw)
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		for _, key := range []string{"evidence_version", "report_evidence_version"} {
			if row[key] == nil {
				row[key] = 0
			}
		}
	}
	return json.Marshal(rows)
}

// normalizeArchivedFindingTicketIDs validates and normalises ticket_id of archived
// findings. A missing key or null (archives written before the column existed) becomes
// the empty default: json_populate_recordset would otherwise insert NULL into a NOT NULL
// column. A string must pass NormalizeFindingTicketID; anything else refuses the restore.
// Errors name the row index only, never the value.
func normalizeArchivedFindingTicketIDs(raw json.RawMessage) (json.RawMessage, error) {
	rows, err := decodeArchiveRows(raw)
	if err != nil {
		return nil, err
	}
	for i, row := range rows {
		switch v := row["ticket_id"].(type) {
		case nil:
			row["ticket_id"] = ""
		case string:
			norm, ok := NormalizeFindingTicketID(v)
			if !ok {
				return nil, fmt.Errorf("archived finding row %d: invalid ticket_id", i)
			}
			row["ticket_id"] = norm
		default:
			return nil, fmt.Errorf("archived finding row %d: ticket_id is not a string", i)
		}
	}
	return json.Marshal(rows)
}

// normalizeArchivedFindingAssignees keeps an archived finding's assignee only when the account still exists here and is
// active, and the snapshot's assignee_username matches that account's name. Account ids are stable only inside one
// instance, so id and name must both match; anything else (the account is disabled or deleted, or the archive comes
// from another instance, or it has no assignee_username) restores the finding unassigned instead of violating the
// foreign key, which would fail the whole restore, or assigning it to a stranger. The accounts read are locked FOR SHARE
// so that a concurrent disable cannot slip between this check and the insert. It returns the number of findings that
// lost their assignee, for one warning.
func normalizeArchivedFindingAssignees(tx *sql.Tx, raw json.RawMessage) (json.RawMessage, int, error) {
	rows, err := decodeArchiveRows(raw)
	if err != nil {
		return nil, 0, err
	}
	var ids []int64
	for _, row := range rows {
		if id, ok := jsonInt64(row["assignee_id"]); ok && id > 0 {
			ids = append(ids, id)
		}
	}
	active := map[int64]string{}
	if len(ids) > 0 {
		idsJSON, _ := json.Marshal(ids)
		q, err := tx.Query(`SELECT id, username FROM users WHERE id IN (SELECT jsonb_array_elements_text($1::jsonb)::bigint) AND disabled_at IS NULL AND deleted_at IS NULL FOR SHARE`, string(idsJSON))
		if err != nil {
			return nil, 0, err
		}
		for q.Next() {
			var id int64
			var name string
			if err := q.Scan(&id, &name); err != nil {
				q.Close()
				return nil, 0, err
			}
			active[id] = name
		}
		if err := q.Err(); err != nil {
			q.Close()
			return nil, 0, err
		}
		q.Close()
	}
	dropped := 0
	for _, row := range rows {
		id, ok := jsonInt64(row["assignee_id"])
		name, _ := row["assignee_username"].(string)
		delete(row, "assignee_username")
		if !ok || id <= 0 {
			row["assignee_id"] = nil
			continue
		}
		if want, found := active[id]; !found || name == "" || want != name {
			row["assignee_id"] = nil
			dropped++
		}
	}
	out, err := json.Marshal(rows)
	return out, dropped, err
}
