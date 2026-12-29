package db

import "testing"

// Upgrade from v0.8.9m, which had no evidence public-ID key (owner decision Q11 on #670), seen from the database. The
// server creates the key automatically only while HasEvidenceSnapshots is false (server/keyring.go). On a database
// that v0.8.9m wrote, the check must therefore answer, without an error, true when v0.8.9m left a finding evidence
// snapshot, a task archive or both, and false when it left neither, both on the v0.8.9m database and after this
// binary started on it. The rows themselves survive the start unchanged. The server side of the same upgrade (no key
// at any start, the audited administrator action) is server/keyring_upgrade_v089m_test.go. Synthetic data only.

const v089mSnapshotID = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestUpgradeV089mEvidenceKeyCheck(t *testing.T) {
	for _, tc := range []struct {
		name              string
		snapshot, archive bool
	}{
		{"snapshots", true, false},
		{"archives", false, true},
		{"both", true, true},
		{"neither", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tmp, seed := v089mStart(t, "v089mevkey_"+tc.name)
			if tc.snapshot {
				if _, err := seed.Exec(`INSERT INTO traffic_evidence_snapshots(id, source_traffic_id, captured_at, url, method, status, req_head, resp_head, req_hash, resp_hash, req_len, resp_len)
VALUES ($1, '1767225600-1', 1767225600, 'https://www.example.com/', 'GET', 200, 'GET / HTTP/1.1', 'HTTP/1.1 200 OK', '', '', 0, 0)`, v089mSnapshotID); err != nil {
					t.Fatal(err)
				}
			}
			if tc.archive {
				var task int64
				if err := seed.QueryRow(`WITH e AS (INSERT INTO explorations(description, goal) VALUES ('v0.8.9m archived task', 'synthetic') RETURNING id)
INSERT INTO tasks(description, goal, exploration_id) SELECT 'v0.8.9m archived task', 'synthetic', id FROM e RETURNING id`).Scan(&task); err != nil {
					t.Fatal(err)
				}
				if _, err := seed.Exec(`INSERT INTO task_archives(task_id, state) VALUES ($1, 'ready')`, task); err != nil {
					t.Fatal(err)
				}
			}
			want := tc.snapshot || tc.archive
			if has, err := seed.EvidenceSnapshotsExist(); err != nil || has != want {
				t.Fatalf("v0.8.9m database: evidence %v (%v), want %v", has, err, want)
			}
			if got := seed.HasEvidenceSnapshots(); got != want {
				t.Fatalf("v0.8.9m database: HasEvidenceSnapshots %v, want %v", got, want)
			}

			d := startup(t, tmp.DSN) // this binary starts on the v0.8.9m database
			if has, err := d.EvidenceSnapshotsExist(); err != nil || has != want {
				t.Fatalf("after the upgrade start: evidence %v (%v), want %v", has, err, want)
			}
			if got := d.HasEvidenceSnapshots(); got != want {
				t.Fatalf("after the upgrade start: HasEvidenceSnapshots %v, want %v", got, want)
			}
			var snaps, archives int
			if err := d.QueryRow(`SELECT (SELECT count(*) FROM traffic_evidence_snapshots WHERE id = $1), (SELECT count(*) FROM task_archives)`, v089mSnapshotID).Scan(&snaps, &archives); err != nil {
				t.Fatal(err)
			}
			if (snaps == 1) != tc.snapshot || (archives == 1) != tc.archive {
				t.Fatalf("the start changed the v0.8.9m evidence rows: snapshots %d archives %d", snaps, archives)
			}
			// A failed check counts as evidence: a closed connection never lets the server create a key.
			if err := d.Close(); err != nil {
				t.Fatal(err)
			}
			if !d.HasEvidenceSnapshots() {
				t.Fatal("a failed evidence check reads as no evidence")
			}
		})
	}
}
