package db

import (
	"math"
	"testing"
)

// The per-task credential lock key is derived in PostgreSQL from the full 64-bit
// task id (no Go-side int32 narrowing, CodeQL go/incorrect-integer-conversion):
// the same id contends, ids that only differ above bit 31 do not, and extreme ids
// are accepted.
func TestTaskCredentialLockKeyUsesFullTaskID(t *testing.T) {
	d, _, _ := testSetup(t)
	t.Cleanup(func() { d.Close() })

	holder, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Rollback()
	const id = int64(5)
	if _, err := holder.Exec(`SELECT pg_advisory_xact_lock(`+taskCredentialLockKeySQL+`)`, id); err != nil {
		t.Fatal(err)
	}

	other, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer other.Rollback()
	try := func(taskID int64) bool {
		t.Helper()
		var ok bool
		if err := other.QueryRow(`SELECT pg_try_advisory_xact_lock(`+taskCredentialLockKeySQL+`)`, taskID).Scan(&ok); err != nil {
			t.Fatalf("lock key for task %d: %v", taskID, err)
		}
		return ok
	}
	if try(id) {
		t.Fatal("the same task id did not contend for the lock")
	}
	for _, taskID := range []int64{id + 1<<32, id - 1<<32, math.MaxInt64, math.MinInt64, 1<<31 + id} {
		if !try(taskID) {
			t.Errorf("task %d shares the lock key of task %d", taskID, id)
		}
	}
}
