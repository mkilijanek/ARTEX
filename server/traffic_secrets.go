package server

import (
	"context"
	"slices"
)

// storedTaskSecrets returns the passwords of the task's stored credentials (task_credentials),
// the values the traffic recorder and the extension ingest keep out of what they store and
// index (#914, #915). It reads the same rows as the report export's scrub list. No task, or no
// database (tests), has none.
func (m *Manager) storedTaskSecrets(taskID int64) ([]string, error) {
	if m == nil || m.pg == nil || taskID <= 0 {
		return nil, nil
	}
	creds, err := m.pg.TaskCredentials(taskID)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, c := range creds {
		if c.Password != "" {
			out = append(out, c.Password)
		}
	}
	return out, nil
}

// callStoredSecrets is storedTaskSecrets for every task a run acts for: taskID, and the
// tasks of a trigger-created conversation, which has no task of its own.
func (m *Manager) callStoredSecrets(ctx context.Context, taskID int64) ([]string, error) {
	ids, _ := delegateCallerTasks(ctx)
	if !slices.Contains(ids, taskID) {
		ids = append(slices.Clone(ids), taskID)
	}
	var out []string
	for _, id := range ids {
		s, err := m.storedTaskSecrets(id)
		if err != nil {
			return nil, err
		}
		out = append(out, s...)
	}
	return out, nil
}
