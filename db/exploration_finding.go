package db

// Finding accessors on ExplorationStore (Step 11 adversarial verifier).
// These delegate to the canonical verification path — RecordVerification owns
// the verdict→finding state machine; nothing here bypasses it.

import (
	"context"
)

// GetFinding fetches a finding by id, scoped to this exploration's task.
func (s *ExplorationStore) GetFinding(ctx context.Context, findingID int64) (*DBFinding, error) {
	taskID, err := s.TaskID()
	if err != nil {
		return nil, err
	}
	if taskID == 0 {
		return nil, ErrFindingNotFound
	}
	const q = `SELECT id, task_id, node_id, vulnclass, name, severity, summary, evidence, worker, created_at FROM findings WHERE id = $1 AND task_id = $2`
	var f DBFinding
	err = s.db.QueryRowContext(ctx, q, findingID, taskID).Scan(&f.ID, &f.TaskID, &f.NodeID, &f.VulnClass, &f.Name, &f.Severity, &f.Summary, &f.Evidence, &f.Worker, &f.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &f, nil
}

// ListFindingVerifications returns verification runs for a finding, newest
// first, including spec_json (added by migration 0038).
func (s *ExplorationStore) ListFindingVerifications(ctx context.Context, findingID int64, limit int) ([]*FindingVerificationRun, error) {
	return s.db.ListFindingVerifications(ctx, findingID, limit)
}
