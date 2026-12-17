package db

// Business-logic state machine methods on ExplorationStore (Step 10).

import (
	"context"
	"encoding/json"
	"errors"
)

// InsertBusinessFlow creates a business flow record for this exploration.
func (s *ExplorationStore) InsertBusinessFlow(ctx context.Context, in BusinessFlowInput) (int64, error) {
	const q = `INSERT INTO business_flows (task_id, http_sequence_id, flow_type, description, variables, state_snapshot)
		VALUES ($1, $2, $3, $4, $5, $6) RETURNING id`
	var id int64
	err := s.db.QueryRowContext(ctx, q, in.TaskID, in.HTTPSequenceID, in.FlowType, in.Description,
		in.Variables, in.StateSnapshot).Scan(&id)
	return id, err
}

// InsertFlowTransition creates a flow transition record.
func (s *ExplorationStore) InsertFlowTransition(ctx context.Context, flowID int64, stepIndex int,
	fromState, toState, transitionType, requestParams json.RawMessage) (int64, error) {
	const q = `INSERT INTO flow_transitions (flow_id, step_index, from_state, to_state, transition_type, request_params)
		VALUES ($1, $2, $3, $4, $5, $6) RETURNING id`
	var id int64
	err := s.db.QueryRowContext(ctx, q, flowID, stepIndex, fromState, toState, transitionType, requestParams).Scan(&id)
	return id, err
}

// InsertStateMutation creates a state mutation suggestion for this exploration.
func (s *ExplorationStore) InsertStateMutation(ctx context.Context, taskID int64, flowID *int64,
	mutationType string, targetState, requestTemplate json.RawMessage, confidence float64) (int64, error) {
	const q = `INSERT INTO state_mutations (task_id, flow_id, mutation_type, target_state, request_template, confidence)
		VALUES ($1, $2, $3, $4, $5, $6) RETURNING id`
	var id int64
	err := s.db.QueryRowContext(ctx, q, taskID, flowID, mutationType, targetState, requestTemplate, confidence).Scan(&id)
	return id, err
}

// UpdateStateMutationResult marks a mutation as executed with its result.
func (s *ExplorationStore) UpdateStateMutationResult(ctx context.Context, id int64, result string) error {
	const q = `UPDATE state_mutations SET executed = true, result = $1 WHERE id = $2`
	_, err := s.db.ExecContext(ctx, q, result, id)
	return err
}

// ListBusinessFlows returns flows for a task.
func (s *ExplorationStore) ListBusinessFlows(ctx context.Context, taskID int64, limit int) ([]*BusinessFlow, error) {
	if limit <= 0 {
		limit = 50
	}
	const q = `SELECT id, task_id, http_sequence_id, flow_type, description, variables, state_snapshot, created_at
		FROM business_flows WHERE task_id = $1 ORDER BY created_at DESC LIMIT $2`
	rows, err := s.db.QueryContext(ctx, q, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*BusinessFlow
	for rows.Next() {
		var f BusinessFlow
		if err := rows.Scan(&f.ID, &f.TaskID, &f.HTTPSequenceID, &f.FlowType, &f.Description,
			&f.Variables, &f.StateSnapshot, &f.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, &f)
	}
	return out, rows.Err()
}

// ListStateMutations returns mutations for a task, optionally filtered by execution status.
func (s *ExplorationStore) ListStateMutations(ctx context.Context, taskID int64, executed *bool, limit int) ([]*StateMutation, error) {
	if limit <= 0 {
		limit = 50
	}
	const q = `SELECT id, task_id, flow_id, mutation_type, target_state, request_template, confidence, executed, result, created_at
		FROM state_mutations WHERE task_id = $1`
	rows, err := s.db.QueryContext(ctx, q, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*StateMutation
	for rows.Next() {
		var m StateMutation
		if err := rows.Scan(&m.ID, &m.TaskID, &m.FlowID, &m.MutationType, &m.TargetState,
			&m.RequestTemplate, &m.Confidence, &m.Executed, &m.Result, &m.CreatedAt); err != nil {
			return nil, err
		}
		if executed != nil && m.Executed != *executed {
			continue
		}
		out = append(out, &m)
	}
	return out, rows.Err()
}

// ListFlowTransitions returns transitions for a flow.
func (s *ExplorationStore) ListFlowTransitions(ctx context.Context, flowID int64, limit int) ([]*FlowTransition, error) {
	if limit <= 0 {
		limit = 50
	}
	const q = `SELECT id, flow_id, step_index, from_state, to_state, transition_type, request_params, created_at
		FROM flow_transitions WHERE flow_id = $1 ORDER BY step_index ASC LIMIT $2`
	rows, err := s.db.QueryContext(ctx, q, flowID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*FlowTransition
	for rows.Next() {
		var t FlowTransition
		if err := rows.Scan(&t.ID, &t.FlowID, &t.StepIndex, &t.FromState, &t.ToState,
			&t.TransitionType, &t.RequestParams, &t.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, &t)
	}
	return out, rows.Err()
}

// InsertHTTPSequence creates an http_sequence (delegates to DB.CreateHTTPSequence).
func (s *ExplorationStore) InsertHTTPSequence(ctx context.Context, in HTTPSequenceCreate) (int64, error) {
	seq, err := s.db.CreateHTTPSequence(ctx, in)
	if err != nil {
		return 0, err
	}
	return seq.ID, nil
}

// GetHTTPSequence fetches an http_sequence by id.
func (s *ExplorationStore) GetHTTPSequence(ctx context.Context, id int64) (*HTTPSequence, error) {
	// Get from DB without task scoping (for testing, we know the task)
	const q = `SELECT id, task_id, name, description, hosts::text, step_count, created_by, created_at, updated_at FROM http_sequences WHERE id = $1`
	var seq HTTPSequence
	var hosts string
	err := s.db.QueryRowContext(ctx, q, id).Scan(&seq.ID, &seq.TaskID, &seq.Name, &seq.Description,
		&hosts, &seq.StepCount, &seq.CreatedBy, &seq.CreatedAt, &seq.UpdatedAt)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(hosts), &seq.Hosts); err != nil {
		return nil, err
	}
	// Decrypt spec
	var sealed string
	if err := s.db.QueryRowContext(ctx, `SELECT spec FROM http_sequences WHERE id=$1`, id).Scan(&sealed); err != nil {
		return nil, err
	}
	plain, err := openSecret(colHTTPSeqSpec, sealed)
	if err != nil {
		return nil, err
	}
	seq.Spec = json.RawMessage(plain)
	return &seq, nil
}

// ListFindings returns findings for this exploration.
func (s *ExplorationStore) ListFindings(ctx context.Context, limit int) ([]*DBFinding, error) {
	if limit <= 0 {
		limit = 1000
	}
	taskID, err := s.TaskID()
	if err != nil {
		return nil, err
	}
	if taskID == 0 {
		return nil, nil
	}
	const q = `SELECT id, task_id, node_id, vulnclass, name, severity, summary, evidence, worker, created_at FROM findings WHERE task_id = $1 ORDER BY id DESC LIMIT $2`
	rows, err := s.db.QueryContext(ctx, q, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*DBFinding
	for rows.Next() {
		var f DBFinding
		if err := rows.Scan(&f.ID, &f.TaskID, &f.NodeID, &f.VulnClass, &f.Name, &f.Severity, &f.Summary, &f.Evidence, &f.Worker, &f.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, &f)
	}
	return out, rows.Err()
}

// ListChainRules returns all chain rules.
func (s *ExplorationStore) ListChainRules(ctx context.Context) ([]*ChainRule, error) {
	const q = `SELECT id, class_a, class_b, impact, requires, created_at FROM chain_rules ORDER BY id`
	rows, err := s.db.QueryContext(ctx, q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*ChainRule
	for rows.Next() {
		var r ChainRule
		if err := rows.Scan(&r.ID, &r.ClassA, &r.ClassB, &r.Impact, &r.Requires, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, &r)
	}
	return out, rows.Err()
}

// InsertChain creates a chain between two findings.
func (s *ExplorationStore) InsertChain(ctx context.Context, findingA, findingB, ruleID int64, impact string) (int64, error) {
	taskID, err := s.TaskID()
	if err != nil {
		return 0, err
	}
	if taskID == 0 {
		return 0, errors.New("chain: exploration has no bound task")
	}
	const q = `INSERT INTO chains (task_id, finding_a, finding_b, rule_id, impact) VALUES ($1, $2, $3, $4, $5) RETURNING id`
	var id int64
	err = s.db.QueryRowContext(ctx, q, taskID, findingA, findingB, ruleID, impact).Scan(&id)
	return id, err
}

// InsertPolicy creates a policy record.
func (s *ExplorationStore) InsertPolicy(ctx context.Context, sourceText string, scope, outOfScope json.RawMessage, rateLimit string, prohibited, rewardMap, guardRecs json.RawMessage) (int64, error) {
	taskID, err := s.TaskID()
	if err != nil {
		return 0, err
	}
	if taskID == 0 {
		return 0, errors.New("policy: exploration has no bound task")
	}
	const q = `INSERT INTO policies (task_id, source_text, scope, out_of_scope, rate_limit, prohibited, reward_map, guard_recs) VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id`
	var id int64
	err = s.db.QueryRowContext(ctx, q, taskID, sourceText, scope, outOfScope, rateLimit, prohibited, rewardMap, guardRecs).Scan(&id)
	return id, err
}

// InsertReplayFixture stores a replay fixture for this task.
func (s *ExplorationStore) InsertReplayFixture(ctx context.Context, kind, name string, request, response, expected json.RawMessage, corpusVersion string) (int64, error) {
	taskID, err := s.TaskID()
	if err != nil {
		return 0, err
	}
	if taskID == 0 {
		return 0, errors.New("replay fixture: exploration has no bound task")
	}
	return s.db.InsertReplayFixture(ctx, &taskID, kind, name, request, response, expected, corpusVersion)
}

// ListReplayFixtures returns fixtures for this task.
func (s *ExplorationStore) ListReplayFixtures(ctx context.Context, kind, corpusVersion string, limit int) ([]*ReplayFixture, error) {
	return s.db.ListReplayFixtures(ctx, kind, corpusVersion, limit)
}

// StartEvalRun opens an eval run.
func (s *ExplorationStore) StartEvalRun(ctx context.Context, corpusVersion, model, promptVersion string) (int64, error) {
	return s.db.StartEvalRun(ctx, corpusVersion, model, promptVersion)
}

// FinishEvalRun closes an eval run.
func (s *ExplorationStore) FinishEvalRun(ctx context.Context, id int64, passed, failed int, results json.RawMessage) error {
	return s.db.FinishEvalRun(ctx, id, passed, failed, results)
}

// ListEvalRuns returns recent eval runs.
func (s *ExplorationStore) ListEvalRuns(ctx context.Context, limit int) ([]*EvalRun, error) {
	return s.db.ListEvalRuns(ctx, limit)
}
