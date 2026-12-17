package db

// Business-logic state machine (Step 10): flow recording, state transitions,
// and mutation suggestions from captured http_sequences.

import (
	"context"
	"encoding/json"
	"time"
)

// BusinessFlow represents a tagged http_sequence with business intent.
type BusinessFlow struct {
	ID            int64     `json:"id"`
	TaskID        int64     `json:"task_id"`
	HTTPSequenceID int64    `json:"http_sequence_id"`
	FlowType      string    `json:"flow_type"` // cart, checkout, invite, coupon, order
	Description   string    `json:"description"`
	Variables     json.RawMessage `json:"variables"`
	StateSnapshot json.RawMessage `json:"state_snapshot"`
	CreatedAt     time.Time `json:"created_at"`
}

// FlowTransition represents a state change within a flow.
type FlowTransition struct {
	ID             int64     `json:"id"`
	FlowID         int64     `json:"flow_id"`
	StepIndex      int       `json:"step_index"`
	FromState      json.RawMessage `json:"from_state"`
	ToState        json.RawMessage `json:"to_state"`
	TransitionType string    `json:"transition_type"` // add_item, remove_item, apply_coupon, checkout
	RequestParams  json.RawMessage `json:"request_params"`
	CreatedAt      time.Time `json:"created_at"`
}

// StateMutation represents a suggested tamper attack.
type StateMutation struct {
	ID              int64     `json:"id"`
	TaskID          int64     `json:"task_id"`
	FlowID          *int64    `json:"flow_id,omitempty"`
	MutationType    string    `json:"mutation_type"` // coupon_stacking, negative_quantity, price_tamper, quantity_tamper, bypass_validation, invite_abuse
	TargetState     json.RawMessage `json:"target_state"`
	RequestTemplate json.RawMessage `json:"request_template"`
	Confidence      float64   `json:"confidence"`
	Executed        bool      `json:"executed"`
	Result          string    `json:"result,omitempty"` // hit/miss/inconclusive/error
	CreatedAt       time.Time `json:"created_at"`
}

// BusinessFlowInput is the input for InsertBusinessFlow.
type BusinessFlowInput struct {
	TaskID        int64
	HTTPSequenceID int64
	FlowType      string
	Description   string
	Variables     json.RawMessage
	StateSnapshot json.RawMessage
}

// InsertBusinessFlow creates a business flow record.
func (db *DB) InsertBusinessFlow(ctx context.Context, in BusinessFlowInput) (int64, error) {
	const q = `INSERT INTO business_flows (task_id, http_sequence_id, flow_type, description, variables, state_snapshot)
		VALUES ($1, $2, $3, $4, $5, $6) RETURNING id`
	var id int64
	err := db.QueryRowContext(ctx, q, in.TaskID, in.HTTPSequenceID, in.FlowType, in.Description,
		in.Variables, in.StateSnapshot).Scan(&id)
	return id, err
}

// InsertFlowTransition creates a flow transition record.
func (db *DB) InsertFlowTransition(ctx context.Context, flowID int64, stepIndex int,
	fromState, toState, transitionType, requestParams json.RawMessage) (int64, error) {
	const q = `INSERT INTO flow_transitions (flow_id, step_index, from_state, to_state, transition_type, request_params)
		VALUES ($1, $2, $3, $4, $5, $6) RETURNING id`
	var id int64
	err := db.QueryRowContext(ctx, q, flowID, stepIndex, fromState, toState, transitionType, requestParams).Scan(&id)
	return id, err
}

// InsertStateMutation creates a state mutation suggestion.
func (db *DB) InsertStateMutation(ctx context.Context, taskID int64, flowID *int64,
	mutationType string, targetState, requestTemplate json.RawMessage, confidence float64) (int64, error) {
	const q = `INSERT INTO state_mutations (task_id, flow_id, mutation_type, target_state, request_template, confidence)
		VALUES ($1, $2, $3, $4, $5, $6) RETURNING id`
	var id int64
	err := db.QueryRowContext(ctx, q, taskID, flowID, mutationType, targetState, requestTemplate, confidence).Scan(&id)
	return id, err
}

// UpdateStateMutationResult marks a mutation as executed with its result.
func (db *DB) UpdateStateMutationResult(ctx context.Context, id int64, result string) error {
	const q = `UPDATE state_mutations SET executed = true, result = $1 WHERE id = $2`
	_, err := db.ExecContext(ctx, q, result, id)
	return err
}

// ListBusinessFlows returns flows for a task.
func (db *DB) ListBusinessFlows(ctx context.Context, taskID int64, limit int) ([]*BusinessFlow, error) {
	if limit <= 0 {
		limit = 50
	}
	const q = `SELECT id, task_id, http_sequence_id, flow_type, description, variables, state_snapshot, created_at
		FROM business_flows WHERE task_id = $1 ORDER BY created_at DESC LIMIT $2`
	rows, err := db.QueryContext(ctx, q, taskID, limit)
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
func (db *DB) ListStateMutations(ctx context.Context, taskID int64, executed *bool, limit int) ([]*StateMutation, error) {
	if limit <= 0 {
		limit = 50
	}
	const q = `SELECT id, task_id, flow_id, mutation_type, target_state, request_template, confidence, executed, result, created_at
		FROM state_mutations WHERE task_id = $1`
	rows, err := db.QueryContext(ctx, q, taskID)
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
