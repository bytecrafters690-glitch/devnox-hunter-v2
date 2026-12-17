package db

// Milestone D.1: first-class typed attack graph persistence (migration 0021).
//
// Two writers share the tables:
//   - ReplaceGraphSnapshot stores the derivation result (ingested=false). It
//     never overwrites an ingested row.
//   - IngestGraph stores explicit operator/agent evidence (ingested=true). It
//     never overwrites a derived row and never invents a state: the caller's
//     state is subject to the pure attackgraph validation.
//
// Neither writer deletes rows. A vanished observation stops updating last_seen;
// history remains in graph_events.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Autumn-27/artex/attackgraph"
)

// GraphEntity is one stored typed node.
type GraphEntity struct {
	ID          int64           `json:"id"`
	TaskID      int64           `json:"task_id"`
	StableID    string          `json:"stable_id"`
	Kind        string          `json:"kind"`
	Label       string          `json:"label"`
	AssetID     *int64          `json:"asset_id,omitempty"`
	FindingID   *int64          `json:"finding_id,omitempty"`
	Attributes  json.RawMessage `json:"attributes"`
	Source      string          `json:"source"`
	Confidence  float64         `json:"confidence"`
	State       string          `json:"state"`
	Evidence    json.RawMessage `json:"evidence"`
	Explanation string          `json:"explanation"`
	Ingested    bool            `json:"ingested"`
	FirstSeen   time.Time       `json:"first_seen"`
	LastSeen    time.Time       `json:"last_seen"`
	UpdatedAt   time.Time       `json:"updated_at"`
}

// GraphRelationship is one stored typed edge, with endpoint stable ids.
type GraphRelationship struct {
	ID          int64           `json:"id"`
	TaskID      int64           `json:"task_id"`
	StableID    string          `json:"stable_id"`
	From        string          `json:"from"`
	To          string          `json:"to"`
	Type        string          `json:"type"`
	Source      string          `json:"source"`
	Confidence  float64         `json:"confidence"`
	State       string          `json:"state"`
	Evidence    json.RawMessage `json:"evidence"`
	Explanation string          `json:"explanation"`
	Ingested    bool            `json:"ingested"`
	FirstSeen   time.Time       `json:"first_seen"`
	LastSeen    time.Time       `json:"last_seen"`
	UpdatedAt   time.Time       `json:"updated_at"`
}

// GraphEvent is one append-only history row.
type GraphEvent struct {
	ID             int64           `json:"id"`
	TaskID         int64           `json:"task_id"`
	EntityID       *int64          `json:"entity_id,omitempty"`
	RelationshipID *int64          `json:"relationship_id,omitempty"`
	StableID       string          `json:"stable_id"`
	Kind           string          `json:"kind"`
	PreviousState  string          `json:"previous_state,omitempty"`
	State          string          `json:"state"`
	Reason         string          `json:"reason"`
	Detail         json.RawMessage `json:"detail"`
	CreatedBy      string          `json:"created_by"`
	CreatedAt      time.Time       `json:"created_at"`
}

// GraphSnapshotResult reports what one snapshot write changed.
type GraphSnapshotResult struct {
	Entities       int `json:"entities"`
	Relationships  int `json:"relationships"`
	EntityEvents   int `json:"entity_events"`
	RelationEvents int `json:"relation_events"`
}

const graphEntityCols = `id, task_id, stable_id, kind, COALESCE(label,''),
 COALESCE(asset_id,0), COALESCE(finding_id,0), COALESCE(attributes::text,'{}'),
 COALESCE(source,''), confidence, state, COALESCE(evidence::text,'[]'),
 COALESCE(explanation,''), ingested, first_seen, last_seen, updated_at`

func scanGraphEntity(row interface{ Scan(...any) error }) (*GraphEntity, error) {
	e := &GraphEntity{}
	var assetID, findingID int64
	var attrs, evidence string
	if err := row.Scan(&e.ID, &e.TaskID, &e.StableID, &e.Kind, &e.Label,
		&assetID, &findingID, &attrs, &e.Source, &e.Confidence, &e.State,
		&evidence, &e.Explanation, &e.Ingested, &e.FirstSeen, &e.LastSeen, &e.UpdatedAt); err != nil {
		return nil, err
	}
	if assetID > 0 {
		e.AssetID = &assetID
	}
	if findingID > 0 {
		e.FindingID = &findingID
	}
	e.Attributes = json.RawMessage(attrs)
	e.Evidence = json.RawMessage(evidence)
	return e, nil
}

const graphRelationshipCols = `r.id, r.task_id, r.stable_id,
 COALESCE(s.stable_id,''), COALESCE(d.stable_id,''), r.rel_type,
 COALESCE(r.source,''), r.confidence, r.state, COALESCE(r.evidence::text,'[]'),
 COALESCE(r.explanation,''), r.ingested, r.first_seen, r.last_seen, r.updated_at`

const graphRelationshipFrom = ` FROM graph_relationships r
 JOIN graph_entities s ON s.id = r.src_entity_id
 JOIN graph_entities d ON d.id = r.dst_entity_id`

func scanGraphRelationship(row interface{ Scan(...any) error }) (*GraphRelationship, error) {
	r := &GraphRelationship{}
	var evidence string
	if err := row.Scan(&r.ID, &r.TaskID, &r.StableID, &r.From, &r.To, &r.Type,
		&r.Source, &r.Confidence, &r.State, &evidence, &r.Explanation,
		&r.Ingested, &r.FirstSeen, &r.LastSeen, &r.UpdatedAt); err != nil {
		return nil, err
	}
	r.Evidence = json.RawMessage(evidence)
	return r, nil
}

func graphJSON(v any, empty string) string {
	if v == nil {
		return empty
	}
	raw, err := json.Marshal(v)
	if err != nil || len(raw) == 0 || string(raw) == "null" {
		return empty
	}
	return string(raw)
}

// ReplaceGraphSnapshot upserts a derivation result. Derived rows never
// overwrite ingested rows.
func (d *DB) ReplaceGraphSnapshot(ctx context.Context, taskID int64, entities []attackgraph.Entity, relationships []attackgraph.Relationship) (GraphSnapshotResult, error) {
	out := GraphSnapshotResult{}
	if taskID <= 0 {
		return out, errors.New("graph snapshot needs a task")
	}
	if len(entities) > 30000 || len(relationships) > 120000 {
		return out, errors.New("graph snapshot exceeds the storage bound")
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return out, err
	}
	defer tx.Rollback()

	ids := make(map[string]int64, len(entities))
	for _, e := range entities {
		if err := attackgraph.ValidateEntity(e); err != nil {
			return out, fmt.Errorf("entity %s: %w", e.StableID, err)
		}
		attrs := graphJSON(e.Attributes, "{}")
		evidence := graphJSON(e.Evidence, "[]")
		var id int64
		var prevState string
		var wasIngested bool
		err := tx.QueryRowContext(ctx, `SELECT id, state, ingested FROM graph_entities
 WHERE task_id=$1 AND stable_id=$2 FOR UPDATE`, taskID, e.StableID).Scan(&id, &prevState, &wasIngested)
		created := errors.Is(err, sql.ErrNoRows)
		if err != nil && !created {
			return out, err
		}
		if created {
			err = tx.QueryRowContext(ctx, `INSERT INTO graph_entities
 (task_id, stable_id, kind, label, asset_id, finding_id, attributes, source, confidence,
  state, evidence, explanation, ingested)
 VALUES ($1,$2,$3,$4,NULLIF($5,0),NULLIF($6,0),$7::jsonb,$8,$9,$10,$11::jsonb,$12,false)
 RETURNING id`,
				taskID, e.StableID, string(e.Kind), e.Label, e.AssetID, e.FindingID, attrs, e.Source,
				e.Confidence, string(e.State), evidence, e.Explanation).Scan(&id)
			if err != nil {
				return out, err
			}
			prevState = ""
		} else if wasIngested {
			// Explicit evidence wins; refresh only records that it was observed.
			_, err = tx.ExecContext(ctx, `UPDATE graph_entities SET last_seen=now(), updated_at=now()
 WHERE id=$1`, id)
			if err != nil {
				return out, err
			}
		} else {
			_, err = tx.ExecContext(ctx, `UPDATE graph_entities SET kind=$2, label=$3,
 asset_id=NULLIF($4,0), finding_id=NULLIF($5,0), attributes=$6::jsonb, source=$7,
 confidence=$8, state=$9, evidence=$10::jsonb, explanation=$11,
 last_seen=now(), updated_at=now() WHERE id=$1`,
				id, string(e.Kind), e.Label, e.AssetID, e.FindingID, attrs, e.Source,
				e.Confidence, string(e.State), evidence, e.Explanation)
			if err != nil {
				return out, err
			}
		}
		ids[e.StableID] = id
		out.Entities++
		if created || (prevState != string(e.State) && !wasIngested) {
			kind := "observed"
			if !created {
				kind = "state_change"
			}
			if err := insertGraphEvent(ctx, tx, taskID, &id, nil, e.StableID, kind,
				prevState, string(e.State), e.Explanation, "", ""); err != nil {
				return out, err
			}
			out.EntityEvents++
		}
	}

	for _, r := range relationships {
		if err := attackgraph.ValidateRelationship(r, nil); err != nil {
			return out, fmt.Errorf("relationship %s: %w", r.StableID, err)
		}
		src, ok := ids[r.From]
		if !ok {
			return out, fmt.Errorf("relationship %s source %q is not in the snapshot", r.StableID, r.From)
		}
		dst, ok := ids[r.To]
		if !ok {
			return out, fmt.Errorf("relationship %s destination %q is not in the snapshot", r.StableID, r.To)
		}
		stable := r.StableID
		if stable == "" {
			stable = r.From + "|" + string(r.Type) + "|" + r.To
		}
		evidence := graphJSON(r.Evidence, "[]")
		var id int64
		var prevState string
		var wasIngested bool
		err := tx.QueryRowContext(ctx, `SELECT id, state, ingested FROM graph_relationships
 WHERE task_id=$1 AND src_entity_id=$2 AND rel_type=$3 AND dst_entity_id=$4 FOR UPDATE`,
			taskID, src, string(r.Type), dst).Scan(&id, &prevState, &wasIngested)
		created := errors.Is(err, sql.ErrNoRows)
		if err != nil && !created {
			return out, err
		}
		if created {
			err = tx.QueryRowContext(ctx, `INSERT INTO graph_relationships
 (task_id, stable_id, src_entity_id, dst_entity_id, rel_type, source, confidence,
  state, evidence, explanation, ingested)
 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb,$10,false)
 RETURNING id`, taskID, stable, src, dst, string(r.Type), r.Source,
				r.Confidence, string(r.State), evidence, r.Explanation).Scan(&id)
			if err != nil {
				return out, err
			}
			prevState = ""
		} else if wasIngested {
			_, err = tx.ExecContext(ctx, `UPDATE graph_relationships SET last_seen=now(), updated_at=now()
 WHERE id=$1`, id)
			if err != nil {
				return out, err
			}
		} else {
			_, err = tx.ExecContext(ctx, `UPDATE graph_relationships SET source=$2, confidence=$3,
 state=$4, evidence=$5::jsonb, explanation=$6, last_seen=now(), updated_at=now() WHERE id=$1`,
				id, r.Source, r.Confidence, string(r.State), evidence, r.Explanation)
			if err != nil {
				return out, err
			}
		}
		out.Relationships++
		if created || (prevState != string(r.State) && !wasIngested) {
			kind := "observed"
			if !created {
				kind = "state_change"
			}
			if err := insertGraphEvent(ctx, tx, taskID, nil, &id, stable, kind,
				prevState, string(r.State), r.Explanation, "", ""); err != nil {
				return out, err
			}
			out.RelationEvents++
		}
	}
	if err := tx.Commit(); err != nil {
		return out, err
	}
	return out, nil
}

// IngestGraph stores explicit entities and relationships. The caller must have
// already authorised the task and sanitised the source string.
func (d *DB) IngestGraph(ctx context.Context, taskID int64, entities []attackgraph.Entity, relationships []attackgraph.Relationship, actor string) ([]GraphEntity, []GraphRelationship, error) {
	if taskID <= 0 {
		return nil, nil, errors.New("graph ingest needs a task")
	}
	if len(entities) == 0 && len(relationships) == 0 {
		return nil, nil, errors.New("nothing to ingest")
	}
	if len(entities) > 500 || len(relationships) > 2000 {
		return nil, nil, errors.New("ingest request exceeds the bound (500 entities / 2000 relationships)")
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, err
	}
	defer tx.Rollback()

	// Resolve endpoints from the payload plus already stored entities.
	lookup := map[string]attackgraph.Entity{}
	for _, e := range entities {
		lookup[e.StableID] = e
	}
	for _, r := range relationships {
		for _, id := range []string{r.From, r.To} {
			if _, ok := lookup[id]; ok {
				continue
			}
			row := tx.QueryRowContext(ctx, `SELECT `+graphEntityCols+` FROM graph_entities WHERE task_id=$1 AND stable_id=$2`, taskID, id)
			stored, err := scanGraphEntity(row)
			if err != nil {
				return nil, nil, fmt.Errorf("relationship endpoint %q: %w", id, err)
			}
			lookup[id] = attackgraph.Entity{StableID: stored.StableID, Kind: attackgraph.Kind(stored.Kind),
				Label: stored.Label, Source: stored.Source, Confidence: stored.Confidence,
				State: attackgraph.State(stored.State)}
		}
	}
	for _, e := range entities {
		if err := attackgraph.ValidateEntity(e); err != nil {
			return nil, nil, fmt.Errorf("entity %s: %w", e.StableID, err)
		}
	}
	for _, r := range relationships {
		if err := attackgraph.ValidateRelationship(r, func(id string) (attackgraph.Entity, bool) {
			e, ok := lookup[id]
			return e, ok
		}); err != nil {
			return nil, nil, fmt.Errorf("relationship %s: %w", r.StableID, err)
		}
	}

	outEntities := make([]GraphEntity, 0, len(entities))
	ids := map[string]int64{}
	for _, e := range entities {
		attrs := graphJSON(e.Attributes, "{}")
		evidence := graphJSON(e.Evidence, "[]")
		var id int64
		var prevState string
		var wasDerived bool
		err := tx.QueryRowContext(ctx, `SELECT id, state, NOT ingested FROM graph_entities
 WHERE task_id=$1 AND stable_id=$2 FOR UPDATE`, taskID, e.StableID).Scan(&id, &prevState, &wasDerived)
		created := errors.Is(err, sql.ErrNoRows)
		if err != nil && !created {
			return nil, nil, err
		}
		if !created && wasDerived {
			return nil, nil, fmt.Errorf("entity %s is derived from recorded facts and cannot be overwritten", e.StableID)
		}
		if created {
			err = tx.QueryRowContext(ctx, `INSERT INTO graph_entities
 (task_id, stable_id, kind, label, asset_id, finding_id, attributes, source, confidence,
  state, evidence, explanation, ingested)
 VALUES ($1,$2,$3,$4,NULLIF($5,0),NULLIF($6,0),$7::jsonb,$8,$9,$10,$11::jsonb,$12,true)
 RETURNING id`,
				taskID, e.StableID, string(e.Kind), e.Label, e.AssetID, e.FindingID, attrs, e.Source,
				e.Confidence, string(e.State), evidence, e.Explanation).Scan(&id)
			if err != nil {
				return nil, nil, err
			}
			prevState = ""
		} else {
			_, err = tx.ExecContext(ctx, `UPDATE graph_entities SET kind=$2, label=$3,
 asset_id=NULLIF($4,0), finding_id=NULLIF($5,0), attributes=$6::jsonb, source=$7,
 confidence=$8, state=$9, evidence=$10::jsonb, explanation=$11,
 last_seen=now(), updated_at=now() WHERE id=$1`,
				id, string(e.Kind), e.Label, e.AssetID, e.FindingID, attrs, e.Source,
				e.Confidence, string(e.State), evidence, e.Explanation)
			if err != nil {
				return nil, nil, err
			}
		}
		ids[e.StableID] = id
		kind := "ingested"
		if !created && prevState != string(e.State) {
			kind = "state_change"
		}
		if err := insertGraphEvent(ctx, tx, taskID, &id, nil, e.StableID, kind,
			prevState, string(e.State), e.Explanation, actor, "explicit ingestion"); err != nil {
			return nil, nil, err
		}
	}

	outRels := make([]GraphRelationship, 0, len(relationships))
	for _, r := range relationships {
		src, ok := ids[r.From]
		if !ok {
			// Endpoint already stored; resolve its id.
			if err := tx.QueryRowContext(ctx, `SELECT id FROM graph_entities WHERE task_id=$1 AND stable_id=$2`,
				taskID, r.From).Scan(&src); err != nil {
				return nil, nil, err
			}
		}
		dst, ok := ids[r.To]
		if !ok {
			if err := tx.QueryRowContext(ctx, `SELECT id FROM graph_entities WHERE task_id=$1 AND stable_id=$2`,
				taskID, r.To).Scan(&dst); err != nil {
				return nil, nil, err
			}
		}
		stable := r.StableID
		if stable == "" {
			stable = r.From + "|" + string(r.Type) + "|" + r.To
		}
		evidence := graphJSON(r.Evidence, "[]")
		var id int64
		var prevState string
		var wasDerived bool
		err := tx.QueryRowContext(ctx, `SELECT id, state, NOT ingested FROM graph_relationships
 WHERE task_id=$1 AND src_entity_id=$2 AND rel_type=$3 AND dst_entity_id=$4 FOR UPDATE`,
			taskID, src, string(r.Type), dst).Scan(&id, &prevState, &wasDerived)
		created := errors.Is(err, sql.ErrNoRows)
		if err != nil && !created {
			return nil, nil, err
		}
		if !created && wasDerived {
			return nil, nil, fmt.Errorf("relationship %s is derived and cannot be overwritten", stable)
		}
		if created {
			err = tx.QueryRowContext(ctx, `INSERT INTO graph_relationships
 (task_id, stable_id, src_entity_id, dst_entity_id, rel_type, source, confidence,
  state, evidence, explanation, ingested)
 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb,$10,true)
 RETURNING id`, taskID, stable, src, dst, string(r.Type), r.Source,
				r.Confidence, string(r.State), evidence, r.Explanation).Scan(&id)
			if err != nil {
				return nil, nil, err
			}
			prevState = ""
		} else {
			_, err = tx.ExecContext(ctx, `UPDATE graph_relationships SET source=$2, confidence=$3,
 state=$4, evidence=$5::jsonb, explanation=$6, last_seen=now(), updated_at=now() WHERE id=$1`,
				id, r.Source, r.Confidence, string(r.State), evidence, r.Explanation)
			if err != nil {
				return nil, nil, err
			}
		}
		kind := "ingested"
		if !created && prevState != string(r.State) {
			kind = "state_change"
		}
		if err := insertGraphEvent(ctx, tx, taskID, nil, &id, stable, kind,
			prevState, string(r.State), r.Explanation, actor, "explicit ingestion"); err != nil {
			return nil, nil, err
		}
		outRels = append(outRels, GraphRelationship{ID: id, TaskID: taskID, StableID: stable,
			From: r.From, To: r.To, Type: string(r.Type), Source: r.Source,
			Confidence: r.Confidence, State: string(r.State), Evidence: json.RawMessage(evidence),
			Explanation: r.Explanation, Ingested: true})
	}

	// Return the canonical stored rows for the entities that changed.
	for _, id := range ids {
		row := tx.QueryRowContext(ctx, `SELECT `+graphEntityCols+` FROM graph_entities WHERE id=$1`, id)
		e, err := scanGraphEntity(row)
		if err != nil {
			return nil, nil, err
		}
		outEntities = append(outEntities, *e)
	}
	if err := tx.Commit(); err != nil {
		return nil, nil, err
	}
	return outEntities, outRels, nil
}

func insertGraphEvent(ctx context.Context, tx *sql.Tx, taskID int64, entityID, relationshipID *int64,
	stableID, kind, prevState, state, reason, actor, note string) error {
	detail := "{}"
	if note != "" {
		detail = graphJSON(map[string]string{"note": note}, "{}")
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO graph_events
 (task_id, entity_id, relationship_id, stable_id, kind, previous_state, state, reason, detail, created_by)
 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb,$10)`,
		taskID, entityID, relationshipID, stableID, kind, prevState, state, reason, detail, actor)
	return err
}

// ListGraph returns stored entities and the relationships whose endpoints are
// in the returned set. Filters are optional. Total is the unfiltered count of
// matching entities for pagination.
func (d *DB) ListGraph(ctx context.Context, taskID int64, kind, state, relType string, limit, offset int) ([]GraphEntity, []GraphRelationship, int, error) {
	if taskID <= 0 {
		return nil, nil, 0, errors.New("graph list needs a task")
	}
	if limit <= 0 {
		limit = 500
	}
	if limit > 2000 {
		limit = 2000
	}
	if offset < 0 {
		offset = 0
	}
	where := []string{"task_id=$1"}
	args := []any{taskID}
	if kind = strings.TrimSpace(kind); kind != "" {
		args = append(args, kind)
		where = append(where, fmt.Sprintf("kind=$%d", len(args)))
	}
	if state = strings.TrimSpace(state); state != "" {
		args = append(args, state)
		where = append(where, fmt.Sprintf("state=$%d", len(args)))
	}
	clause := strings.Join(where, " AND ")
	var total int
	if err := d.QueryRowContext(ctx, `SELECT count(*) FROM graph_entities WHERE `+clause, args...).Scan(&total); err != nil {
		return nil, nil, 0, err
	}
	args = append(args, limit, offset)
	rows, err := d.QueryContext(ctx, `SELECT `+graphEntityCols+` FROM graph_entities
 WHERE `+clause+` ORDER BY kind, stable_id LIMIT $`+fmt.Sprint(len(args)-1)+` OFFSET $`+fmt.Sprint(len(args)), args...)
	if err != nil {
		return nil, nil, 0, err
	}
	defer rows.Close()
	entities := []GraphEntity{}
	byID := map[string]bool{}
	for rows.Next() {
		e, err := scanGraphEntity(rows)
		if err != nil {
			return nil, nil, 0, err
		}
		entities = append(entities, *e)
		byID[e.StableID] = true
	}
	if err := rows.Err(); err != nil {
		return nil, nil, 0, err
	}

	relWhere := []string{"r.task_id=$1"}
	relArgs := []any{taskID}
	if relType = strings.TrimSpace(relType); relType != "" {
		relArgs = append(relArgs, relType)
		relWhere = append(relWhere, fmt.Sprintf("r.rel_type=$%d", len(relArgs)))
	}
	relArgs = append(relArgs, 10000)
	rrows, err := d.QueryContext(ctx, `SELECT `+graphRelationshipCols+graphRelationshipFrom+
		` WHERE `+strings.Join(relWhere, " AND ")+` ORDER BY r.id LIMIT $`+fmt.Sprint(len(relArgs)), relArgs...)
	if err != nil {
		return nil, nil, 0, err
	}
	defer rrows.Close()
	rels := []GraphRelationship{}
	for rrows.Next() {
		r, err := scanGraphRelationship(rrows)
		if err != nil {
			return nil, nil, 0, err
		}
		if byID[r.From] && byID[r.To] {
			rels = append(rels, *r)
		}
	}
	return entities, rels, total, rrows.Err()
}

// GraphEntityDetail returns one entity, its incident relationships and recent
// history.
func (d *DB) GraphEntityDetail(ctx context.Context, taskID int64, stableID string) (*GraphEntity, []GraphRelationship, []GraphEvent, error) {
	row := d.QueryRowContext(ctx, `SELECT `+graphEntityCols+` FROM graph_entities WHERE task_id=$1 AND stable_id=$2`, taskID, stableID)
	e, err := scanGraphEntity(row)
	if err != nil {
		return nil, nil, nil, err
	}
	rows, err := d.QueryContext(ctx, `SELECT `+graphRelationshipCols+graphRelationshipFrom+
		` WHERE r.task_id=$1 AND (s.stable_id=$2 OR d.stable_id=$2) ORDER BY r.id LIMIT 500`, taskID, stableID)
	if err != nil {
		return nil, nil, nil, err
	}
	defer rows.Close()
	rels := []GraphRelationship{}
	for rows.Next() {
		r, err := scanGraphRelationship(rows)
		if err != nil {
			return nil, nil, nil, err
		}
		rels = append(rels, *r)
	}
	events, err := d.ListGraphEventsFor(ctx, taskID, stableID, 50)
	if err != nil {
		return nil, nil, nil, err
	}
	return e, rels, events, rows.Err()
}

// ListGraphEvents returns the newest events for a task.
func (d *DB) ListGraphEvents(ctx context.Context, taskID int64, limit int) ([]GraphEvent, error) {
	return d.ListGraphEventsFor(ctx, taskID, "", limit)
}

// ListGraphEventsFor returns the newest events, optionally for one stable id.
func (d *DB) ListGraphEventsFor(ctx context.Context, taskID int64, stableID string, limit int) ([]GraphEvent, error) {
	if limit <= 0 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}
	q := `SELECT id, task_id, entity_id, relationship_id, stable_id, kind,
 COALESCE(previous_state,''), COALESCE(state,''), COALESCE(reason,''),
 COALESCE(detail::text,'{}'), COALESCE(created_by,''), created_at
 FROM graph_events WHERE task_id=$1`
	args := []any{taskID}
	if stableID != "" {
		q += ` AND stable_id=$2`
		args = append(args, stableID)
	}
	args = append(args, limit)
	q += ` ORDER BY id DESC LIMIT $` + fmt.Sprint(len(args))
	rows, err := d.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []GraphEvent{}
	for rows.Next() {
		e := GraphEvent{}
		var detail string
		if err := rows.Scan(&e.ID, &e.TaskID, &e.EntityID, &e.RelationshipID, &e.StableID,
			&e.Kind, &e.PreviousState, &e.State, &e.Reason, &detail, &e.CreatedBy, &e.CreatedAt); err != nil {
			return nil, err
		}
		e.Detail = json.RawMessage(detail)
		out = append(out, e)
	}
	return out, rows.Err()
}

// StoredGraphEntities returns the canonical stored entities for a task (bounded),
// used to merge explicit evidence into a fresh derivation.
func (d *DB) StoredGraphEntities(ctx context.Context, taskID int64, ingestedOnly bool, limit int) ([]attackgraph.Entity, error) {
	if limit <= 0 || limit > 5000 {
		limit = 5000
	}
	q := `SELECT ` + graphEntityCols + ` FROM graph_entities WHERE task_id=$1`
	if ingestedOnly {
		q += ` AND ingested=true`
	}
	q += ` ORDER BY stable_id LIMIT $2`
	rows, err := d.QueryContext(ctx, q, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []attackgraph.Entity{}
	for rows.Next() {
		e, err := scanGraphEntity(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, attackgraph.Entity{
			StableID: e.StableID, Kind: attackgraph.Kind(e.Kind), Label: e.Label,
			Source: e.Source, Confidence: e.Confidence, State: attackgraph.State(e.State),
			Explanation: e.Explanation, Ingested: e.Ingested,
			FirstSeen: &e.FirstSeen, LastSeen: &e.LastSeen,
		})
	}
	return out, rows.Err()
}

// StoredGraphRelationships returns stored relationships, optionally only the
// explicitly ingested ones.
func (d *DB) StoredGraphRelationships(ctx context.Context, taskID int64, ingestedOnly bool, limit int) ([]attackgraph.Relationship, error) {
	if limit <= 0 || limit > 20000 {
		limit = 20000
	}
	q := `SELECT ` + graphRelationshipCols + graphRelationshipFrom + ` WHERE r.task_id=$1`
	if ingestedOnly {
		q += ` AND r.ingested=true`
	}
	q += ` ORDER BY r.id LIMIT $2`
	rows, err := d.QueryContext(ctx, q, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []attackgraph.Relationship{}
	for rows.Next() {
		r, err := scanGraphRelationship(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, attackgraph.Relationship{
			StableID: r.StableID, From: r.From, To: r.To, Type: attackgraph.RelationshipType(r.Type),
			Source: r.Source, Confidence: r.Confidence, State: attackgraph.State(r.State),
			Explanation: r.Explanation, Ingested: r.Ingested,
			FirstSeen: &r.FirstSeen, LastSeen: &r.LastSeen,
		})
	}
	return out, rows.Err()
}
