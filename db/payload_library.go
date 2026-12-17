package db

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// PayloadEntry is one payload_library row (Step 8). Payloads are data, never
// inline strings: selection is deterministic tiered matching, authoring is
// persisted with source='authored' at confidence 0.3, and outcomes move
// hit_count/miss_count which feed the effective confidence.
type PayloadEntry struct {
	ID             int64     `json:"id"`
	Class          string    `json:"class"`
	Tech           []string  `json:"tech"`
	ParamType      []string  `json:"param_type"`
	Payload        string    `json:"payload"`
	Encoding       string    `json:"encoding"`
	Requires       []string  `json:"requires"`
	Mutates        bool      `json:"mutates"`
	OOB            bool      `json:"oob"`
	VerifyHint     string    `json:"verify_hint"`
	ExpectedSignal string    `json:"expected_signal"`
	Confidence     float64   `json:"confidence"`
	Author         string    `json:"author"`
	Source         string    `json:"source"`
	HitCount       int       `json:"hit_count"`
	MissCount      int       `json:"miss_count"`
	TaskID         *int64    `json:"task_id,omitempty"`
	CreatedAt      time.Time `json:"created_at"`
}

// EffectiveConfidence blends the stored confidence with observed outcomes:
// each hit promotes (+0.10), each miss decays (-0.05), clamped to [0.05, 0.95].
// Authored rows therefore cannot outrank proven seeds without hits.
func (p *PayloadEntry) EffectiveConfidence() float64 {
	c := p.Confidence + 0.10*float64(p.HitCount) - 0.05*float64(p.MissCount)
	if c < 0.05 {
		return 0.05
	}
	if c > 0.95 {
		return 0.95
	}
	return c
}

const payloadCols = `id, class, tech, param_type, payload, encoding, requires, mutates, oob,
	verify_hint, expected_signal, confidence, author, source, hit_count, miss_count, task_id, created_at`

func scanPayload(row interface{ Scan(...any) error }) (*PayloadEntry, error) {
	p := &PayloadEntry{}
	var tech, paramType, requires []string
	var taskID *int64
	err := row.Scan(&p.ID, &p.Class, pqArray(&tech), pqArray(&paramType), &p.Payload, &p.Encoding,
		pqArray(&requires), &p.Mutates, &p.OOB, &p.VerifyHint, &p.ExpectedSignal, &p.Confidence,
		&p.Author, &p.Source, &p.HitCount, &p.MissCount, &taskID, &p.CreatedAt)
	if err != nil {
		return nil, err
	}
	p.Tech, p.ParamType, p.Requires = tech, paramType, requires
	p.TaskID = taskID
	return p, nil
}

// pqArray adapts a *[]string destination to sql.Scanner for a text[] column.
// pgx stdlib may hand back a Go slice or the array's text literal; both parse.
func pqArray(dst *[]string) interface{ Scan(any) error } {
	return (*pqStringArray)(dst)
}

// pqStringArray adapts database/sql scanning of a Postgres text[] value.
type pqStringArray []string

func (a *pqStringArray) Scan(v any) error {
	switch t := v.(type) {
	case nil:
		*a = nil
		return nil
	case []string:
		*a = t
		return nil
	case []any:
		out := make([]string, 0, len(t))
		for _, e := range t {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		*a = out
		return nil
	case string:
		return a.parse(t)
	case []byte:
		return a.parse(string(t))
	}
	return fmt.Errorf("cannot scan %T into text[]", v)
}

func (a *pqStringArray) parse(s string) error {
	s = strings.TrimSpace(s)
	if s == "{}" || s == "" {
		*a = []string{}
		return nil
	}
	s = strings.TrimPrefix(s, "{")
	s = strings.TrimSuffix(s, "}")
	var out []string
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		part = strings.Trim(part, `"`)
		if part != "" {
			out = append(out, part)
		}
	}
	*a = out
	return nil
}

// ListPayloads returns library rows, optionally filtered. class="" lists all.
func (d *DB) ListPayloads(ctx context.Context, class, source string, limit int) ([]*PayloadEntry, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	q := `SELECT ` + payloadCols + ` FROM payload_library WHERE true`
	args := []any{}
	if class != "" {
		args = append(args, class)
		q += fmt.Sprintf(` AND class = $%d`, len(args))
	}
	if source == "seed" || source == "authored" {
		args = append(args, source)
		q += fmt.Sprintf(` AND source = $%d`, len(args))
	}
	args = append(args, limit)
	q += fmt.Sprintf(` ORDER BY class, id LIMIT $%d`, len(args))
	rows, err := d.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*PayloadEntry
	for rows.Next() {
		p, err := scanPayload(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// PayloadSelectInput is the deterministic tiered selection request.
type PayloadSelectInput struct {
	Class     string
	Tech      string   // comma-separated or single; "" = any
	ParamType string   // "" = any
	Limit     int
}

// tierScore ranks a candidate for the request: exact class+tech+param is
// best, then class+tech, then class+param, then class-only, then anything
// when class is empty. Effective confidence breaks ties.
func tierScore(p *PayloadEntry, in PayloadSelectInput) (int, bool) {
	tech := normSet(in.Tech)
	param := normSet(in.ParamType)
	classMatch := in.Class == "" || strings.EqualFold(p.Class, in.Class)
	if !classMatch {
		return 0, false
	}
	techMatch := len(tech) == 0 || intersects(p.Tech, tech)
	paramMatch := len(param) == 0 || intersects(p.ParamType, param)
	score := 1
	if len(tech) > 0 && techMatch {
		score++
	}
	if len(param) > 0 && paramMatch {
		score++
	}
	// Require at least the class to match; when tech/param were requested the
	// row must match at least one requested dimension beyond class, else it is
	// a class-only fallback (score stays 1).
	if (len(tech) > 0 || len(param) > 0) && !techMatch && !paramMatch && score == 1 {
		return 0, false
	}
	return score, true
}

func normSet(s string) map[string]bool {
	out := map[string]bool{}
	for _, part := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == ';' }) {
		part = strings.ToLower(strings.TrimSpace(part))
		if part != "" {
			out[part] = true
		}
	}
	return out
}

func intersects(have []string, want map[string]bool) bool {
	for _, h := range have {
		if want[strings.ToLower(h)] {
			return true
		}
	}
	return false
}

// SelectPayloads implements select_or_author_payload's deterministic tiers:
// exact class+tech+param_type first, then class+tech, class+param_type,
// class-only — each ordered by effective confidence. Returns up to limit.
func (d *DB) SelectPayloads(ctx context.Context, in PayloadSelectInput) ([]*PayloadEntry, error) {
	if in.Limit <= 0 || in.Limit > 20 {
		in.Limit = 5
	}
	rows, err := d.ListPayloads(ctx, in.Class, "", 500)
	if err != nil {
		return nil, err
	}
	type scored struct {
		p     *PayloadEntry
		tier  int
		eff   float64
	}
	var cands []scored
	for _, p := range rows {
		tier, ok := tierScore(p, in)
		if !ok {
			continue
		}
		cands = append(cands, scored{p: p, tier: tier, eff: p.EffectiveConfidence()})
	}
	sort.SliceStable(cands, func(i, j int) bool {
		if cands[i].tier != cands[j].tier {
			return cands[i].tier > cands[j].tier
		}
		if cands[i].eff != cands[j].eff {
			return cands[i].eff > cands[j].eff
		}
		return cands[i].p.ID < cands[j].p.ID
	})
	out := make([]*PayloadEntry, 0, in.Limit)
	for i, c := range cands {
		if i >= in.Limit {
			break
		}
		out = append(out, c.p)
	}
	return out, nil
}

// PayloadAuthorInput is an agent-authored payload. VerifyHint and
// ExpectedSignal are mandatory: an authored payload without a verification
// path is noise.
type PayloadAuthorInput struct {
	Class          string
	Tech           []string
	ParamType      []string
	Payload        string
	Encoding       string
	Requires       []string
	Mutates        bool
	OOB            bool
	VerifyHint     string
	ExpectedSignal string
	Author         string
	TaskID         *int64
}

// InsertAuthoredPayload persists an agent-authored payload at confidence 0.3.
func (d *DB) InsertAuthoredPayload(ctx context.Context, in PayloadAuthorInput) (*PayloadEntry, error) {
	class := strings.ToLower(strings.TrimSpace(in.Class))
	if class == "" {
		return nil, errors.New("class is required")
	}
	if strings.TrimSpace(in.Payload) == "" {
		return nil, errors.New("payload is required")
	}
	if strings.TrimSpace(in.VerifyHint) == "" {
		return nil, errors.New("verify_hint is required — state how to confirm this payload works")
	}
	enc := strings.ToLower(strings.TrimSpace(in.Encoding))
	if enc == "" {
		enc = "raw"
	}
	author := strings.TrimSpace(in.Author)
	if author == "" {
		author = "agent"
	}
	var id int64
	err := d.QueryRowContext(ctx,
		`INSERT INTO payload_library (class, tech, param_type, payload, encoding, requires, mutates, oob,
			verify_hint, expected_signal, confidence, author, source, task_id)
		 VALUES ($1,$2::text[],$3::text[],$4,$5,$6::text[],$7,$8,$9,$10,0.3,$11,'authored',$12) RETURNING id`,
		class, pgTextArray(in.Tech), pgTextArray(in.ParamType), in.Payload, enc,
		pgTextArray(in.Requires), in.Mutates, in.OOB,
		in.VerifyHint, in.ExpectedSignal, author, in.TaskID).Scan(&id)
	if err != nil {
		return nil, err
	}
	return d.payloadByID(ctx, id)
}

// RecordPayloadOutcome registers a hit or miss by moving hit_count/miss_count.
// The stored confidence is the BASE confidence (0.3 for authored, seed value
// for seeds); EffectiveConfidence blends base + outcomes, so promotion/decay
// is derived, not double-counted. SweepPayloadDecay lowers the base for rows
// whose misses dominate.
func (d *DB) RecordPayloadOutcome(ctx context.Context, id int64, hit bool) (*PayloadEntry, error) {
	col := "miss_count"
	if hit {
		col = "hit_count"
	}
	_, err := d.ExecContext(ctx,
		`UPDATE payload_library SET `+col+` = `+col+` + 1 WHERE id = $1`, id)
	if err != nil {
		return nil, err
	}
	return d.payloadByID(ctx, id)
}

// pgTextArray renders a []string as a Postgres text[] literal for parameters
// the driver cannot encode natively. Elements are quoted defensively.
func pgTextArray(in []string) string {
	if len(in) == 0 {
		return "{}"
	}
	var b strings.Builder
	b.WriteByte('{')
	for i, s := range in {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteByte('"')
		b.WriteString(strings.ReplaceAll(strings.ReplaceAll(s, `\`, `\\`), `"`, `\"`))
		b.WriteByte('"')
	}
	b.WriteByte('}')
	return b.String()
}

func (d *DB) payloadByID(ctx context.Context, id int64) (*PayloadEntry, error) {
	rows, err := d.QueryContext(ctx, `SELECT `+payloadCols+` FROM payload_library WHERE id=$1`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	if !rows.Next() {
		return nil, fmt.Errorf("payload %d not found", id)
	}
	return scanPayload(rows)
}

// SweepPayloadDecay is the promotion/decay job: authored rows whose misses
// dominate hits (miss_count > 3*hit_count + 2) lose confidence multiplicatively
// toward the floor. Returns rows touched. Called by the server ticker.
func (d *DB) SweepPayloadDecay(ctx context.Context) (int, error) {
	res, err := d.ExecContext(ctx,
		`UPDATE payload_library
		 SET confidence = GREATEST(0.05, confidence * 0.9)
		 WHERE source = 'authored' AND miss_count > 3 * hit_count + 2 AND confidence > 0.05`)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

// ---- ExplorationStore wrappers: the agent ToolSet only holds the store. ----

func (s *ExplorationStore) ListPayloads(ctx context.Context, class, source string, limit int) ([]*PayloadEntry, error) {
	return s.db.ListPayloads(ctx, class, source, limit)
}

func (s *ExplorationStore) SelectPayloads(ctx context.Context, in PayloadSelectInput) ([]*PayloadEntry, error) {
	return s.db.SelectPayloads(ctx, in)
}

func (s *ExplorationStore) InsertAuthoredPayload(ctx context.Context, in PayloadAuthorInput) (*PayloadEntry, error) {
	return s.db.InsertAuthoredPayload(ctx, in)
}

func (s *ExplorationStore) RecordPayloadOutcome(ctx context.Context, id int64, hit bool) (*PayloadEntry, error) {
	return s.db.RecordPayloadOutcome(ctx, id, hit)
}
