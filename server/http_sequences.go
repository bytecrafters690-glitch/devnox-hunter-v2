package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/httpseq"
)

// Phase 9: saved stateful HTTP sequences. The dashboard stores the step spec
// (sealed at rest — steps may carry credentials), shows a redacted view, and can
// dispatch a run through the existing http_sequence agent tool. Run-time
// variables are never persisted.

const httpSequenceMaxHosts = 50

type httpSequenceStepInput struct {
	Method  string            `json:"method,omitempty"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body,omitempty"`
	Extract map[string]string `json:"extract,omitempty"`
}

type httpSequenceSpecInput struct {
	Name        string                  `json:"name"`
	Description string                  `json:"description,omitempty"`
	TimeoutMS   int                     `json:"timeout_ms,omitempty"`
	Steps       []httpSequenceStepInput `json:"steps"`
}

type httpSequenceRunInput struct {
	Variables map[string]string `json:"variables,omitempty"`
	TimeoutMS int               `json:"timeout_ms,omitempty"`
}

func (in *httpSequenceSpecInput) steps() []httpseq.Step {
	out := make([]httpseq.Step, 0, len(in.Steps))
	for _, st := range in.Steps {
		out = append(out, httpseq.Step{Method: st.Method, URL: st.URL, Headers: st.Headers, Body: st.Body, Extract: st.Extract})
	}
	return out
}

// sequenceHosts names the static hosts the sequence talks to (templated hosts
// cannot be resolved before run time and are reported as such by the gate).
func sequenceHosts(steps []httpseq.Step) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(steps))
	for _, st := range steps {
		if strings.Contains(st.URL, "{{") {
			continue
		}
		u, err := url.Parse(strings.TrimSpace(st.URL))
		if err != nil || u.Hostname() == "" {
			continue
		}
		h := strings.ToLower(u.Hostname())
		if !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
		if len(out) >= httpSequenceMaxHosts {
			break
		}
	}
	sort.Strings(out)
	return out
}

// checkSequenceTargets refuses to save or run a sequence whose concrete targets
// the task's scope does not authorize. A templated URL is checked after
// rendering when every referenced variable is known at dispatch time; otherwise
// the tool's per-request gate decides at run time.
func checkSequenceTargets(ctx context.Context, t *Task, steps []httpseq.Step, vars map[string]string) (string, error) {
	for i, st := range steps {
		raw := strings.TrimSpace(st.URL)
		if strings.Contains(raw, "{{") {
			rendered, err := httpseq.Render(raw, vars)
			if err != nil {
				// A variable only known at run time: the tool renders and gates every
				// request, and it enforces the absolute http(s) rule itself.
				continue
			}
			raw = rendered
		}
		if msg, err := gatePrecheck(ctx, t, "http_sequence", raw); err != nil {
			return "", err
		} else if msg != "" {
			return fmt.Sprintf("step %d: %s", i+1, msg), nil
		}
	}
	return "", nil
}

// POST /api/tasks/{id}/http-sequences
func (s *Server) createHTTPSequence(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	var in httpSequenceSpecInput
	if !decodeOperationBody(w, r, &in) {
		return
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		writeErr(w, 400, "name is required")
		return
	}
	steps := in.steps()
	limits := httpseq.DefaultLimits()
	if err := httpseq.Validate(steps, nil, limits); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if msg, err := checkSequenceTargets(r.Context(), t, steps, nil); err != nil {
		writeErr(w, 500, err.Error())
		return
	} else if msg != "" {
		writeErr(w, 403, msg)
		return
	}
	timeoutMS := in.TimeoutMS
	if timeoutMS < 0 || timeoutMS > 60000 {
		writeErr(w, 400, "timeout_ms must be between 0 and 60000")
		return
	}
	spec, err := json.Marshal(map[string]any{
		"steps": steps, "timeout_ms": timeoutMS,
	})
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	seq, err := s.m.pg.CreateHTTPSequence(r.Context(), db.HTTPSequenceCreate{
		TaskID: taskIDInt(t), Name: name, Description: strings.TrimSpace(in.Description),
		Spec: spec, Hosts: sequenceHosts(steps), StepCount: len(steps), CreatedBy: s.approver(r),
	})
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 201, map[string]any{"sequence": sequenceMetaView(seq)})
}

// GET /api/tasks/{id}/http-sequences
func (s *Server) listHTTPSequences(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	seqs, err := s.m.pg.ListHTTPSequences(r.Context(), taskIDInt(t))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	out := make([]map[string]any, 0, len(seqs))
	for _, seq := range seqs {
		out = append(out, sequenceMetaView(seq))
	}
	writeJSON(w, 200, map[string]any{"sequences": out})
}

// GET /api/tasks/{id}/http-sequences/{seq}
func (s *Server) getHTTPSequence(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	seqID, ok := parsePathID(w, r, "seq")
	if !ok {
		return
	}
	seq, err := s.m.pg.GetHTTPSequence(r.Context(), taskIDInt(t), seqID)
	if errors.Is(err, db.ErrHTTPSequenceNotFound) {
		writeErr(w, 404, err.Error())
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	view := sequenceMetaView(seq)
	view["spec"] = redactSequenceSpec(seq.Spec)
	writeJSON(w, 200, map[string]any{"sequence": view})
}

// DELETE /api/tasks/{id}/http-sequences/{seq}
func (s *Server) deleteHTTPSequence(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	seqID, ok := parsePathID(w, r, "seq")
	if !ok {
		return
	}
	if err := s.m.pg.DeleteHTTPSequence(r.Context(), taskIDInt(t), seqID); err != nil {
		if errors.Is(err, db.ErrHTTPSequenceNotFound) {
			writeErr(w, 404, err.Error())
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": true, "sequence_id": seqID})
}

// POST /api/tasks/{id}/http-sequences/{seq}/run
func (s *Server) runHTTPSequence(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	seqID, ok := parsePathID(w, r, "seq")
	if !ok {
		return
	}
	seq, err := s.m.pg.GetHTTPSequence(r.Context(), taskIDInt(t), seqID)
	if errors.Is(err, db.ErrHTTPSequenceNotFound) {
		writeErr(w, 404, err.Error())
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	var in httpSequenceRunInput
	if !decodeOperationBody(w, r, &in) {
		return
	}
	if s.sequenceCapture() == nil {
		writeErr(w, 409, "traffic capture is off, so a sequence run would record no exchange and could not become evidence; enable traffic capture first")
		return
	}
	steps, timeoutMS, err := decodeStoredSequence(seq.Spec)
	if err != nil {
		writeErr(w, 500, "stored sequence is unreadable: "+err.Error())
		return
	}
	limits := httpseq.DefaultLimits()
	if err := httpseq.Validate(steps, in.Variables, limits); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if msg, err := checkSequenceTargets(r.Context(), t, steps, in.Variables); err != nil {
		writeErr(w, 500, err.Error())
		return
	} else if msg != "" {
		writeErr(w, 403, msg)
		return
	}
	if in.TimeoutMS > 0 && in.TimeoutMS <= 60000 {
		timeoutMS = in.TimeoutMS
	}
	toolInput, err := json.Marshal(map[string]any{
		"steps": steps, "variables": in.Variables, "timeout_ms": timeoutMS,
	})
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	job, created, err := s.admitOperation(r, db.OperationJobCreate{
		TaskID: taskIDInt(t), Kind: db.OperationHTTPSequence,
		Target:      fmt.Sprintf("sequence:%d", seq.ID),
		DedupKey:    fmt.Sprintf("sequence:%d", seq.ID),
		RequestedBy: s.approver(r),
	}, func(ctx context.Context) operationOutcome {
		return s.runSequenceOperation(t, toolInput, ctx)
	})
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	code := http.StatusAccepted
	if !created {
		code = http.StatusOK
	}
	writeJSON(w, code, map[string]any{
		"job_id": job.ID, "sequence_id": seq.ID, "task_id": job.TaskID,
		"status": job.Status, "kind": job.Kind, "deduplicated": !created,
	})
}

func (s *Server) runSequenceOperation(t *Task, toolInput json.RawMessage, ctx context.Context) operationOutcome {
	ctx, cancel := context.WithTimeout(ctx, operationSequenceTimeout)
	defer cancel()
	ctx = operationGateContext(ctx, t)
	res, err := s.operationToolSet(t).HTTPSequenceTool().Call(ctx, toolInput, nil)
	if err != nil {
		return operationOutcome{Status: db.OperationFailed, Error: err.Error()}
	}
	text := res.Flatten()
	if res.IsError {
		return operationOutcome{Status: db.OperationFailed, Error: text}
	}
	var out struct {
		Completed bool              `json:"completed"`
		Steps     []httpseq.StepRun `json:"steps"`
		Variables []string          `json:"variables"`
		StoppedAt int               `json:"stopped_at"`
		Error     string            `json:"error"`
	}
	if json.Unmarshal([]byte(text), &out) != nil {
		return operationOutcome{Status: db.OperationFailed, Error: "the sequence returned an unexpected result"}
	}
	summary := map[string]any{
		"completed": out.Completed, "variables": out.Variables,
		"steps": sanitizeSequenceSteps(out.Steps),
	}
	if out.StoppedAt > 0 {
		summary["stopped_at"] = out.StoppedAt
		summary["error"] = out.Error
	}
	status := db.OperationCompleted
	if !out.Completed {
		status = db.OperationFailed
	}
	return operationOutcome{Status: status, Result: summary}
}

func decodeStoredSequence(spec json.RawMessage) ([]httpseq.Step, int, error) {
	var stored struct {
		Steps     []httpSequenceStepInput `json:"steps"`
		TimeoutMS int                     `json:"timeout_ms"`
	}
	if err := json.Unmarshal(spec, &stored); err != nil {
		return nil, 0, err
	}
	in := httpSequenceSpecInput{Steps: stored.Steps}
	return in.steps(), stored.TimeoutMS, nil
}

func sequenceMetaView(seq *db.HTTPSequence) map[string]any {
	return map[string]any{
		"id": seq.ID, "task_id": seq.TaskID, "name": seq.Name, "description": seq.Description,
		"hosts": seq.Hosts, "step_count": seq.StepCount, "created_by": seq.CreatedBy,
		"created_at": seq.CreatedAt, "updated_at": seq.UpdatedAt,
	}
}

// redactSequenceSpec is the dashboard view of a saved spec: header values stay
// sealed, bodies are reported by size only, and credential-looking query values
// (and any URL userinfo) are masked.
func redactSequenceSpec(spec json.RawMessage) map[string]any {
	steps, timeoutMS, err := decodeStoredSequence(spec)
	if err != nil {
		return map[string]any{"steps": []any{}, "timeout_ms": 0, "unreadable": true}
	}
	out := make([]map[string]any, 0, len(steps))
	for _, st := range steps {
		headers := make([]string, 0, len(st.Headers))
		for k := range st.Headers {
			headers = append(headers, k)
		}
		sort.Strings(headers)
		extract := make([]string, 0, len(st.Extract))
		for k := range st.Extract {
			extract = append(extract, k)
		}
		sort.Strings(extract)
		view := map[string]any{
			"method": st.Method, "url": redactURL(st.URL),
			"headers": headers, "headers_sealed": len(st.Headers) > 0,
			"body_bytes": len(st.Body), "extract": extract,
		}
		out = append(out, view)
	}
	return map[string]any{"steps": out, "timeout_ms": timeoutMS}
}

func sanitizeSequenceSteps(steps []httpseq.StepRun) []map[string]any {
	out := make([]map[string]any, 0, len(steps))
	for _, st := range steps {
		view := map[string]any{
			"index": st.Index, "method": st.Method, "url": redactURL(st.URL),
			"status": st.Status, "duration_ms": st.DurationMS, "content_type": st.ContentType,
			"location": redactURL(st.Location), "body_bytes": st.BodyBytes,
			"body_truncated": st.BodyTruncated, "preview": st.Preview,
			"cookies_set": st.CookiesSet, "extracted": st.Extracted,
			"traffic_id": st.TrafficID, "recorded": st.Recorded, "error": st.Error,
		}
		out = append(out, view)
	}
	return out
}

// sensitiveQueryKeys are masked wherever a URL is shown in the dashboard. The
// list is deliberately broad: a masked value costs a little usability, a leaked
// token costs the engagement.
var sensitiveQueryKeys = map[string]bool{
	"access_token": true, "api_key": true, "apikey": true, "auth": true, "authorization": true,
	"client_secret": true, "code": true, "csrf": true, "csrftoken": true, "id_token": true,
	"jwt": true, "key": true, "password": true, "passwd": true, "pwd": true,
	"refresh_token": true, "secret": true, "session": true, "sessionid": true, "sig": true,
	"signature": true, "token": true,
}

func redactURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	if u.User != nil {
		u.User = url.User("[redacted]")
	}
	if u.RawQuery != "" {
		q := u.Query()
		changed := false
		for k := range q {
			if sensitiveQueryKeys[strings.ToLower(k)] {
				q.Set(k, "[redacted]")
				changed = true
			}
		}
		if changed {
			u.RawQuery = q.Encode()
		}
	}
	return u.String()
}
