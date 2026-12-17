package server

// Vuln probe API (Step 9): operation job for the agent vuln_probe tool.
// Unlike diff_runs, probe results are transient — hits are candidates for
// verify_finding, not persisted. The operation job records the execution for
// observability (operations table), but the result payload is the structured
// probe output returned directly.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/Autumn-27/artex/covsched"
	"github.com/Autumn-27/artex/db"
)

const operationProbeTimeout = 2 * time.Minute

// POST /api/tasks/{id}/probe/run — dispatch a vuln_probe battery as an
// operation job. The URL must be in scope; the class must be known.
func (s *Server) runTaskProbe(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	var in json.RawMessage
	if !decodeOperationBody(w, r, &in) {
		return
	}
	// Pre-check: URL and class must be valid before queueing.
	var probe struct {
		Class string `json:"class"`
		URL   string `json:"url"`
	}
	_ = json.Unmarshal(in, &probe)
	if probe.URL == "" {
		writeErr(w, 400, "url is required")
		return
	}
	if probe.Class == "" {
		writeErr(w, 400, "class is required")
		return
	}
	// Class must be known (case-insensitive match).
	valid := false
	for _, c := range []string{"exposure", "graphql_introspect", "cors", "crlf", "open_redirect",
		"hpp", "ssti", "xxe", "lfi", "cmdi", "sqli_error", "deserialization",
		"prototype_pollution", "cache_poison", "subdomain_takeover"} {
		if strings.EqualFold(probe.Class, c) {
			valid = true
			break
		}
	}
	if !valid {
		writeErr(w, 400, fmt.Sprintf("unknown class %q — supported: %s", probe.Class,
			"exposure, graphql_introspect, cors, crlf, open_redirect, hpp, ssti, xxe, lfi, cmdi, sqli_error, deserialization, prototype_pollution, cache_poison, subdomain_takeover"))
		return
	}
	if msg, _ := gatePrecheck(r.Context(), t, "vuln_probe", probe.URL); msg != "" {
		writeErr(w, 403, msg)
		return
	}
	job, created, err := s.admitOperation(r, db.OperationJobCreate{
		TaskID: taskIDInt(t), Kind: db.OperationVulnProbe,
		Target:      probe.URL,
		DedupKey:    fmt.Sprintf("probe|%s|%s", probe.Class, probe.URL),
		RequestedBy: s.approver(r),
	}, func(ctx context.Context) operationOutcome {
		return s.runProbeOperation(t, in, ctx)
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
		"job_id": job.ID, "task_id": job.TaskID, "status": job.Status,
		"kind": job.Kind, "deduplicated": !created,
	})
}

func (s *Server) runProbeOperation(t *Task, toolInput json.RawMessage, ctx context.Context) operationOutcome {
	ctx, cancel := context.WithTimeout(ctx, operationProbeTimeout)
	defer cancel()
	ctx = operationGateContext(ctx, t)
	res, err := s.operationToolSet(t).VulnProbeTool().Call(ctx, toolInput, nil)
	if err != nil {
		return operationOutcome{Status: db.OperationFailed, Error: err.Error()}
	}
	text := res.Flatten()
	if res.IsError {
		return operationOutcome{Status: db.OperationFailed, Error: text}
	}
	var out map[string]any
	if json.Unmarshal([]byte(text), &out) != nil {
		return operationOutcome{Status: db.OperationFailed, Error: "the probe returned an unexpected result"}
	}
	// Extract summary fields: class, endpoint, requests, hits, and the full result.
	summary := map[string]any{}
	for _, k := range []string{"class", "endpoint", "requests", "hits"} {
		if v, ok := out[k]; ok {
			summary[k] = v
		}
	}
	if full, ok := out["result"]; ok {
		summary["result"] = full
	}
	// Auto-record the outcome into vuln_coverage so the Step-14 scheduler sees
	// probe results without the agent calling coverage_scheduler/record.
	s.recordProbeCoverage(t, out)
	return operationOutcome{Status: db.OperationCompleted, Result: summary}
}

// probeClassToVulnClass maps vuln_probe battery names onto the coverage
// scheduler's vuln_class vocabulary.
var probeClassToVulnClass = map[string]string{
	"sqli_error": "sqli", "graphql_introspect": "graphql",
	"prototype_pollution": "prototype_pollution", "cache_poison": "cache_poison",
	"subdomain_takeover": "subdomain_takeover", "open_redirect": "open_redirect",
	"ssti": "ssti", "xxe": "xxe", "lfi": "lfi", "cmdi": "cmdi",
	"deserialization": "deserialization", "hpp": "hpp", "crlf": "crlf",
	"exposure": "exposure", "cors": "cors",
}

// recordProbeCoverage upserts a vuln_coverage cell for the probed endpoint.
// Best-effort: coverage bookkeeping never fails the probe operation.
func (s *Server) recordProbeCoverage(t *Task, out map[string]any) {
	if t.Store == nil {
		return
	}
	class, _ := out["class"].(string)
	endpoint, _ := out["endpoint"].(string)
	vclass := probeClassToVulnClass[class]
	if vclass == "" || endpoint == "" {
		return
	}
	// hits may be a number or a list depending on probe result shape.
	hit := false
	switch h := out["hits"].(type) {
	case float64:
		hit = h > 0
	case []any:
		hit = len(h) > 0
	}
	state := "tested"
	if hit {
		state = "hit"
	}
	// Find the endpoint asset row for this URL (asset_id 0 fallback keeps the
	// cell task-scoped when no asset row matches).
	var assetID int64
	if assets, err := t.Store.ListEndpointAssets(context.Background(), 500); err == nil {
		for _, a := range assets {
			if a != nil && (a.URL == endpoint || strings.HasPrefix(endpoint, a.URL) || strings.HasPrefix(a.URL, endpoint)) {
				assetID = a.ID
				break
			}
		}
	}
	_ = t.Store.UpsertVulnCoverage(context.Background(), assetID, endpoint, vclass, state, covsched.Priority(vclass))
	_ = t.Store.RecordVulnCoverageResult(context.Background(), assetID, endpoint, vclass, state, class)
}
