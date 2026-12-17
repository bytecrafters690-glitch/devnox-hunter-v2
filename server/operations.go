package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/verification"
	actool "github.com/Autumn-27/norma/tool"
)

// Phase 9: dashboard-triggered operations. The dashboard never runs a second
// engine: each operation dispatches the existing agent tool (verify_finding,
// secret_scan, dependency_scan, http_sequence) through a ToolSet wired exactly as
// a worker's, under the task's target-gate scope. The operation_jobs row is the
// durable lifecycle/audit trail; the job result is a redacted summary only.

const (
	operationRequestLimit     = 256 << 10
	operationMaxResultBytes   = 128 << 10
	operationVerifyTimeout    = 3 * time.Minute
	operationScanTimeout      = 15 * time.Minute
	operationSequenceTimeout  = 5 * time.Minute
	operationGatePrecheckWait = 5 * time.Second
)

type operationRunner struct {
	s      *Server
	mu     sync.Mutex
	cancel map[int64]context.CancelFunc
}

func newOperationRunner(s *Server) *operationRunner {
	return &operationRunner{s: s, cancel: map[int64]context.CancelFunc{}}
}

// operationOutcome is what a run function reports back to the runner.
type operationOutcome struct {
	Status    string
	ResultRef string
	Result    any
	Error     string
}

// launch runs one admitted job on the server context (not the request context:
// a page reload must not abort a dispatched operation) and persists its
// terminal state.
func (o *operationRunner) launch(job *db.OperationJob, run func(ctx context.Context) operationOutcome) {
	ctx, cancel := context.WithCancel(o.s.ctx)
	o.mu.Lock()
	o.cancel[job.ID] = cancel
	o.mu.Unlock()
	go func() {
		defer func() {
			cancel()
			o.mu.Lock()
			delete(o.cancel, job.ID)
			o.mu.Unlock()
		}()
		started, err := o.s.m.pg.StartOperationJob(context.Background(), job.ID)
		if err != nil {
			log.Printf("[operations] job %d: start: %v", job.ID, err)
			return
		}
		if !started {
			return // cancelled before the runner picked it up
		}
		out := run(ctx)
		switch {
		case errors.Is(ctx.Err(), context.Canceled):
			out = operationOutcome{Status: db.OperationCancelled, Error: "cancelled by the operator"}
		case errors.Is(ctx.Err(), context.DeadlineExceeded):
			out = operationOutcome{Status: db.OperationFailed, Error: "the operation exceeded its time limit"}
		case out.Status == "":
			out.Status = db.OperationCompleted
		}
		finishCtx, cancelFinish := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancelFinish()
		var raw json.RawMessage
		if out.Result != nil {
			if b, mErr := json.Marshal(out.Result); mErr == nil {
				if len(b) <= operationMaxResultBytes {
					raw = b
				} else {
					raw = json.RawMessage(`{"truncated":true}`)
				}
			}
		}
		if err := o.s.m.pg.FinishOperationJob(finishCtx, job.ID, db.OperationJobResult{
			Status: out.Status, ResultRef: out.ResultRef, Result: raw, Error: truncateOperationText(out.Error),
		}); err != nil {
			log.Printf("[operations] job %d: finish: %v", job.ID, err)
		}
	}()
}

// cancelJob asks the database to cancel a queued job and aborts the context of a
// running one. Cancellation is cooperative: the tools stop at their next request
// boundary, and the runner records the terminal state.
func (o *operationRunner) cancelJob(ctx context.Context, taskID, jobID int64) (*db.OperationJob, error) {
	job, err := o.s.m.pg.CancelOperationJob(ctx, taskID, jobID)
	if err != nil {
		return nil, err
	}
	if job.Status == db.OperationRunning {
		o.mu.Lock()
		cancel := o.cancel[job.ID]
		o.mu.Unlock()
		if cancel != nil {
			cancel()
		}
	}
	return job, nil
}

func truncateOperationText(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 2000 {
		s = s[:2000] + "…"
	}
	return s
}

// --- shared wiring ---

func taskIDInt(t *Task) int64 {
	id, _ := strconv.ParseInt(t.ID, 10, 64)
	return id
}

// operationToolSet builds the ToolSet a dashboard operation runs with: the
// task's store and id, the same proxy/CA and capture the workers get, the asset
// store, and the data dir as work base (scans are confined below it).
func (s *Server) operationToolSet(t *Task) *agent.ToolSet {
	tsx := agent.NewToolSet(t.Store, "dashboard")
	tsx.SetFindingRecorder(s.evidenceStore())
	tsx.SetProxy(s.m.ProxyAddrForOwner(t.OwnerUserID), s.m.ProxyCACert())
	tsx.SetVerificationCallback(s.oobCheckerFor(taskIDInt(t)))
	tsx.SetOOBBase(s.oobBaseURL())
	tsx.SetSequenceCapture(s.sequenceCapture())
	tsx.SetTaskID(taskIDInt(t))
	if as := s.m.Assets(); as != nil {
		tsx.SetAssetStore(as, as.Companies())
	}
	tsx.SetWorkBase(s.m.dir)
	return tsx
}

// operationGateContext attaches the task's target-gate scope, so every request
// the reused tool sends goes through the rendered-URL gate, the redirect gate,
// the pinned dialer and the egress governor.
func operationGateContext(ctx context.Context, t *Task) context.Context {
	ctx = intercept.WithTaskContext(ctx, t.ID, "dashboard", nil)
	return intercept.WithTargetScope(ctx, t.targetScope(intercept.DefaultTargetWaitBound))
}

// gatePrecheck refuses a dispatch whose concrete URL the task's scope does not
// authorize. A templated URL ({{var}}) is checked after rendering, at run time.
func gatePrecheck(ctx context.Context, t *Task, tool, rawURL string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "the target URL must be an absolute http(s) URL", nil
	}
	gctx := intercept.WithTaskContext(ctx, t.ID, "dashboard", nil)
	gctx = intercept.WithTargetScope(gctx, t.targetScope(operationGatePrecheckWait))
	if res := intercept.GateRenderedURL(gctx, tool, rawURL); res.Code != "" {
		return guard.TargetBlockMessage(res), nil
	}
	return "", nil
}

func (s *Server) opRunner() *operationRunner {
	s.opsMu.Lock()
	defer s.opsMu.Unlock()
	if s.ops == nil {
		s.ops = newOperationRunner(s)
	}
	return s.ops
}

// admitOperation creates the job and, when it is new, launches the run function.
func (s *Server) admitOperation(r *http.Request, in db.OperationJobCreate, run func(ctx context.Context) operationOutcome) (*db.OperationJob, bool, error) {
	job, created, err := s.m.pg.CreateOperationJob(r.Context(), in)
	if err != nil || !created {
		return job, created, err
	}
	s.opRunner().launch(job, run)
	return job, true, nil
}

func operationJobView(job *db.OperationJob) map[string]any {
	return map[string]any{
		"id": job.ID, "job_id": job.ID, "task_id": job.TaskID, "kind": job.Kind,
		"target": job.Target, "status": job.Status, "progress": job.Progress,
		"result_ref": job.ResultRef, "result": job.Result, "error": job.Error,
		"requested_by": job.RequestedBy, "created_at": job.CreatedAt,
		"started_at": job.StartedAt, "completed_at": job.CompletedAt,
	}
}

func decodeOperationBody(w http.ResponseWriter, r *http.Request, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, operationRequestLimit)
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		writeErr(w, 400, "invalid request body")
		return false
	}
	return true
}

// --- job status endpoints ---

func (s *Server) listOperations(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	jobs, err := s.m.pg.ListOperationJobs(r.Context(), taskIDInt(t), atoiDefault(r.URL.Query().Get("limit"), 50))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	out := make([]map[string]any, 0, len(jobs))
	for _, job := range jobs {
		out = append(out, operationJobView(job))
	}
	writeJSON(w, 200, map[string]any{"jobs": out})
}

func (s *Server) getOperation(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	jobID, ok := parsePathID(w, r, "job")
	if !ok {
		return
	}
	job, err := s.m.pg.GetOperationJob(r.Context(), taskIDInt(t), jobID)
	if errors.Is(err, db.ErrOperationNotFound) {
		writeErr(w, 404, err.Error())
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, operationJobView(job))
}

func (s *Server) cancelOperation(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	jobID, ok := parsePathID(w, r, "job")
	if !ok {
		return
	}
	job, err := s.opRunner().cancelJob(r.Context(), taskIDInt(t), jobID)
	if errors.Is(err, db.ErrOperationNotFound) {
		writeErr(w, 404, err.Error())
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, operationJobView(job))
}

func parsePathID(w http.ResponseWriter, r *http.Request, name string) (int64, bool) {
	id, err := strconv.ParseInt(strings.TrimSpace(r.PathValue(name)), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid "+name+" id")
		return 0, false
	}
	return id, true
}

// --- verification trigger ---

type operationRequestInput struct {
	Method  string            `json:"method,omitempty"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body,omitempty"`
}

type verifyOperationInput struct {
	Baseline         *operationRequestInput `json:"baseline"`
	Test             *operationRequestInput `json:"test,omitempty"`
	Adapter          string                 `json:"adapter,omitempty"`
	Probe            string                 `json:"probe,omitempty"`
	VulnClass        string                 `json:"vuln_class,omitempty"`
	Parameter        string                 `json:"parameter,omitempty"`
	ParameterIn      string                 `json:"parameter_in,omitempty"`
	Header           string                 `json:"header,omitempty"`
	Payload          string                 `json:"payload,omitempty"`
	Marker           string                 `json:"marker,omitempty"`
	ErrorSignatures  []string               `json:"error_signatures,omitempty"`
	RedirectHost     string                 `json:"redirect_host,omitempty"`
	ProofContains    string                 `json:"proof_contains,omitempty"`
	MinDelayMS       int                    `json:"min_delay_ms,omitempty"`
	ApproveIntrusive bool                   `json:"approve_intrusive,omitempty"`
	ApproveOOB       bool                   `json:"approve_oob,omitempty"`
	TimeoutMS        int                    `json:"timeout_ms,omitempty"`
	MaxRequests      int                    `json:"max_requests,omitempty"`
}

// POST /api/tasks/{id}/findings/{finding_id}/verify
func (s *Server) verifyFindingOperation(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	findingID, ok := parsePathID(w, r, "finding_id")
	if !ok {
		return
	}
	finding, err := t.Store.Finding(findingID)
	if err != nil {
		writeErr(w, 500, "read finding: "+err.Error())
		return
	}
	if finding == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	if finding.TaskID == nil || *finding.TaskID != taskIDInt(t) {
		writeErr(w, 409, "finding does not belong to this task; verify it from its own task")
		return
	}
	var in verifyOperationInput
	if !decodeOperationBody(w, r, &in) {
		return
	}
	if in.ApproveIntrusive && !s.verificationAllowed("intrusive") {
		writeErr(w, 403, "intrusive verification is disabled by configuration (DEVNOX_INTRUSIVE_VERIFICATION=false)")
		return
	}
	if in.Baseline == nil || strings.TrimSpace(in.Baseline.URL) == "" {
		derived, reason := s.derivedVerificationBaseline(r.Context(), findingID)
		if derived == nil {
			writeErr(w, 400, "a baseline request with a URL is required: bind proof traffic or provide baseline.url ("+reason+")")
			return
		}
		in.Baseline = derived
	}
	// Auto-derive the injection point when the caller supplied only a baseline:
	// pick a query parameter from the baseline URL and, for object-param
	// classes with a numeric value, a bounded payload (value+1). Anything that
	// cannot be derived stays empty and the probe reports its honest refusal.
	if in.Test == nil && strings.TrimSpace(in.Parameter) == "" {
		class := strings.TrimSpace(in.VulnClass)
		if class == "" {
			class = finding.VulnClass
		}
		param, paramIn, payload := verification.DeriveInjectionPoint(
			&verification.Request{URL: in.Baseline.URL}, class)
		if param != "" {
			in.Parameter, in.ParameterIn, in.Payload = param, paramIn, payload
		}
	}
	for _, req := range []*operationRequestInput{in.Baseline, in.Test} {
		if req == nil || strings.TrimSpace(req.URL) == "" {
			continue
		}
		if msg, _ := gatePrecheck(r.Context(), t, "verify_finding", req.URL); msg != "" {
			writeErr(w, 403, msg)
			return
		}
	}
	toolInput, err := json.Marshal(map[string]any{
		"finding_id": findingID, "adapter": in.Adapter, "probe": in.Probe, "vuln_class": in.VulnClass,
		"baseline": in.Baseline, "test": in.Test, "parameter": in.Parameter,
		"parameter_in": in.ParameterIn, "header": in.Header, "payload": in.Payload,
		"marker": in.Marker, "error_signatures": in.ErrorSignatures,
		"redirect_host": in.RedirectHost, "proof_contains": in.ProofContains,
		"min_delay_ms": in.MinDelayMS, "approve_intrusive": in.ApproveIntrusive,
		"approve_oob": in.ApproveOOB, "timeout_ms": in.TimeoutMS, "max_requests": in.MaxRequests,
	})
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	job, created, err := s.admitOperation(r, db.OperationJobCreate{
		TaskID: taskIDInt(t), Kind: db.OperationVerifyFinding,
		Target:      fmt.Sprintf("finding:%d", findingID),
		DedupKey:    fmt.Sprintf("finding:%d", findingID),
		RequestedBy: s.approver(r),
	}, func(ctx context.Context) operationOutcome {
		return s.runVerifyOperation(t, toolInput, ctx)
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
		"job_id": job.ID, "finding_id": findingID, "task_id": job.TaskID,
		"status": job.Status, "kind": job.Kind, "deduplicated": !created,
	})
}

func (s *Server) runVerifyOperation(t *Task, toolInput json.RawMessage, ctx context.Context) operationOutcome {
	ctx, cancel := context.WithTimeout(ctx, operationVerifyTimeout)
	defer cancel()
	ctx = operationGateContext(ctx, t)
	res, err := s.operationToolSet(t).VerifyFindingTool().Call(ctx, toolInput, nil)
	if err != nil {
		return operationOutcome{Status: db.OperationFailed, Error: err.Error()}
	}
	text := res.Flatten()
	if res.IsError {
		return operationOutcome{Status: db.OperationFailed, Error: text}
	}
	var out map[string]any
	if json.Unmarshal([]byte(text), &out) != nil {
		return operationOutcome{Status: db.OperationFailed, Error: "the verification returned an unexpected result"}
	}
	summary := map[string]any{}
	for _, k := range []string{"verification_id", "finding_id", "state", "probe", "poe", "requests", "error"} {
		if v, ok := out[k]; ok {
			summary[k] = v
		}
	}
	if f, ok := out["finding"].(map[string]any); ok {
		summary["finding"] = f
	}
	ref := ""
	if v, ok := out["verification_id"]; ok {
		ref = fmt.Sprint(v)
	}
	return operationOutcome{Status: db.OperationCompleted, ResultRef: ref, Result: summary}
}

// derivedVerificationBaseline rebuilds a control request from the finding's
// bound evidence: method + URL of the first bound proof/verification/baseline
// exchange. Credential-bearing headers (Cookie, Authorization) are deliberately
// not replayed; only a body-parsing-safe allowlist is carried.
func (s *Server) derivedVerificationBaseline(ctx context.Context, findingID int64) (*operationRequestInput, string) {
	tr, err := s.m.pg.GetFindingTraffic(ctx, findingID)
	if err != nil {
		return nil, "bound evidence could not be read"
	}
	for _, role := range []string{"verification", "proof", "baseline", "supporting"} {
		for _, b := range tr.Bindings {
			if b.Role != role || strings.TrimSpace(b.Snapshot.URL) == "" {
				continue
			}
			method := strings.ToUpper(strings.TrimSpace(b.Snapshot.Method))
			if method == "" {
				method = http.MethodGet
			}
			req := &operationRequestInput{Method: method, URL: b.Snapshot.URL}
			if headers := safeBaselineHeaders(b.Snapshot.ReqHead); len(headers) > 0 {
				req.Headers = headers
			}
			return req, ""
		}
	}
	return nil, "no proof traffic is bound to this finding"
}

// safeBaselineHeaders keeps only headers that do not identify a session or a
// credential. Everything else stays withheld; the operator can supply it.
func safeBaselineHeaders(head string) map[string]string {
	allow := map[string]bool{"accept": true, "accept-language": true, "content-type": true, "x-requested-with": true}
	out := map[string]string{}
	for _, line := range strings.Split(head, "\n") {
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		name = strings.ToLower(strings.TrimSpace(name))
		if allow[name] {
			if v := strings.TrimSpace(value); v != "" && len(v) <= 1024 {
				out[http.CanonicalHeaderKey(name)] = v
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// --- scan trigger ---

type scanOperationInput struct {
	Tool      string   `json:"tool"`
	Path      string   `json:"path,omitempty"`
	Lockfiles []string `json:"lockfiles,omitempty"`
	Options   struct {
		Offline            bool `json:"offline,omitempty"`
		DownloadOfflineDBs bool `json:"download_offline_databases,omitempty"`
	} `json:"options,omitempty"`
}

// POST /api/tasks/{id}/scans
func (s *Server) startScanOperation(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	var in scanOperationInput
	if !decodeOperationBody(w, r, &in) {
		return
	}
	if in.Tool != "secret_scan" && in.Tool != "dependency_scan" {
		writeErr(w, 400, "tool must be secret_scan or dependency_scan")
		return
	}
	path := strings.TrimSpace(in.Path)
	if path == "" {
		path = "."
	}
	if err := validRelativeScanPath(path); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if len(in.Lockfiles) > 50 {
		writeErr(w, 400, "at most 50 lockfiles per scan")
		return
	}
	for i, lf := range in.Lockfiles {
		lf = strings.TrimSpace(lf)
		if lf == "" {
			writeErr(w, 400, "lockfiles must not contain an empty path")
			return
		}
		if err := validRelativeScanPath(lf); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		in.Lockfiles[i] = lf
	}
	toolInput, err := json.Marshal(map[string]any{
		"path": path, "lockfiles": in.Lockfiles, "offline": in.Options.Offline,
		"download_offline_databases": in.Options.DownloadOfflineDBs, "record_findings": true,
	})
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	dedup := in.Tool + "|" + path + "|" + strings.Join(in.Lockfiles, ",") + "|" + strconv.FormatBool(in.Options.Offline)
	job, created, err := s.admitOperation(r, db.OperationJobCreate{
		TaskID: taskIDInt(t), Kind: in.Tool, Target: path, DedupKey: dedup,
		RequestedBy: s.approver(r),
	}, func(ctx context.Context) operationOutcome {
		return s.runScanOperation(t, in.Tool, toolInput, ctx)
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
		"job_id": job.ID, "task_id": job.TaskID, "tool": in.Tool,
		"path": path, "status": job.Status, "deduplicated": !created,
	})
}

// validRelativeScanPath rejects absolute paths, drive letters and traversal.
// The scan tool's os.Root confinement remains the enforcing layer; this check
// exists so a bad request fails at the API with a clear message.
func validRelativeScanPath(p string) error {
	if len(p) > 1024 {
		return errors.New("path is too long")
	}
	if strings.ContainsRune(p, 0) {
		return errors.New("path contains a NUL byte")
	}
	if strings.HasPrefix(p, "/") || strings.HasPrefix(p, "\\") || (len(p) >= 2 && p[1] == ':') {
		return errors.New("path must be relative to the task working directory")
	}
	for _, seg := range strings.FieldsFunc(p, func(r rune) bool { return r == '/' || r == '\\' }) {
		if seg == ".." {
			return errors.New("path must not contain '..'")
		}
	}
	return nil
}

func (s *Server) runScanOperation(t *Task, tool string, toolInput json.RawMessage, ctx context.Context) operationOutcome {
	ctx, cancel := context.WithTimeout(ctx, operationScanTimeout)
	defer cancel()
	runDir := agent.EnsureRunDir(s.m.dir, taskIDInt(t), 0)
	tsx := s.operationToolSet(t)
	var toolImpl actool.CoreTool
	switch tool {
	case "secret_scan":
		toolImpl = tsx.SecretScanTool()
	case "dependency_scan":
		toolImpl = tsx.DependencyScanTool()
	default:
		return operationOutcome{Status: db.OperationRejected, Error: "unsupported scan tool"}
	}
	res, err := toolImpl.Call(ctx, toolInput, &actool.ToolContext{WorkingDir: runDir})
	if err != nil {
		return operationOutcome{Status: db.OperationFailed, Error: err.Error()}
	}
	text := res.Flatten()
	if res.IsError {
		return operationOutcome{Status: db.OperationFailed, Error: text}
	}
	var out map[string]any
	if json.Unmarshal([]byte(text), &out) != nil {
		return operationOutcome{Status: db.OperationFailed, Error: "the scan returned an unexpected result"}
	}
	summary := map[string]any{}
	for _, k := range []string{"status", "status_reason", "rule_count", "files_scanned", "files_skipped",
		"findings_found", "severity_counts", "truncated", "packages_scanned", "scanner_version",
		"vulnerabilities_found"} {
		if v, ok := out[k]; ok {
			summary[k] = v
		}
	}
	for _, k := range []string{"recorded_findings", "existing_findings", "unscored", "manifests"} {
		if v, ok := out[k]; ok {
			summary[k+"_count"] = operationCount(v)
		}
	}
	return operationOutcome{Status: db.OperationCompleted, Result: summary}
}

func operationCount(v any) int {
	switch x := v.(type) {
	case []any:
		return len(x)
	case float64:
		return int(x)
	default:
		return 0
	}
}
