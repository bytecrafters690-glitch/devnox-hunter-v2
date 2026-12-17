package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// phase9API drives the real mux with and without a token. Every test here
// creates its own tasks through the public API and deletes them on cleanup, so
// it works against a scratch database (ARTEX_PG_DSN) and never touches rows it
// did not create.
type phase9API struct {
	t   *testing.T
	s   *Server
	h   http.Handler
	tok string
}

func newPhase9API(t *testing.T) *phase9API {
	t.Helper()
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		skipDatabaseError(t, err)
		return nil
	}
	t.Cleanup(func() { _ = m.Close() })
	td := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, td, td, td)
	t.Cleanup(func() { stopTestServer(t, s, cancel) })
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}
	return &phase9API{t: t, s: s, h: s.Handler(), tok: tok}
}

func skipDatabaseError(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Skipf("database unavailable: %v", err)
	}
}

func (a *phase9API) do(withToken bool, method, path string, body any) (int, map[string]any) {
	a.t.Helper()
	var r *http.Request
	if body != nil {
		b, _ := json.Marshal(body)
		r = httptest.NewRequest(method, path, bytes.NewReader(b))
	} else {
		r = httptest.NewRequest(method, path, nil)
	}
	if withToken {
		r.Header.Set("Authorization", "Bearer "+a.tok)
	}
	rec := httptest.NewRecorder()
	a.h.ServeHTTP(rec, r)
	var out map[string]any
	if rec.Body.Len() > 0 {
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
	}
	return rec.Code, out
}

func (a *phase9API) task(desc string) string {
	a.t.Helper()
	code, out := a.do(true, "POST", "/api/tasks", map[string]string{
		"description": desc,
		"goal": "Phase 9 dashboard-operation fixture (" + desc + "): exercise the operation APIs against a local workspace only, " +
			"with no live target, no network egress and no planner work. [targetless]",
	})
	if code != 201 {
		a.t.Fatalf("create task %q: %d (%v)", desc, code, out)
	}
	id, _ := out["id"].(string)
	if id == "" {
		a.t.Fatalf("create task %q: no id in %v", desc, out)
	}
	a.t.Cleanup(func() { a.do(true, "DELETE", "/api/tasks/"+id, nil) })
	return id
}

// gateOff disables the target gate for a fixture task so a local test can pass
// the concrete-target precheck without an approval flow. The gate itself is
// covered by its own tests; these tests are about dispatch, scoping and jobs.
func (a *phase9API) gateOff(taskID string) {
	a.t.Helper()
	task, ok := a.s.m.Task(taskID)
	if !ok {
		a.t.Fatalf("task %s not registered", taskID)
	}
	task.targetGate.Store(false)
}

func TestPhase9EndpointsRequireAuth(t *testing.T) {
	a := newPhase9API(t)
	id := a.task("phase9 auth")
	for _, tc := range []struct{ method, path string }{
		{"GET", "/api/tasks/" + id + "/operations"},
		{"POST", "/api/tasks/" + id + "/scans"},
		{"GET", "/api/tasks/" + id + "/http-sequences"},
		{"POST", "/api/tasks/" + id + "/findings/1/verify"},
	} {
		if code, _ := a.do(false, tc.method, tc.path, map[string]any{}); code != http.StatusUnauthorized {
			t.Fatalf("%s %s without token = %d, want 401", tc.method, tc.path, code)
		}
	}
}

func TestPhase9TaskScopingAndRequestValidation(t *testing.T) {
	a := newPhase9API(t)
	owner := a.task("phase9 scoping owner")
	other := a.task("phase9 scoping other")
	const missing = "999999999"

	for _, path := range []string{
		"/api/tasks/" + missing + "/operations",
		"/api/tasks/" + missing + "/http-sequences",
	} {
		if code, _ := a.do(true, "GET", path, nil); code != http.StatusNotFound {
			t.Fatalf("GET %s = %d, want 404", path, code)
		}
	}
	if code, _ := a.do(true, "POST", "/api/tasks/"+missing+"/scans", map[string]any{"tool": "secret_scan"}); code != http.StatusNotFound {
		t.Fatalf("scan on missing task = %d, want 404", code)
	}

	badScans := []map[string]any{
		{"tool": "rm_rf"},
		{"tool": "secret_scan", "path": "../etc"},
		{"tool": "secret_scan", "path": "/etc"},
		{"tool": "dependency_scan", "lockfiles": []string{"ok", "a/../../b"}},
	}
	for _, body := range badScans {
		if code, out := a.do(true, "POST", "/api/tasks/"+owner+"/scans", body); code != http.StatusBadRequest {
			t.Fatalf("scan %v = %d (%v), want 400", body, code, out)
		}
	}
	tooMany := make([]string, 51)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("lock-%d.json", i)
	}
	if code, _ := a.do(true, "POST", "/api/tasks/"+owner+"/scans", map[string]any{"tool": "dependency_scan", "lockfiles": tooMany}); code != http.StatusBadRequest {
		t.Fatalf("51 lockfiles = %d, want 400", code)
	}

	if code, _ := a.do(true, "POST", "/api/tasks/"+owner+"/findings/999999999/verify", map[string]any{}); code != http.StatusNotFound {
		t.Fatalf("verify missing finding = %d, want 404", code)
	}

	otherID, _ := strconv.ParseInt(other, 10, 64)
	findingID, err := a.s.m.pg.AddFinding(otherID, 0, "xss", "reflected xss", "high", "fixture", "fixture evidence", "worker", nil)
	if err != nil {
		t.Fatalf("add finding: %v", err)
	}
	t.Cleanup(func() {
		_, _ = a.s.m.pg.Exec(`DELETE FROM findings WHERE id=$1`, findingID)
	})
	// The finding belongs to the other task: it cannot be verified through this one.
	code, out := a.do(true, "POST", "/api/tasks/"+owner+"/findings/"+strconv.FormatInt(findingID, 10)+"/verify", map[string]any{})
	if code != http.StatusConflict {
		t.Fatalf("cross-task verify = %d (%v), want 409", code, out)
	}
	// Its own task accepts the request but has no baseline traffic to derive from.
	if code, out := a.do(true, "POST", "/api/tasks/"+other+"/findings/"+strconv.FormatInt(findingID, 10)+"/verify", map[string]any{}); code != http.StatusBadRequest {
		t.Fatalf("verify without baseline = %d (%v), want 400", code, out)
	}

	if code, _ := a.do(true, "GET", "/api/tasks/"+owner+"/operations", nil); code != http.StatusOK {
		t.Fatalf("list operations = %d, want 200", code)
	}
	if code, _ := a.do(true, "GET", "/api/tasks/"+owner+"/operations/not-a-number", nil); code != http.StatusBadRequest {
		t.Fatalf("bad job id = %d, want 400", code)
	}
	if code, _ := a.do(true, "GET", "/api/tasks/"+owner+"/operations/999999999", nil); code != http.StatusNotFound {
		t.Fatalf("missing job = %d, want 404", code)
	}
}

func TestPhase9HTTPSequenceCRUDAndRunRefusal(t *testing.T) {
	a := newPhase9API(t)
	owner := a.task("phase9 sequence owner")
	other := a.task("phase9 sequence other")
	a.gateOff(owner)

	if code, _ := a.do(true, "POST", "/api/tasks/"+owner+"/http-sequences", map[string]any{
		"steps": []map[string]any{{"method": "GET", "url": "https://example.com/a"}},
	}); code != http.StatusBadRequest {
		t.Fatalf("missing name = %d, want 400", code)
	}
	if code, _ := a.do(true, "POST", "/api/tasks/"+owner+"/http-sequences", map[string]any{
		"name":  "bad scheme",
		"steps": []map[string]any{{"method": "GET", "url": "ftp://example.com/a"}},
	}); code != http.StatusForbidden {
		t.Fatalf("ftp step = %d, want 403", code)
	}

	code, out := a.do(true, "POST", "/api/tasks/"+owner+"/http-sequences", map[string]any{
		"name":        "login flow",
		"description": "fixture",
		"timeout_ms":  5000,
		"steps": []map[string]any{{
			"method":  "POST",
			"url":     "https://example.com/login?token=abc",
			"headers": map[string]string{"Authorization": "Bearer super-secret-token"},
			"body":    "password=super-secret-token",
			"extract": map[string]string{"csrf": "name=\"csrf\""},
		}},
	})
	if code != http.StatusCreated {
		t.Fatalf("create sequence = %d (%v), want 201", code, out)
	}
	seq, _ := out["sequence"].(map[string]any)
	seqID, _ := seq["id"].(float64)
	if seqID == 0 {
		t.Fatalf("no sequence id in %v", out)
	}
	seqPath := "/api/tasks/" + owner + "/http-sequences/" + strconv.FormatInt(int64(seqID), 10)

	code, out = a.do(true, "GET", "/api/tasks/"+owner+"/http-sequences", nil)
	if code != http.StatusOK {
		t.Fatalf("list sequences = %d", code)
	}
	list, _ := out["sequences"].([]any)
	if len(list) != 1 {
		t.Fatalf("sequences = %v", out["sequences"])
	}
	if _, leaked := list[0].(map[string]any)["spec"]; leaked {
		t.Fatal("list response carries the sealed spec")
	}
	raw, _ := json.Marshal(out)
	if bytes.Contains(raw, []byte("super-secret-token")) {
		t.Fatalf("list leaked a secret: %s", raw)
	}

	code, out = a.do(true, "GET", seqPath, nil)
	if code != http.StatusOK {
		t.Fatalf("get sequence = %d", code)
	}
	raw, _ = json.Marshal(out)
	if bytes.Contains(raw, []byte("super-secret-token")) {
		t.Fatalf("detail leaked a secret: %s", raw)
	}
	view, _ := out["sequence"].(map[string]any)
	spec, _ := view["spec"].(map[string]any)
	steps, _ := spec["steps"].([]any)
	if len(steps) != 1 {
		t.Fatalf("redacted spec steps = %v", spec)
	}
	step := steps[0].(map[string]any)
	if step["headers_sealed"] != true {
		t.Fatalf("headers_sealed = %v", step["headers_sealed"])
	}

	// Another task cannot read, run or delete this sequence.
	if code, _ := a.do(true, "GET", "/api/tasks/"+other+"/http-sequences/"+strconv.FormatInt(int64(seqID), 10), nil); code != http.StatusNotFound {
		t.Fatalf("cross-task get = %d, want 404", code)
	}
	if code, _ := a.do(true, "POST", "/api/tasks/"+other+"/http-sequences/"+strconv.FormatInt(int64(seqID), 10)+"/run", map[string]any{}); code != http.StatusNotFound {
		t.Fatalf("cross-task run = %d, want 404", code)
	}
	if code, _ := a.do(true, "DELETE", "/api/tasks/"+other+"/http-sequences/"+strconv.FormatInt(int64(seqID), 10), nil); code != http.StatusNotFound {
		t.Fatalf("cross-task delete = %d, want 404", code)
	}

	// Traffic capture is off in this fixture: a run must be refused, not faked.
	if code, out := a.do(true, "POST", seqPath+"/run", map[string]any{}); code != http.StatusConflict {
		t.Fatalf("run without capture = %d (%v), want 409", code, out)
	}

	if code, _ := a.do(true, "DELETE", seqPath, nil); code != http.StatusOK {
		t.Fatalf("delete = %d", code)
	}
	if code, _ := a.do(true, "GET", seqPath, nil); code != http.StatusNotFound {
		t.Fatalf("get after delete = %d, want 404", code)
	}
}

func TestPhase9SecretScanDispatchPersistsJob(t *testing.T) {
	a := newPhase9API(t)
	taskID := a.task("phase9 secret scan")

	// Seed a file in the task's run directory; the scan is workspace-local.
	runDir := filepath.Join(a.s.m.dir, "tasks", taskID, "main")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	const token = "AKIAIOSFODNN7EXAMPLE"
	if err := os.WriteFile(filepath.Join(runDir, "creds.txt"), []byte("aws_access_key_id = "+token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	code, out := a.do(true, "POST", "/api/tasks/"+taskID+"/scans", map[string]any{"tool": "secret_scan", "path": "."})
	if code != http.StatusAccepted {
		t.Fatalf("start scan = %d (%v), want 202", code, out)
	}
	jobID, _ := out["job_id"].(float64)
	if jobID == 0 || out["status"] != "queued" {
		t.Fatalf("dispatch response = %v", out)
	}

	jobPath := "/api/tasks/" + taskID + "/operations/" + strconv.FormatInt(int64(jobID), 10)
	deadline := time.Now().Add(60 * time.Second)
	var job map[string]any
	for {
		code, job = a.do(true, "GET", jobPath, nil)
		if code != http.StatusOK {
			t.Fatalf("get job = %d (%v)", code, job)
		}
		status, _ := job["status"].(string)
		if status != "queued" && status != "running" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("job did not finish: %v", job)
		}
		time.Sleep(200 * time.Millisecond)
	}
	if job["status"] != "completed" {
		t.Fatalf("scan job = %v, want completed", job)
	}
	if job["started_at"] == nil || job["completed_at"] == nil {
		t.Fatalf("job timestamps missing: %v", job)
	}
	raw, _ := json.Marshal(job)
	if bytes.Contains(raw, []byte(token)) || bytes.Contains(raw, []byte("creds.txt")) {
		t.Fatalf("job leaked scan material: %s", raw)
	}

	// The job shows in the task's list with the same identity.
	_, list := a.do(true, "GET", "/api/tasks/"+taskID+"/operations", nil)
	jobs, _ := list["jobs"].([]any)
	if len(jobs) == 0 {
		t.Fatalf("jobs list empty: %v", list)
	}

	// Cancelling a terminal job reports it unchanged instead of rewriting it.
	code, cancelled := a.do(true, "POST", jobPath+"/cancel", nil)
	if code != http.StatusOK || cancelled["status"] != "completed" {
		t.Fatalf("cancel terminal job = %d (%v)", code, cancelled)
	}
}
