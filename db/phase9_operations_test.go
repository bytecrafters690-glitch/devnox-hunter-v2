package db

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// phase9Task creates a throwaway task in the test database and removes it
// (cascading to operation_jobs and http_sequences) when the test ends.
func phase9Task(t *testing.T, d *DB, desc string) int64 {
	t.Helper()
	task, err := d.CreateTask(desc, "phase 9 fixture", nil, 0, 0)
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID)
	})
	return task.ID
}

func TestOperationJobDedupLifecycleAndRetry(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	taskID := phase9Task(t, d, "phase9 ops dedup")
	ctx := context.Background()

	in := OperationJobCreate{TaskID: taskID, Kind: OperationSecretScan, Target: ".", DedupKey: "secret_scan|.", RequestedBy: "tester"}
	first, created, err := d.CreateOperationJob(ctx, in)
	if err != nil || !created {
		t.Fatalf("first dispatch: created=%v err=%v", created, err)
	}
	second, created, err := d.CreateOperationJob(ctx, in)
	if err != nil || created || second.ID != first.ID {
		t.Fatalf("duplicate dispatch: id=%d created=%v err=%v (want id=%d created=false)", second.ID, created, err, first.ID)
	}

	// A cancelled-before-start job must not be started by the runner.
	if _, err := d.CancelOperationJob(ctx, taskID, first.ID); err != nil {
		t.Fatal(err)
	}
	if started, err := d.StartOperationJob(ctx, first.ID); err != nil || started {
		t.Fatalf("start of cancelled job: started=%v err=%v", started, err)
	}
	// A terminal row drops out of the active index, so an explicit retry works.
	retry, created, err := d.CreateOperationJob(ctx, in)
	if err != nil || !created || retry.ID == first.ID {
		t.Fatalf("retry after terminal: id=%d created=%v err=%v", retry.ID, created, err)
	}

	if started, err := d.StartOperationJob(ctx, retry.ID); err != nil || !started {
		t.Fatalf("start: started=%v err=%v", started, err)
	}
	if err := d.UpdateOperationJobProgress(ctx, retry.ID, "scanning"); err != nil {
		t.Fatal(err)
	}
	if err := d.FinishOperationJob(ctx, retry.ID, OperationJobResult{
		Status:    OperationCompleted,
		ResultRef: "findings",
		Result:    json.RawMessage(`{"findings":3}`),
	}); err != nil {
		t.Fatal(err)
	}
	got, err := d.GetOperationJob(ctx, taskID, retry.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != OperationCompleted || got.StartedAt == nil || got.CompletedAt == nil {
		t.Fatalf("terminal row: status=%s started=%v completed=%v", got.Status, got.StartedAt, got.CompletedAt)
	}
	if string(got.Result) != `{"findings": 3}` && string(got.Result) != `{"findings":3}` {
		t.Fatalf("result summary = %s", got.Result)
	}
	// A late write after the terminal state must not resurrect the job.
	if err := d.FinishOperationJob(ctx, retry.ID, OperationJobResult{Status: OperationFailed}); err != nil {
		t.Fatal(err)
	}
	if again, err := d.GetOperationJob(ctx, taskID, retry.ID); err != nil || again.Status != OperationCompleted {
		t.Fatalf("late finish changed status=%v err=%v", again, err)
	}

	jobs, err := d.ListOperationJobs(ctx, taskID, 10)
	if err != nil || len(jobs) != 2 {
		t.Fatalf("list: n=%d err=%v", len(jobs), err)
	}
	if _, err := d.GetOperationJob(ctx, taskID+1, retry.ID); !errors.Is(err, ErrOperationNotFound) {
		t.Fatalf("cross-task read: err=%v, want ErrOperationNotFound", err)
	}
}

func TestOperationJobRejectsUnknownKind(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	taskID := phase9Task(t, d, "phase9 ops kind")
	if _, _, err := d.CreateOperationJob(context.Background(), OperationJobCreate{TaskID: taskID, Kind: "rm_rf"}); err == nil {
		t.Fatal("unsupported kind was accepted")
	}
	if err := d.FinishOperationJob(context.Background(), 1, OperationJobResult{Status: "done"}); err == nil {
		t.Fatal("unsupported status was accepted")
	}
}

func TestFailInterruptedOperationJobsMarksOrphans(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	taskID := phase9Task(t, d, "phase9 ops sweep")
	ctx := context.Background()

	queued, _, err := d.CreateOperationJob(ctx, OperationJobCreate{TaskID: taskID, Kind: OperationDependencyScan, DedupKey: "sweep-queued"})
	if err != nil {
		t.Fatal(err)
	}
	running, _, err := d.CreateOperationJob(ctx, OperationJobCreate{TaskID: taskID, Kind: OperationHTTPSequence, DedupKey: "sweep-running"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.StartOperationJob(ctx, running.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.FailInterruptedOperationJobs(ctx); err != nil {
		t.Fatal(err)
	}
	for _, id := range []int64{queued.ID, running.ID} {
		job, err := d.GetOperationJob(ctx, taskID, id)
		if err != nil {
			t.Fatal(err)
		}
		if job.Status != OperationFailed || !strings.Contains(job.Error, "restart") {
			t.Fatalf("job %d after sweep: status=%s error=%q", id, job.Status, job.Error)
		}
	}
}

func TestHTTPSequenceSealedAtRestAndTaskScoped(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	taskID := phase9Task(t, d, "phase9 sequence owner")
	otherTask := phase9Task(t, d, "phase9 sequence other")
	ctx := context.Background()

	spec := json.RawMessage(`{"steps":[{"method":"GET","url":"https://example.com/login","headers":{"Authorization":"Bearer super-secret-token"}}],"timeout_ms":5000}`)
	seq, err := d.CreateHTTPSequence(ctx, HTTPSequenceCreate{
		TaskID: taskID, Name: "login flow", Description: "two step", Spec: spec,
		Hosts: []string{"example.com"}, StepCount: 1, CreatedBy: "tester",
	})
	if err != nil {
		t.Fatal(err)
	}

	// The stored column must be sealed: the plaintext token must not appear.
	var stored string
	if err := d.QueryRow(`SELECT spec FROM http_sequences WHERE id=$1`, seq.ID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stored, "super-secret-token") || !strings.Contains(stored, "v1:") {
		t.Fatalf("spec not sealed at rest: %q", stored[:min(len(stored), 80)])
	}

	got, err := d.GetHTTPSequence(ctx, taskID, seq.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got.Spec), "super-secret-token") {
		t.Fatalf("decrypted spec lost content: %s", got.Spec)
	}
	if got.StepCount != 1 || len(got.Hosts) != 1 || got.Hosts[0] != "example.com" {
		t.Fatalf("metadata: steps=%d hosts=%v", got.StepCount, got.Hosts)
	}

	// The list never carries the spec.
	list, err := d.ListHTTPSequences(ctx, taskID)
	if err != nil || len(list) != 1 {
		t.Fatalf("list: n=%d err=%v", len(list), err)
	}
	if len(list[0].Spec) != 0 {
		t.Fatalf("list leaked spec: %s", list[0].Spec)
	}

	if _, err := d.GetHTTPSequence(ctx, otherTask, seq.ID); !errors.Is(err, ErrHTTPSequenceNotFound) {
		t.Fatalf("cross-task get: err=%v, want ErrHTTPSequenceNotFound", err)
	}
	if err := d.DeleteHTTPSequence(ctx, otherTask, seq.ID); !errors.Is(err, ErrHTTPSequenceNotFound) {
		t.Fatalf("cross-task delete: err=%v, want ErrHTTPSequenceNotFound", err)
	}
	if err := d.DeleteHTTPSequence(ctx, taskID, seq.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.GetHTTPSequence(ctx, taskID, seq.ID); !errors.Is(err, ErrHTTPSequenceNotFound) {
		t.Fatalf("get after delete: err=%v", err)
	}
}

func TestHTTPSequenceCreateValidation(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	taskID := phase9Task(t, d, "phase9 sequence validation")
	ctx := context.Background()

	cases := []HTTPSequenceCreate{
		{TaskID: taskID, Name: "", Spec: json.RawMessage(`{"steps":[]}`)},
		{TaskID: taskID, Name: strings.Repeat("a", maxHTTPSequenceNameBytes+1), Spec: json.RawMessage(`{"steps":[]}`)},
		{TaskID: taskID, Name: "no spec"},
		{TaskID: taskID, Name: "bad json", Spec: json.RawMessage(`{`)},
		{TaskID: taskID, Name: "too big", Spec: json.RawMessage(`"` + strings.Repeat("a", maxHTTPSequenceSpecBytes) + `"`)},
	}
	for i, in := range cases {
		if _, err := d.CreateHTTPSequence(ctx, in); err == nil {
			t.Fatalf("case %d (%q) was accepted", i, in.Name)
		}
	}
}
