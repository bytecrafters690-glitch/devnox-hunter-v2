package postmortem

import (
	"context"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func testDB(t *testing.T) *db.DB {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

func TestRunMergesOnCleanEval(t *testing.T) {
	d := testDB(t)
	ctx := context.Background()

	task, err := d.CreateTask("postmortem test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	// confirmed sqli finding → should trigger payload backfill + check hint
	fid, err := d.AddFinding(task.ID, 0, "idor", "IDOR on /users/{id}", "high", "quote breaks query", "{}", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetFindingStatus(fid, "confirmed"); err != nil {
		t.Fatal(err)
	}

	res, err := Run(ctx, d, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != "merged" {
		t.Fatalf("expected merged, got %s (%s)", res.Status, res.Detail)
	}
	if res.EvalFailed != 0 {
		t.Fatalf("eval should be clean, got %d failed", res.EvalFailed)
	}
	if res.PayloadsAdded == 0 {
		t.Fatal("expected payload backfill for idor class")
	}
	if res.ChecksAdded == 0 {
		t.Fatal("expected check hint for idor class")
	}

	// idempotent: second run adds nothing (payload now exists)
	res2, err := Run(ctx, d, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if res2.PayloadsAdded != 0 {
		t.Fatalf("second run should add 0 payloads, got %d", res2.PayloadsAdded)
	}

	runs, err := d.ListPostmortemRuns(ctx, task.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(runs) < 2 {
		t.Fatalf("expected >=2 postmortem_runs rows, got %d", len(runs))
	}
}
