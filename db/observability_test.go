package db

import (
	"context"
	"testing"
	"time"
)

func TestTaskTimeline(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	ctx := context.Background()

	task, err := d.CreateTask("timeline test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	fid, err := d.AddFinding(task.ID, 0, "xss", "XSS", "medium", "reflected", "{}", "test", nil)
	if err != nil {
		t.Fatal(err)
	}

	events, err := d.TaskTimeline(ctx, task.ID, 100)
	if err != nil {
		t.Fatal(err)
	}
	foundFinding := false
	for _, e := range events {
		if e.Source == "finding" && e.Kind == "finding_pending" {
			foundFinding = true
		}
	}
	if !foundFinding {
		t.Fatalf("finding event missing from timeline: %+v", events)
	}
	_ = fid
}

func TestSweepsAndPrune(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	ctx := context.Background()

	// Zero maxAge sweeps nothing real but must not error.
	if _, err := d.SweepStuckToolRuns(ctx, time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := d.SweepStuckBrowserSessions(ctx, time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := d.SweepStuckOperationJobs(ctx, time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := d.PruneActivity(ctx, 0); err != nil {
		t.Fatal(err)
	}
	// Negative retention disables pruning.
	n, err := d.PruneActivity(ctx, -1)
	if err != nil || n != 0 {
		t.Fatalf("prune disabled should be no-op, got n=%d err=%v", n, err)
	}
}
