package db

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"testing"
)

func strategyTestTask(t *testing.T) (*DB, int64) {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	created, err := d.CreateTaskWithOptions("strategy persistence", "strategy engine rows", TaskCreateOptions{})
	if err != nil {
		d.Close()
		t.Fatal(err)
	}
	id := created.ID
	t.Cleanup(func() {
		_ = d.DeleteTask(id)
		d.Close()
	})
	return d, id
}

func saveStrategy(t *testing.T, d *DB, taskID int64, version int, status string) *StrategyVersion {
	t.Helper()
	body := map[string]any{"version": version, "status": status, "summary": "test"}
	raw, _ := json.Marshal(body)
	v, err := d.SaveStrategyVersion(context.Background(), StrategyVersion{
		TaskID: taskID, Version: version, Status: status, Strategy: raw,
		IntelDigest: "digest-" + strconv.Itoa(version), Summary: "s" + strconv.Itoa(version),
		Reason: "test reason", CreatedBy: "test",
	})
	if err != nil {
		t.Fatalf("save v%d: %v", version, err)
	}
	return v
}

// Versions are append-only and ordered: duplicates are rejected, the latest is
// the highest version and listing is newest first.
func TestStrategyVersionsAppendOnly(t *testing.T) {
	d, taskID := strategyTestTask(t)
	ctx := context.Background()

	saveStrategy(t, d, taskID, 1, "active")
	saveStrategy(t, d, taskID, 2, "active")

	if _, err := d.SaveStrategyVersion(ctx, StrategyVersion{
		TaskID: taskID, Version: 1, Status: "active", Strategy: json.RawMessage(`{}`),
	}); err == nil {
		t.Fatal("a duplicate version was accepted; versions must never be rewritten")
	}

	latest, err := d.LatestStrategyVersion(ctx, taskID)
	if err != nil || latest.Version != 2 {
		t.Fatalf("latest = %+v (%v), want v2", latest, err)
	}
	if latest.IntelDigest != "digest-2" || latest.Reason != "test reason" {
		t.Fatalf("latest fields lost: %+v", latest)
	}

	rows, err := d.ListStrategyVersions(ctx, taskID, 10)
	if err != nil || len(rows) != 2 {
		t.Fatalf("list = %v (%v)", rows, err)
	}
	if rows[0].Version != 2 || rows[1].Version != 1 {
		t.Fatalf("list is not newest first: %+v", rows)
	}
}

func TestStrategyStatusTransitionsAndDecisions(t *testing.T) {
	d, taskID := strategyTestTask(t)
	ctx := context.Background()
	saveStrategy(t, d, taskID, 1, "active")

	if ok, err := d.SetStrategyVersionStatus(ctx, taskID, 1, "paused"); err != nil || !ok {
		t.Fatalf("pause: %v (%v)", ok, err)
	}
	if latest, _ := d.LatestStrategyVersion(ctx, taskID); latest.Status != "paused" {
		t.Fatalf("status not persisted: %+v", latest)
	}
	if _, err := d.SetStrategyVersionStatus(ctx, taskID, 1, "exploded"); err == nil {
		t.Fatal("an unknown status was accepted")
	}
	if ok, err := d.SetStrategyVersionStatus(ctx, taskID, 99, "active"); err != nil || ok {
		t.Fatalf("unknown version returned ok=%v err=%v", ok, err)
	}

	if err := d.RecordStrategyDecision(ctx, taskID, 1, "paused", "operator paused", "operator",
		map[string]any{"from": "active", "to": "paused"}); err != nil {
		t.Fatal(err)
	}
	if err := d.RecordStrategyDecision(ctx, taskID, 1, "reassessed", "evidence changed", "system", nil); err != nil {
		t.Fatal(err)
	}
	logs, err := d.ListStrategyDecisions(ctx, taskID, 10)
	if err != nil || len(logs) != 2 {
		t.Fatalf("decisions = %v (%v)", logs, err)
	}
	if logs[0].Kind != "reassessed" || logs[1].Kind != "paused" {
		t.Fatalf("decisions are not newest first: %+v", logs)
	}
	var detail map[string]any
	if err := json.Unmarshal(logs[1].Detail, &detail); err != nil || detail["to"] != "paused" {
		t.Fatalf("decision detail lost: %s (%v)", logs[1].Detail, err)
	}
}

// Deleting the task removes its strategy rows (FK cascade), so tests and task
// deletion do not leave orphaned audit data.
func TestStrategyRowsCascadeWithTask(t *testing.T) {
	d, taskID := strategyTestTask(t)
	ctx := context.Background()
	saveStrategy(t, d, taskID, 1, "active")
	if err := d.RecordStrategyDecision(ctx, taskID, 1, "generated", "initial", "operator", nil); err != nil {
		t.Fatal(err)
	}
	if err := d.DeleteTask(taskID); err != nil {
		t.Fatalf("delete task: %v", err)
	}
	if _, err := d.LatestStrategyVersion(ctx, taskID); !errors.Is(err, ErrStrategyNotFound) {
		t.Fatalf("strategy survived task deletion: %v", err)
	}
	logs, err := d.ListStrategyDecisions(ctx, taskID, 10)
	if err != nil || len(logs) != 0 {
		t.Fatalf("decisions survived task deletion: %v (%v)", logs, err)
	}
}
