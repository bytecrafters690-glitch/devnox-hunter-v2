package db

import (
	"context"
	"encoding/json"
	"testing"
)

func TestDiffRunLifecycle(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	ctx := context.Background()

	tk, err := d.CreateTask("diff runs", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(tk.ID)
	es := d.Exploration(tk.ExplorationID)

	req, _ := json.Marshal(map[string]string{"method": "GET", "url": "http://t/x"})
	ids, _ := json.Marshal([]string{"anon", "userA"})
	res, _ := json.Marshal(map[string]any{"verdict": "divergent", "confidence": 0.83})

	id, err := es.RecordDiffRun(ctx, DiffRunInput{
		Label: "idor probe", Request: req, Identities: ids, Result: res,
		Confidence: 0.83, Verdict: "divergent",
	})
	if err != nil {
		t.Fatal(err)
	}
	if id <= 0 {
		t.Fatalf("run id=%d", id)
	}

	runs, err := es.ListDiffRuns(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(runs) != 1 {
		t.Fatalf("runs=%d", len(runs))
	}
	r := runs[0]
	if r.Label != "idor probe" || r.Verdict != "divergent" || r.Confidence != 0.83 {
		t.Fatalf("unexpected run: %+v", r)
	}
	if r.TaskID == nil || *r.TaskID != tk.ID {
		t.Fatalf("task_id not resolved: %+v", r.TaskID)
	}
}
