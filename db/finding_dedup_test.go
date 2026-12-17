package db

import (
	"context"
	"database/sql"
	"strings"
	"testing"
)

// The admission key is deterministic: case and whitespace differences describe
// the same issue, while a different task, class, name or asset set does not.
func TestFindingDedupKey(t *testing.T) {
	base := FindingDedupKey(7, "XSS", "Reflected  XSS", []int64{3, 1, 2})
	if base == "" || len(base) != 64 {
		t.Fatalf("key = %q, want a 64-char hex digest", base)
	}
	if got := FindingDedupKey(7, " xss ", "reflected xss", []int64{2, 3, 1, 1, 0, -4}); got != base {
		t.Fatalf("normalized key = %q, want %q", got, base)
	}
	for _, tc := range []struct {
		name string
		key  string
	}{
		{"other task", FindingDedupKey(8, "XSS", "reflected xss", []int64{1, 2, 3})},
		{"other class", FindingDedupKey(7, "SQLi", "reflected xss", []int64{1, 2, 3})},
		{"other name", FindingDedupKey(7, "XSS", "stored xss", []int64{1, 2, 3})},
		{"other assets", FindingDedupKey(7, "XSS", "reflected xss", []int64{1, 2})},
	} {
		if tc.key == base {
			t.Errorf("%s produced the same key", tc.name)
		}
	}
	if k := FindingDedupKey(7, "  ", "", nil); k != "" {
		t.Fatalf("empty identity key = %q, want no dedup", k)
	}
}

// Admission is idempotent only when asked: a duplicate identity returns the
// existing finding, while Dedup off still appends (manual entry, tests).
func TestRecordFindingDedupAdmission(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	tk, err := d.CreateTask("finding dedup admission", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.DeleteTask(tk.ID) })
	es := d.Exploration(tk.ExplorationID)

	first, err := es.RecordFinding(t.Context(), RecordFindingInput{
		TaskID: tk.ID, VulnClass: "XSS", Name: "Reflected XSS", Severity: "high",
		Summary: "first report", Evidence: "poc", Worker: "worker", Dedup: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	again, err := es.RecordFinding(t.Context(), RecordFindingInput{
		TaskID: tk.ID, VulnClass: " xss ", Name: "reflected  xss", Severity: "medium",
		Summary: "second report", Evidence: "poc2", Worker: "worker", Dedup: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !again.Deduplicated || again.FindingID != first.FindingID || again.NodeID != first.NodeID {
		t.Fatalf("duplicate admission = {%d,%d,dup=%v}, want existing {%d,%d,dup=true}",
			again.FindingID, again.NodeID, again.Deduplicated, first.FindingID, first.NodeID)
	}

	// A different name is a different issue.
	other, err := es.RecordFinding(t.Context(), RecordFindingInput{
		TaskID: tk.ID, VulnClass: "XSS", Name: "Stored XSS", Severity: "high",
		Summary: "other issue", Worker: "worker", Dedup: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if other.Deduplicated || other.FindingID == first.FindingID {
		t.Fatalf("distinct issue was treated as a duplicate: %+v", other)
	}

	// Dedup off keeps the append semantics.
	manual, err := es.RecordFinding(t.Context(), RecordFindingInput{
		TaskID: tk.ID, VulnClass: "XSS", Name: "Reflected XSS", Severity: "high",
		Summary: "manual duplicate", Worker: "worker",
	})
	if err != nil {
		t.Fatal(err)
	}
	if manual.Deduplicated || manual.FindingID == first.FindingID {
		t.Fatalf("Dedup-off record was collapsed: %+v", manual)
	}

	var n int
	if err := d.QueryRow(`SELECT count(*) FROM findings WHERE task_id=$1`, tk.ID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 3 {
		t.Fatalf("findings rows = %d, want 3 (first, other issue, manual duplicate)", n)
	}
}

// A duplicate report must still bind its traffic evidence to the existing
// finding instead of dropping it with the duplicate insert.
func TestRecordFindingDedupBindsEvidence(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	tk, err := d.CreateTask("finding dedup evidence", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.DeleteTask(tk.ID) })

	record := func(sourceTrafficID string) *RecordedFinding {
		t.Helper()
		snap := TrafficEvidenceSnapshot{
			SourceTrafficID: sourceTrafficID,
			CapturedAt:      1700000003,
			URL:             "https://dedup.example/login",
			Method:          "POST",
			Status:          200,
			ContentType:     "text/plain",
			ReqHash:         strings.Repeat("a", 64),
			RespHash:        strings.Repeat("b", 64),
		}
		snap.ID = TrafficSnapshotID(snap)
		var out *RecordedFinding
		err := d.WithEvidenceTx(context.Background(), func(tx *sql.Tx) error {
			var recErr error
			out, recErr = RecordFindingTx(context.Background(), tx, RecordFindingInput{
				TaskID: tk.ID, ExplorationID: tk.ExplorationID, Worker: "worker",
				VulnClass: "XSS", Name: "Reflected XSS", Severity: "high",
				Summary: "dedup evidence", Dedup: true,
			}, []PreparedTrafficEvidence{{
				Ref:      TrafficRef{TrafficID: sourceTrafficID, Role: "proof", Note: sourceTrafficID},
				Snapshot: snap,
			}})
			return recErr
		})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}

	first := record("tr-dedup-1")
	if first.Deduplicated || len(first.Traffic.Bindings) != 1 {
		t.Fatalf("first report = %+v, want one new binding", first)
	}
	again := record("tr-dedup-2")
	if !again.Deduplicated || again.FindingID != first.FindingID || again.NodeID != first.NodeID {
		t.Fatalf("duplicate report = %+v, want existing finding %d", again, first.FindingID)
	}
	if len(again.Traffic.Bindings) != 2 {
		t.Fatalf("duplicate report bindings = %d, want 2 (existing + rebound evidence)", len(again.Traffic.Bindings))
	}
	var findings, bindings int
	if err := d.QueryRow(`SELECT count(*) FROM findings WHERE task_id=$1`, tk.ID).Scan(&findings); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM finding_traffic_bindings WHERE finding_id=$1`, first.FindingID).Scan(&bindings); err != nil {
		t.Fatal(err)
	}
	if findings != 1 || bindings != 2 {
		t.Fatalf("findings=%d bindings=%d, want 1 and 2", findings, bindings)
	}
}
