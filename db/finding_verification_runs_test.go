package db

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func newVerificationFinding(t *testing.T, d *DB) (*Task, int64) {
	t.Helper()
	tk, err := d.CreateTask("verification runs", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	es := d.Exploration(tk.ExplorationID)
	rec, err := es.RecordFinding(context.Background(), RecordFindingInput{TaskID: tk.ID, VulnClass: "XSS", Severity: "medium", Summary: "reflected input", Worker: "test"})
	if err != nil {
		t.Fatal(err)
	}
	return tk, rec.FindingID
}

func recordRun(t *testing.T, d *DB, in FindingVerificationInput) *FindingVerificationRun {
	t.Helper()
	run, err := d.RecordFindingVerification(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	return run
}

func TestVerificationConfirmedPOE3MarksVerified(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	tk, fid := newVerificationFinding(t, d)
	defer d.DeleteTask(tk.ID)

	evidence, _ := json.Marshal([]any{map[string]string{"side": "test", "sha256": strings.Repeat("a", 64)}})
	comparison, _ := json.Marshal(map[string]any{"rule": "differential", "proof_present": true})
	run := recordRun(t, d, FindingVerificationInput{
		FindingID: fid, TaskID: tk.ID, State: VerificationRunConfirmed, VulnClass: "IDOR", Probe: "differential",
		POE: 3, Comparison: comparison, Evidence: evidence, Reasoning: "the test response contains the protected marker",
		Limitations: []string{"one payload form"}, Requests: 2,
	})
	if run.ID == 0 || run.FindingID != fid {
		t.Fatalf("run not stored: %+v", run)
	}
	f, err := d.GetFinding(fid)
	if err != nil || f == nil {
		t.Fatalf("GetFinding: %v %v", f, err)
	}
	if f.VerificationStatus != VerificationVerified || f.PoELevel != 3 {
		t.Fatalf("finding state=%s poe=%d, want verified/3", f.VerificationStatus, f.PoELevel)
	}
	if !strings.Contains(f.VerificationNote, "verification #") || !strings.Contains(f.VerificationNote, "confirmed") {
		t.Fatalf("note=%q", f.VerificationNote)
	}
	if f.Status != FindingPending {
		t.Fatalf("human disposition changed to %q; verification must not touch it", f.Status)
	}
}

func TestVerificationConfirmedBelowPOE3StaysUnverified(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	tk, fid := newVerificationFinding(t, d)
	defer d.DeleteTask(tk.ID)

	recordRun(t, d, FindingVerificationInput{FindingID: fid, TaskID: tk.ID, State: VerificationRunConfirmed, POE: 2, Reasoning: "marker reflected unescaped"})
	f, _ := d.GetFinding(fid)
	if f.VerificationStatus != VerificationUnverified || f.PoELevel != 2 {
		t.Fatalf("state=%s poe=%d, want unverified/2", f.VerificationStatus, f.PoELevel)
	}
}

func TestVerificationRejectedBecomesFalsePositive(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	tk, fid := newVerificationFinding(t, d)
	defer d.DeleteTask(tk.ID)

	recordRun(t, d, FindingVerificationInput{FindingID: fid, TaskID: tk.ID, State: VerificationRunRejected, Reasoning: "marker absent"})
	f, _ := d.GetFinding(fid)
	if f.VerificationStatus != VerificationFalsePositive || f.PoELevel != 0 {
		t.Fatalf("state=%s poe=%d, want false_positive/0", f.VerificationStatus, f.PoELevel)
	}
	if f.Status != FindingPending {
		t.Fatalf("human disposition changed to %q", f.Status)
	}
}

func TestVerificationRejectedDoesNotDowngradeVerified(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	tk, fid := newVerificationFinding(t, d)
	defer d.DeleteTask(tk.ID)

	recordRun(t, d, FindingVerificationInput{FindingID: fid, TaskID: tk.ID, State: VerificationRunConfirmed, POE: 3, Reasoning: "protected marker extracted"})
	recordRun(t, d, FindingVerificationInput{FindingID: fid, TaskID: tk.ID, State: VerificationRunRejected, Reasoning: "a later probe did not reproduce"})
	f, _ := d.GetFinding(fid)
	if f.VerificationStatus != VerificationVerified || f.PoELevel != 3 {
		t.Fatalf("verified finding was downgraded to %s/%d", f.VerificationStatus, f.PoELevel)
	}
}

func TestVerificationConfirmedSupersedesFalsePositive(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	tk, fid := newVerificationFinding(t, d)
	defer d.DeleteTask(tk.ID)

	recordRun(t, d, FindingVerificationInput{FindingID: fid, TaskID: tk.ID, State: VerificationRunRejected, Reasoning: "first probe missed"})
	recordRun(t, d, FindingVerificationInput{FindingID: fid, TaskID: tk.ID, State: VerificationRunConfirmed, POE: 2, Reasoning: "a better payload reflected"})
	f, _ := d.GetFinding(fid)
	if f.VerificationStatus != VerificationUnverified || f.PoELevel != 2 {
		t.Fatalf("confirmed run did not supersede false_positive: %s/%d", f.VerificationStatus, f.PoELevel)
	}
}

func TestVerificationFailedIsNotANegative(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	tk, fid := newVerificationFinding(t, d)
	defer d.DeleteTask(tk.ID)

	recordRun(t, d, FindingVerificationInput{FindingID: fid, TaskID: tk.ID, State: VerificationRunVerificationFailed, Reasoning: "test request timed out", Error: "deadline exceeded"})
	f, _ := d.GetFinding(fid)
	if f.VerificationStatus != VerificationUnverified || f.PoELevel != 0 || f.VerificationNote != "" {
		t.Fatalf("failed run changed the finding: %s/%d/%q", f.VerificationStatus, f.PoELevel, f.VerificationNote)
	}
}

func TestVerificationWrongTaskRejected(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	tk, fid := newVerificationFinding(t, d)
	defer d.DeleteTask(tk.ID)
	other, err := d.CreateTask("other verification task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(other.ID)
	if _, err := d.RecordFindingVerification(context.Background(), FindingVerificationInput{
		FindingID: fid, TaskID: other.ID, State: VerificationRunConfirmed, POE: 3, Reasoning: "cross-task",
	}); err == nil {
		t.Fatal("a run from another task was accepted")
	}
}

func TestVerificationRunsListNewestFirst(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	tk, fid := newVerificationFinding(t, d)
	defer d.DeleteTask(tk.ID)

	first := recordRun(t, d, FindingVerificationInput{FindingID: fid, TaskID: tk.ID, State: VerificationRunInconclusive, Reasoning: "one"})
	second := recordRun(t, d, FindingVerificationInput{FindingID: fid, TaskID: tk.ID, State: VerificationRunNotTested, Reasoning: "two"})
	got, err := d.ListFindingVerifications(context.Background(), fid, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].ID != second.ID || got[1].ID != first.ID {
		t.Fatalf("list order wrong: %+v", got)
	}
	if got[0].Reasoning != "two" || got[0].State != VerificationRunNotTested {
		t.Fatalf("round trip failed: %+v", got[0])
	}
}

func TestVerificationInvalidStateRefused(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	tk, fid := newVerificationFinding(t, d)
	defer d.DeleteTask(tk.ID)
	if _, err := d.RecordFindingVerification(context.Background(), FindingVerificationInput{
		FindingID: fid, TaskID: tk.ID, State: "maybe", Reasoning: "invalid",
	}); err == nil {
		t.Fatal("invalid state accepted")
	}
}
