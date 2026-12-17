package db

import (
	"errors"
	"strings"
	"testing"
)

func TestNormalizeFindingInputAcceptsAndFolds(t *testing.T) {
	in := RecordFindingInput{
		VulnClass: "  SQLi ", Name: " Login bypass ", Severity: " HIGH ",
		Summary: " Login form accepts a SQL payload ", Evidence: "payload worked",
	}
	if err := NormalizeFindingInput(&in); err != nil {
		t.Fatalf("valid finding rejected: %v", err)
	}
	if in.VulnClass != "SQLi" || in.Name != "Login bypass" || in.Severity != SeverityHigh || in.Summary != "Login form accepts a SQL payload" {
		t.Fatalf("normalized = %+v", in)
	}
	if in.Evidence != "payload worked" {
		t.Fatalf("evidence was rewritten: %q", in.Evidence)
	}
}

func TestNormalizeFindingInputSeverity(t *testing.T) {
	for _, sev := range []string{"critical", "high", "medium", "low", "High", "LOW"} {
		in := RecordFindingInput{VulnClass: "xss", Severity: sev, Summary: "s"}
		if err := NormalizeFindingInput(&in); err != nil {
			t.Errorf("severity %q rejected: %v", sev, err)
		}
	}
	for _, sev := range []string{"", "info", "informational", "none", "unknown"} {
		in := RecordFindingInput{VulnClass: "xss", Severity: sev, Summary: "s"}
		err := NormalizeFindingInput(&in)
		if err == nil {
			t.Errorf("severity %q accepted, want rejection", sev)
			continue
		}
		if !errors.Is(err, ErrFindingRejected) {
			t.Errorf("severity %q error = %v, want ErrFindingRejected", sev, err)
		}
	}
}

func TestNormalizeFindingInputRequiresSummary(t *testing.T) {
	in := RecordFindingInput{VulnClass: "xss", Severity: "high", Summary: "   "}
	if err := NormalizeFindingInput(&in); err == nil || !strings.Contains(err.Error(), "summary is required") {
		t.Fatalf("blank summary error = %v", err)
	}
}

func TestNormalizeFindingInputAllowsLegacyEmptyVulnClass(t *testing.T) {
	in := RecordFindingInput{Severity: "low", Summary: "legacy path row"}
	if err := NormalizeFindingInput(&in); err != nil {
		t.Fatalf("an empty vulnclass must stay accepted for legacy writers: %v", err)
	}
}

func TestNormalizeFindingInputBounds(t *testing.T) {
	cases := []struct {
		name  string
		input RecordFindingInput
		want  string
	}{
		{"vulnclass", RecordFindingInput{VulnClass: strings.Repeat("a", maxFindingVulnClass+1), Severity: "low", Summary: "s"}, "vulnclass"},
		{"name", RecordFindingInput{Name: strings.Repeat("a", maxFindingName+1), Severity: "low", Summary: "s"}, "name"},
		{"summary", RecordFindingInput{Severity: "low", Summary: strings.Repeat("a", maxFindingSummary+1)}, "summary"},
		{"evidence", RecordFindingInput{Severity: "low", Summary: "s", Evidence: strings.Repeat("a", maxFindingEvidence+1)}, "evidence"},
		{"counterevidence", RecordFindingInput{Severity: "low", Summary: "s", Counterevidence: strings.Repeat("a", maxFindingCounterevidence+1)}, "counterevidence"},
		{"rationale", RecordFindingInput{Severity: "low", Summary: "s", ConfidenceRationale: strings.Repeat("a", maxFindingConfidenceRational+1)}, "confidence_rationale"},
	}
	for _, c := range cases {
		in := c.input
		err := NormalizeFindingInput(&in)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s over the cap: error = %v, want mention of %q", c.name, err, c.want)
		}
	}
}

func TestNormalizeFindingInputRejectsNUL(t *testing.T) {
	in := RecordFindingInput{Severity: "low", Summary: "ok", Evidence: "out\x00put"}
	if err := NormalizeFindingInput(&in); err == nil || !strings.Contains(err.Error(), "NUL") {
		t.Fatalf("NUL byte error = %v", err)
	}
}
