package db

import (
	"errors"
	"fmt"
	"strings"
)

// Deterministic admission bounds for a finding. The model supplies these
// strings; the writer decides whether they may be stored. Values are generous
// enough for real evidence (a 1 MiB PoC transcript, a long advisory quote) and
// small enough that a runaway generation cannot bloat a row.
const (
	maxFindingVulnClass          = 200
	maxFindingName               = 500
	maxFindingSummary            = 8_000
	maxFindingEvidence           = 1 << 20 // 1 MiB
	maxFindingCounterevidence    = 16_000
	maxFindingConfidenceRational = 16_000
)

// ErrFindingRejected marks a finding refused by deterministic admission. It is
// returned before any write, so a refused finding leaves no node, row or event.
var ErrFindingRejected = errors.New("finding rejected")

func reject(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrFindingRejected, fmt.Sprintf(format, args...))
}

// NormalizeFindingInput validates and normalizes the model-supplied fields of a
// finding before it is written. It is the single deterministic gate for finding
// admission: the model may propose a finding, but it cannot store a blank
// summary, an unknown severity or an unbounded payload.
//
// Normalization is intentionally narrow (trim surrounding whitespace, fold the
// severity to its stored lowercase form). Evidence text is not trimmed beyond
// its edges: indentation and trailing newlines are part of command output.
func NormalizeFindingInput(in *RecordFindingInput) error {
	if in == nil {
		return reject("no finding input")
	}
	in.VulnClass = strings.TrimSpace(in.VulnClass)
	in.Name = strings.TrimSpace(in.Name)
	in.Summary = strings.TrimSpace(in.Summary)
	in.Severity = strings.ToLower(strings.TrimSpace(in.Severity))
	in.Counterevidence = strings.TrimSpace(in.Counterevidence)
	in.ConfidenceRationale = strings.TrimSpace(in.ConfidenceRationale)

	if in.Summary == "" {
		return reject("summary is required: one sentence stating what was found")
	}
	// vulnclass stays optional: legacy writers recorded findings without one,
	// and the column is read with a fallback everywhere. A supplied value is
	// trimmed and bounded like the rest.
	switch in.Severity {
	case SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow:
	case "":
		return reject("severity is required: use critical, high, medium or low")
	default:
		return reject("severity %q is not valid: use critical, high, medium or low", in.Severity)
	}

	for _, f := range []struct {
		name  string
		value string
		max   int
	}{
		{"vulnclass", in.VulnClass, maxFindingVulnClass},
		{"name", in.Name, maxFindingName},
		{"summary", in.Summary, maxFindingSummary},
		{"evidence", in.Evidence, maxFindingEvidence},
		{"counterevidence", in.Counterevidence, maxFindingCounterevidence},
		{"confidence_rationale", in.ConfidenceRationale, maxFindingConfidenceRational},
	} {
		if len(f.value) > f.max {
			return reject("%s is %d bytes, over the %d-byte limit; shorten it and keep the decisive observation", f.name, len(f.value), f.max)
		}
		if strings.IndexByte(f.value, 0) >= 0 {
			return reject("%s contains a NUL byte; strip binary content before reporting", f.name)
		}
	}
	return nil
}
