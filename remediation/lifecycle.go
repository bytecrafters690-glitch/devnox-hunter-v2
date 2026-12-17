// Milestone D: remediation lifecycle and independent verification.
//
// The lifecycle is deliberately strict: marking a fix "applied" is an operator
// statement, never proof. Only ApplyVerification, given a recorded before/after
// comparison built from completed verification runs, can move a finding to
// resolved. A missing or failed check leaves the record unable_to_verify.
package remediation

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/attackgraph"
)

// LifecycleState is the remediation state of one finding.
type LifecycleState string

const (
	LifeOpen                LifecycleState = "open"
	LifeRecommended         LifecycleState = "recommended"
	LifeApproved            LifecycleState = "approved"
	LifeInProgress          LifecycleState = "in_progress"
	LifeApplied             LifecycleState = "applied"
	LifeVerificationPending LifecycleState = "verification_pending"
	LifeResolved            LifecycleState = "resolved"
	LifePartiallyResolved   LifecycleState = "partially_resolved"
	LifeReopened            LifecycleState = "reopened"
	LifeRiskAccepted        LifecycleState = "risk_accepted"
	LifeUnableToVerify      LifecycleState = "unable_to_verify"
)

// ValidLifecycle reports whether s is a stored state.
func ValidLifecycle(s LifecycleState) bool {
	switch s {
	case LifeOpen, LifeRecommended, LifeApproved, LifeInProgress, LifeApplied,
		LifeVerificationPending, LifeResolved, LifePartiallyResolved, LifeReopened,
		LifeRiskAccepted, LifeUnableToVerify:
		return true
	}
	return false
}

// LifecycleAction is one operator or verification action.
type LifecycleAction string

const (
	ActRecommend      LifecycleAction = "recommend"
	ActApprove        LifecycleAction = "approve"
	ActStart          LifecycleAction = "start"
	ActApply          LifecycleAction = "apply"
	ActScheduleVerify LifecycleAction = "schedule_verification"
	ActRiskAccept     LifecycleAction = "risk_accept"
	ActReopen         LifecycleAction = "reopen"
)

// Transition validates one action. It never resolves a finding: resolution is
// reserved for ApplyVerification.
func Transition(cur LifecycleState, action LifecycleAction) (LifecycleState, error) {
	switch action {
	case ActRecommend:
		if cur != LifeOpen && cur != LifeReopened {
			return cur, fmt.Errorf("only an open or reopened record can be recommended (current: %s)", cur)
		}
		return LifeRecommended, nil
	case ActApprove:
		if cur != LifeRecommended {
			return cur, fmt.Errorf("only a recommended record can be approved (current: %s)", cur)
		}
		return LifeApproved, nil
	case ActStart:
		if cur != LifeApproved && cur != LifeReopened {
			return cur, fmt.Errorf("only an approved or reopened record can start (current: %s)", cur)
		}
		return LifeInProgress, nil
	case ActApply:
		switch cur {
		case LifeRecommended, LifeApproved, LifeInProgress, LifeReopened:
			return LifeApplied, nil
		}
		return cur, fmt.Errorf("only a recommended, approved, in-progress or reopened record can be marked applied (current: %s)", cur)
	case ActScheduleVerify:
		if cur != LifeApplied && cur != LifeInProgress {
			return cur, fmt.Errorf("verification can be scheduled only after the fix is worked on (current: %s)", cur)
		}
		return LifeVerificationPending, nil
	case ActRiskAccept:
		switch cur {
		case LifeResolved, LifePartiallyResolved:
			return cur, fmt.Errorf("a resolved record does not need risk acceptance (current: %s)", cur)
		case LifeRiskAccepted:
			return cur, fmt.Errorf("the record already accepts the risk")
		}
		return LifeRiskAccepted, nil
	case ActReopen:
		switch cur {
		case LifeOpen:
			return cur, fmt.Errorf("the record is already open")
		case LifeRiskAccepted:
			return LifeReopened, nil
		case LifeResolved, LifePartiallyResolved, LifeUnableToVerify, LifeApplied, LifeVerificationPending:
			return LifeReopened, nil
		}
		return cur, fmt.Errorf("a record in state %s cannot be reopened", cur)
	}
	return cur, fmt.Errorf("unknown action %q", action)
}

// Outcome is the before/after comparison verdict.
type Outcome string

const (
	OutcomeFullyFixed       Outcome = "fully_fixed"
	OutcomePartiallyReduced Outcome = "partially_reduced"
	OutcomeNotFixed         Outcome = "not_fixed"
	OutcomeRegression       Outcome = "regression"
	OutcomeUnverifiable     Outcome = "unverifiable"
)

// ValidOutcome reports whether o is stored.
func ValidOutcome(o string) bool {
	switch Outcome(o) {
	case OutcomeFullyFixed, OutcomePartiallyReduced, OutcomeNotFixed, OutcomeRegression, OutcomeUnverifiable:
		return true
	}
	return false
}

// Snapshot is the security-relevant state of one verification observation.
// Outcome is the explicit verification outcome (confirmed/likely/not_reproduced/
// inconclusive/blocked/failed). The other fields are optional comparison points.
type Snapshot struct {
	Outcome      string `json:"outcome,omitempty"`
	POE          int    `json:"poe,omitempty"`
	Severity     string `json:"severity,omitempty"`
	Version      string `json:"version,omitempty"`
	ConfigDigest string `json:"config_digest,omitempty"`
	StatusCode   int    `json:"status_code,omitempty"`
	ResponseHash string `json:"response_hash,omitempty"`
	HasEvidence  bool   `json:"has_evidence"`
}

// Vulnerable reports whether the observation supports the weakness.
func (s Snapshot) Vulnerable() bool {
	switch strings.ToLower(strings.TrimSpace(s.Outcome)) {
	case "confirmed", "likely":
		return true
	}
	return false
}

// Checked reports whether the observation can support a comparison at all.
func (s Snapshot) Checked() bool {
	switch strings.ToLower(strings.TrimSpace(s.Outcome)) {
	case "confirmed", "likely", "not_reproduced":
		return s.HasEvidence
	}
	return false
}

// Comparison is the stored before/after record.
type Comparison struct {
	Outcome     Outcome  `json:"outcome"`
	Differences []string `json:"differences,omitempty"`
	Reason      string   `json:"reason"`
	Before      Snapshot `json:"before"`
	After       Snapshot `json:"after"`
}

// Compare decides whether remediation fixed, reduced, failed to fix, regressed
// or could not be verified. A failed or inconclusive check is never "fixed".
func Compare(before, after Snapshot) Comparison {
	c := Comparison{Before: before, After: after}
	if !before.HasEvidence || !after.HasEvidence {
		c.Outcome = OutcomeUnverifiable
		c.Reason = "the before or after observation has no recorded evidence; the change cannot be compared"
		return c
	}
	if !after.Checked() {
		c.Outcome = OutcomeUnverifiable
		c.Reason = fmt.Sprintf("the after observation is %q; a failed, blocked or inconclusive check does not prove the fix", firstNonEmpty(after.Outcome, "empty"))
		return c
	}
	diff := func(format string, args ...any) {
		c.Differences = append(c.Differences, fmt.Sprintf(format, args...))
	}
	if before.Version != "" && after.Version != "" && before.Version != after.Version {
		diff("component version %s -> %s", before.Version, after.Version)
	}
	if before.ConfigDigest != "" && after.ConfigDigest != "" && before.ConfigDigest != after.ConfigDigest {
		diff("configuration digest changed")
	}
	if before.StatusCode > 0 && after.StatusCode > 0 && before.StatusCode != after.StatusCode {
		diff("response status %d -> %d", before.StatusCode, after.StatusCode)
	}
	if before.POE != after.POE {
		diff("proof-of-exploit level %d -> %d", before.POE, after.POE)
	}

	switch {
	case before.Vulnerable() && !after.Vulnerable():
		c.Outcome = OutcomeFullyFixed
		c.Reason = "the weakness was present before the change and the independent check no longer reproduces it"
	case !before.Vulnerable() && after.Vulnerable():
		c.Outcome = OutcomeRegression
		c.Reason = "the control observation was clean but the independent check now reproduces the weakness"
	case before.Vulnerable() && after.Vulnerable():
		if after.POE < before.POE || (before.Severity != "" && severityRank(after.Severity) < severityRank(before.Severity)) {
			c.Outcome = OutcomePartiallyReduced
			c.Reason = "the weakness still reproduces but its proof strength or severity decreased"
		} else {
			c.Outcome = OutcomeNotFixed
			c.Reason = "the independent check still reproduces the weakness with equal or stronger evidence"
		}
	default:
		c.Outcome = OutcomeUnverifiable
		c.Reason = "neither observation supports a vulnerability comparison"
	}
	return c
}

// VerificationState returns the lifecycle state a recorded comparison justifies.
// It is the only path from verification_pending to resolved.
func VerificationState(cur LifecycleState, c Comparison) (LifecycleState, error) {
	if cur != LifeVerificationPending {
		return cur, fmt.Errorf("a verification comparison applies only to a verification_pending record (current: %s)", cur)
	}
	switch c.Outcome {
	case OutcomeFullyFixed:
		return LifeResolved, nil
	case OutcomePartiallyReduced:
		return LifePartiallyResolved, nil
	case OutcomeNotFixed, OutcomeRegression:
		return LifeReopened, nil
	case OutcomeUnverifiable:
		return LifeUnableToVerify, nil
	}
	return cur, fmt.Errorf("unknown comparison outcome %q", c.Outcome)
}

// Recommendation is the evidence-based fix record shown to an operator.
type Recommendation struct {
	FindingID             int64    `json:"finding_id"`
	Kind                  string   `json:"kind"`
	RootCause             string   `json:"root_cause"`
	Title                 string   `json:"title"`
	Severity              string   `json:"severity,omitempty"`
	Assets                []string `json:"assets,omitempty"`
	TechnicalReasoning    string   `json:"technical_reasoning"`
	Impact                string   `json:"impact"`
	Steps                 []string `json:"guidance"`
	ConfigurationChanges  []string `json:"configuration_changes,omitempty"`
	UpgradeGuidance       string   `json:"upgrade_guidance,omitempty"`
	Dependencies          []string `json:"dependencies,omitempty"`
	SideEffects           []string `json:"side_effects,omitempty"`
	VerificationProcedure []string `json:"verification_procedure"`
	Rollback              []string `json:"rollback"`
	RelatedPaths          []string `json:"related_paths,omitempty"`
	Evidence              []string `json:"evidence,omitempty"`
}

// PathContext is the attack-path material a recommendation references.
type PathContext struct {
	Signature string  `json:"signature"`
	State     string  `json:"state"`
	Risk      float64 `json:"risk"`
	Findings  []int64 `json:"findings"`
}

// Recommend builds a technical recommendation for one finding. It never invents
// a version or a configuration path: upgrade guidance names the advisory range
// the operator must confirm, and every step ends in an independent retest.
func Recommend(f attackgraph.Finding, assets []attackgraph.Asset, paths []PathContext) Recommendation {
	kind, rootCause, title, guidance := classify(f)
	labels := make([]string, 0, len(assets))
	for _, a := range assets {
		labels = append(labels, assetLabel(a))
	}
	sort.Strings(labels)
	rec := Recommendation{
		FindingID: f.ID, Kind: kind, RootCause: rootCause, Title: title, Severity: f.Severity,
		Assets: labels,
		TechnicalReasoning: fmt.Sprintf(
			"The finding was reported as %q on %s. %s The recommendation follows the recorded class and evidence; it does not assume a vendor version or a specific patch that the advisory has not confirmed.",
			firstNonEmpty(f.VulnClass, f.Name, "an unclassified weakness"),
			firstNonEmpty(strings.Join(labels, ", "), "an unrecorded asset"),
			rootCauseSentence(kind)),
		Impact: impactText(f),
		Steps:  append([]string(nil), guidance...),
		VerificationProcedure: []string{
			"Rerun the same verification method and evidence path that recorded the original result.",
			"A finding is resolved only when the independent check no longer reproduces it; an operator mark alone is not evidence.",
		},
		Rollback: []string{
			"Keep the previous configuration and package version available for rollback.",
			"If the change breaks the service, restore the prior state and schedule a safer change.",
		},
	}
	switch kind {
	case "config_fix":
		rec.ConfigurationChanges = append([]string(nil), guidance...)
	case "dependency_update":
		rec.UpgradeGuidance = "Upgrade to the fixed release named by the advisory that matched the recorded version. If the advisory does not name a fixed release, apply the vendor mitigation or disable the affected feature."
		rec.Dependencies = []string{"the dependency's lockfile and transitive packages must be regenerated and rescanned"}
		rec.SideEffects = []string{"the upgrade can change runtime behaviour; run the project's test suite before deploying"}
	case "credential_rotation":
		rec.SideEffects = []string{"rotating a credential invalidates the old value; update every legitimate consumer first"}
	case "code_fix":
		rec.Dependencies = []string{"the change must be deployed to every instance that serves the affected asset"}
	}
	if f.HasEvidence {
		rec.Evidence = append(rec.Evidence, fmt.Sprintf("finding #%d has linked evidence", f.ID))
	}
	if verdict := strings.TrimSpace(f.Retest); verdict != "" {
		rec.Evidence = append(rec.Evidence, "latest completed retest verdict: "+verdict)
	}
	for _, p := range paths {
		for _, id := range p.Findings {
			if id != f.ID {
				continue
			}
			rec.RelatedPaths = append(rec.RelatedPaths,
				fmt.Sprintf("path %s (%s, risk %.2f)", p.Signature, p.State, p.Risk))
			break
		}
	}
	sort.Strings(rec.RelatedPaths)
	return rec
}

func rootCauseSentence(kind string) string {
	switch kind {
	case "code_fix":
		return "The root cause is application code that trusts input or builds a sink from it."
	case "config_fix":
		return "The root cause is a configuration or deployment choice that exposes the weakness."
	case "dependency_update":
		return "The root cause is a vulnerable component version recorded on the asset."
	case "credential_rotation":
		return "The root cause is exposed credential material that must be treated as compromised."
	}
	return "The root cause is not established by the recorded evidence; investigate before changing code."
}

func impactText(f attackgraph.Finding) string {
	sev := strings.TrimSpace(f.Severity)
	if sev == "" {
		return "Impact is not classified; treat the weakness as potentially exploitable until verified otherwise."
	}
	return fmt.Sprintf("Reported severity: %s. Impact is reduced by validating the weakness before treating it as exploited.", sev)
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
