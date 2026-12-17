package strategy

import (
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/Autumn-27/artex/advtool"
)

// Controlled execution (Milestone C). This file is pure: it owns the campaign
// state machine, the limit rules, the eligibility gate and the deterministic
// input derivation. It never talks to the database and never runs a tool.
//
// The server adapter (server/execution.go) loads state, calls these functions
// and dispatches only through the existing admission path. Keeping the policy
// here makes every rule testable without a database or a binary.

// Campaign lifecycle states. They mirror the persisted CHECK constraint; the
// strings are duplicated deliberately so this package stays dependency-free.
const (
	ExecCreated         = "created"
	ExecReady           = "ready"
	ExecRunning         = "running"
	ExecWaitingApproval = "waiting_approval"
	ExecPaused          = "paused"
	ExecStopping        = "stopping"
	ExecCompleted       = "completed"
	ExecCancelled       = "cancelled"
	ExecFailed          = "failed"
	ExecBudgetExhausted = "budget_exhausted"
)

// Execution modes.
const (
	ModeSupervised = "supervised"
	ModeAutonomous = "autonomous"
)

// ExecStateTerminal reports whether a state admits no further work.
func ExecStateTerminal(state string) bool {
	switch state {
	case ExecCompleted, ExecCancelled, ExecFailed, ExecBudgetExhausted:
		return true
	}
	return false
}

// ValidExecState reports whether state is a lifecycle state.
func ValidExecState(state string) bool {
	switch state {
	case ExecCreated, ExecReady, ExecRunning, ExecWaitingApproval, ExecPaused,
		ExecStopping, ExecCompleted, ExecCancelled, ExecFailed, ExecBudgetExhausted:
		return true
	}
	return false
}

// ValidExecMode reports whether mode is supported.
func ValidExecMode(mode string) bool { return mode == ModeSupervised || mode == ModeAutonomous }

// Campaign events. Each event names one operator or loop action; the table in
// execTransitions is the single source of truth for legal moves.
const (
	ExecEventStart          = "start"           // operator launched the loop
	ExecEventApprove        = "approve"         // operator approved a pending decision
	ExecEventRejectApproval = "reject_approval" // operator refused a pending decision
	ExecEventPause          = "pause"
	ExecEventResume         = "resume"
	ExecEventCancel         = "cancel"
	ExecEventStopRequest    = "stop_request" // loop drains before cancelling
	ExecEventStopped        = "stopped"      // in-flight run is gone; cancel finalises
	ExecEventBudget         = "budget"
	ExecEventFail           = "fail"
	ExecEventComplete       = "complete"
	ExecEventRecoverCreated = "recover_created"
	ExecEventRecoverActive  = "recover_active"
)

var execTransitions = map[string]map[string]string{
	ExecEventStart: {
		ExecCreated: ExecRunning, ExecReady: ExecRunning, ExecPaused: ExecRunning,
	},
	ExecEventApprove: {
		// The loop is relaunched from ready and dispatches the approved decision.
		ExecWaitingApproval: ExecReady,
	},
	ExecEventRejectApproval: {
		// The rejected candidate becomes a synthetic rejected input; the loop
		// re-decides instead of ending the campaign.
		ExecWaitingApproval: ExecRunning,
	},
	ExecEventPause: {
		ExecCreated: ExecPaused, ExecReady: ExecPaused, ExecRunning: ExecPaused,
		ExecWaitingApproval: ExecPaused,
	},
	ExecEventResume: {
		ExecPaused: ExecReady,
	},
	ExecEventCancel: {
		ExecCreated: ExecCancelled, ExecReady: ExecCancelled, ExecRunning: ExecCancelled,
		ExecWaitingApproval: ExecCancelled, ExecPaused: ExecCancelled, ExecStopping: ExecCancelled,
	},
	ExecEventStopRequest: {
		ExecRunning: ExecStopping, ExecWaitingApproval: ExecStopping,
	},
	ExecEventStopped: {
		ExecStopping: ExecCancelled,
	},
	ExecEventBudget: {
		ExecRunning: ExecBudgetExhausted, ExecWaitingApproval: ExecBudgetExhausted,
	},
	ExecEventFail: {
		ExecCreated: ExecFailed, ExecReady: ExecFailed, ExecRunning: ExecFailed,
		ExecWaitingApproval: ExecFailed,
	},
	ExecEventComplete: {
		ExecRunning: ExecCompleted,
	},
	ExecEventRecoverCreated: {
		ExecCreated: ExecFailed,
	},
	ExecEventRecoverActive: {
		ExecRunning: ExecPaused, ExecStopping: ExecPaused,
	},
}

// NextExecState applies one campaign event. It rejects an unknown event and any
// move the table does not allow, so an illegal transition can never be
// persisted by accident.
func NextExecState(current, event string) (string, error) {
	if !ValidExecState(current) {
		return "", fmt.Errorf("unknown campaign state %q", current)
	}
	byState, ok := execTransitions[event]
	if !ok {
		return "", fmt.Errorf("unknown campaign event %q", event)
	}
	next, ok := byState[current]
	if !ok {
		return "", fmt.Errorf("event %q is not allowed in state %q", event, current)
	}
	return next, nil
}

// ValidExecTransition reports whether from->to is reachable by some event.
func ValidExecTransition(from, to string) bool {
	for _, byState := range execTransitions {
		if byState[from] == to {
			return true
		}
	}
	return false
}

// --- limits ---

// ExecutionLimits bounds one campaign. JSON tags match the persisted column so
// the server can convert between this type and db.ExecutionLimits verbatim.
type ExecutionLimits struct {
	MaxOperations           int `json:"max_operations"`
	MaxOperationsPerVersion int `json:"max_operations_per_version"`
	MaxParallel             int `json:"max_parallel"`
	MaxDepth                int `json:"max_depth"`
	MaxDurationMinutes      int `json:"max_duration_minutes"`
	OperationTimeoutSeconds int `json:"operation_timeout_seconds"`
	MaxRetries              int `json:"max_retries"`
	MaxConsecutiveFailures  int `json:"max_consecutive_failures"`
	MaxRepeatedOperations   int `json:"max_repeated_operations"`
	MaxBudget               int `json:"max_budget"`
}

// DefaultExecutionLimits sits at the top of every validated range so a default
// campaign is not stopped early; the ranges themselves remain the hard ceiling.
func DefaultExecutionLimits() ExecutionLimits {
	return ExecutionLimits{
		MaxOperations:           50,
		MaxOperationsPerVersion: 50,
		MaxParallel:             4,
		MaxDepth:                100,
		MaxDurationMinutes:      1440,
		OperationTimeoutSeconds: 0,
		MaxRetries:              5,
		MaxConsecutiveFailures:  10,
		MaxRepeatedOperations:   5,
		MaxBudget:               50,
	}
}

type limitRange struct {
	name     string
	value    int
	min, max int
}

// ValidateExecutionLimits checks every range. A zero MaxRetries,
// MaxRepeatedOperations or OperationTimeoutSeconds is legal (it means "none"),
// every other field must be explicitly set.
func ValidateExecutionLimits(l ExecutionLimits) error {
	ranges := []limitRange{
		{"max_operations", l.MaxOperations, 1, 50},
		{"max_operations_per_version", l.MaxOperationsPerVersion, 1, 50},
		{"max_parallel", l.MaxParallel, 1, 4},
		{"max_depth", l.MaxDepth, 1, 100},
		{"max_duration_minutes", l.MaxDurationMinutes, 1, 1440},
		{"operation_timeout_seconds", l.OperationTimeoutSeconds, 0, 3600},
		{"max_retries", l.MaxRetries, 0, 5},
		{"max_consecutive_failures", l.MaxConsecutiveFailures, 1, 10},
		{"max_repeated_operations", l.MaxRepeatedOperations, 0, 5},
		{"max_budget", l.MaxBudget, 1, 50},
	}
	for _, r := range ranges {
		if r.value < r.min || r.value > r.max {
			return fmt.Errorf("%s must be between %d and %d (got %d)", r.name, r.min, r.max, r.value)
		}
	}
	return nil
}

// Stop-limit identifiers written to execution_campaigns.stop_limit.
const (
	StopLimitOperations          = "max_operations"
	StopLimitPerVersion          = "max_operations_per_version"
	StopLimitDepth               = "max_depth"
	StopLimitDuration            = "max_duration_minutes"
	StopLimitRetries             = "max_retries"
	StopLimitConsecutiveFailures = "max_consecutive_failures"
	StopLimitRepeated            = "max_repeated_operations"
	StopLimitBudget              = "max_budget"
)

// DecisionStopLimit maps a stop decision to the limit that produced it. An
// empty result means a natural end (no operation left, strategy terminal), so
// no limit should be blamed.
func DecisionStopLimit(d Decision) string {
	switch {
	case d.StopReason == "":
		return ""
	case strings.Contains(d.StopReason, "time limit"):
		return StopLimitDuration
	case strings.Contains(d.StopReason, "depth limit"):
		return StopLimitDepth
	case strings.Contains(d.StopReason, "operation budget"):
		return StopLimitPerVersion
	}
	return ""
}

// DurationExceeded reports whether a campaign has outlived its wall-clock
// budget.
func DurationExceeded(startedAt *time.Time, now time.Time, maxMinutes int) bool {
	if startedAt == nil || maxMinutes <= 0 {
		return false
	}
	return now.Sub(*startedAt) > time.Duration(maxMinutes)*time.Minute
}

// --- eligibility ---

// Disposition is what the loop should do with one candidate operation.
type Disposition string

const (
	DispositionAllow        Disposition = "allow"
	DispositionReject       Disposition = "reject"        // permanent skip inside this campaign
	DispositionPause        Disposition = "pause"         // environment must change; operator resumes
	DispositionWait         Disposition = "wait"          // transient; retry the cycle later
	DispositionStop         Disposition = "stop"          // a campaign limit is exhausted
	DispositionOperatorOnly Disposition = "operator_only" // never dispatchable by the engine
)

// Verdict codes are stable machine identifiers used in events and diagnostics.
const (
	CodeOK                   = "ok"
	CodeOperatorOnly         = "operator_only"
	CodeTaskMissing          = "task_missing"
	CodeTaskInactive         = "task_inactive"
	CodeNotOwned             = "not_owned"
	CodeTargetMissing        = "target_missing"
	CodeOutOfScope           = "out_of_scope"
	CodeGateRequired         = "gate_required"
	CodeToolDisabled         = "tool_disabled"
	CodeToolUnavailable      = "tool_unavailable"
	CodePrivilegeUnavailable = "privilege_unavailable"
	CodeEgressBlocked        = "egress_blocked"
	CodeInputUnavailable     = "input_unavailable"
	CodeAlreadyRunning       = "already_running"
	CodeAlreadyCompleted     = "already_completed"
	CodeRepeatedOperation    = "repeated_operation"
	CodeRetriesExhausted     = "retries_exhausted"
	CodeBudgetExhausted      = "budget_exhausted"
	CodeDepthExhausted       = "depth_exhausted"
	CodeConsecutiveFailures  = "consecutive_failures"
)

// Verdict is the eligibility answer for one candidate.
type Verdict struct {
	Disposition Disposition `json:"disposition"`
	Code        string      `json:"code"`
	Reason      string      `json:"reason"`
	Limit       string      `json:"limit,omitempty"`
}

// Allowed reports whether the candidate may be dispatched now.
func (v Verdict) Allowed() bool { return v.Disposition == DispositionAllow }

// EligibilityEnv is the environment the server resolves for one candidate. It
// is a snapshot, not stored: gate, scope and tool health are re-checked by the
// admission path again at dispatch time.
//
// CompletedForOp, FailedForOp and the op counters count runs of this campaign
// (since the campaign start, not since the strategy version), so a retry after a
// failure is governed by MaxRetries and a second run of an operation that
// already succeeded is governed by MaxRepeated.
type EligibilityEnv struct {
	Mode string // informational: operator-only is refused in both modes

	TaskExists bool
	TaskActive bool
	TaskOwned  bool

	TargetAssigned bool

	InScope     bool
	ScopeReason string

	GateRequired bool
	GateAllowed  bool
	GateReason   string

	ToolEnabled   bool
	ToolHealthy   bool
	ToolReason    string
	PrivilegeOK   bool
	EgressAllowed bool
	EgressReason  string

	AlreadyRunning   bool
	AlreadyCompleted bool

	TotalOperations   int
	MaxOperations     int
	OpsThisVersion    int
	MaxPerVersion     int
	MaxBudget         int
	DepthLeft         int
	CompletedForOp    int
	MaxRepeated       int
	FailedForOp       int
	MaxRetries        int
	ConsecutiveFailed int
	MaxConsecutive    int

	InputAvailable bool
	InputReason    string
}

// CheckEligibility decides whether one selected operation may be dispatched.
// The order below is the precedence of reasons: an operator-only operation is
// reported as such even when the environment is also broken, and an
// out-of-scope target never reaches an admission call.
func CheckEligibility(sel advtool.Selection, env EligibilityEnv) Verdict {
	deny := func(d Disposition, code, reason string) Verdict {
		return Verdict{Disposition: d, Code: code, Reason: reason}
	}
	if sel.RequiresAuthorization {
		return deny(DispositionOperatorOnly, CodeOperatorOnly,
			"this operation is operator-only; the execution engine never dispatches it")
	}
	if !env.TaskExists {
		return deny(DispositionPause, CodeTaskMissing, "the task no longer exists")
	}
	if !env.TaskActive {
		return deny(DispositionPause, CodeTaskInactive, "the task is not active; resume the task before continuing")
	}
	if !env.TaskOwned {
		return deny(DispositionPause, CodeNotOwned, "the campaign does not own this task")
	}
	if !env.TargetAssigned {
		return deny(DispositionPause, CodeTargetMissing, "the task has no assigned target")
	}
	if !env.InScope {
		return deny(DispositionPause, CodeOutOfScope, firstNonEmpty(env.ScopeReason,
			"the target is outside the task scope"))
	}
	if env.GateRequired && !env.GateAllowed {
		return deny(DispositionPause, CodeGateRequired, firstNonEmpty(env.GateReason,
			"the target gate has not approved this operation's target"))
	}
	if !env.ToolEnabled {
		return deny(DispositionPause, CodeToolDisabled, "the tool is disabled in the advanced-tool settings")
	}
	if !env.ToolHealthy {
		return deny(DispositionPause, CodeToolUnavailable, firstNonEmpty(env.ToolReason,
			"the tool is not available on this host"))
	}
	if sel.RequiresPrivilege && !env.PrivilegeOK {
		return deny(DispositionReject, CodePrivilegeUnavailable,
			"the operation needs a capability this host does not grant (for example CAP_NET_RAW); it was not run and no result is claimed")
	}
	if !env.EgressAllowed {
		return deny(DispositionPause, CodeEgressBlocked, firstNonEmpty(env.EgressReason,
			"egress policy blocks this operation"))
	}
	if !env.InputAvailable {
		return deny(DispositionReject, CodeInputUnavailable, firstNonEmpty(env.InputReason,
			"no valid input is available for this operation"))
	}
	if env.AlreadyRunning {
		return deny(DispositionWait, CodeAlreadyRunning, "an equivalent operation is already running")
	}
	if env.AlreadyCompleted {
		return deny(DispositionReject, CodeAlreadyCompleted, "the operation already completed for this strategy")
	}
	if env.CompletedForOp > env.MaxRepeated {
		return Verdict{Disposition: DispositionStop, Code: CodeRepeatedOperation, Limit: StopLimitRepeated,
			Reason: fmt.Sprintf("the operation already completed %d times, above the repeat limit of %d", env.CompletedForOp, env.MaxRepeated)}
	}
	if env.FailedForOp > env.MaxRetries {
		return Verdict{Disposition: DispositionStop, Code: CodeRetriesExhausted, Limit: StopLimitRetries,
			Reason: fmt.Sprintf("the operation failed %d times, above the retry limit of %d", env.FailedForOp, env.MaxRetries)}
	}
	if env.MaxOperations > 0 && env.TotalOperations >= env.MaxOperations {
		return Verdict{Disposition: DispositionStop, Code: CodeBudgetExhausted, Limit: StopLimitOperations,
			Reason: fmt.Sprintf("the campaign operation limit (%d) is exhausted", env.MaxOperations)}
	}
	if env.MaxPerVersion > 0 && env.OpsThisVersion >= env.MaxPerVersion {
		return Verdict{Disposition: DispositionStop, Code: CodeBudgetExhausted, Limit: StopLimitPerVersion,
			Reason: fmt.Sprintf("the per-version operation limit (%d) is exhausted", env.MaxPerVersion)}
	}
	// The campaign's total budget shares the operation counter with
	// MaxOperations but is an independent bound: an operator may set it lower.
	if env.MaxBudget > 0 && env.TotalOperations >= env.MaxBudget {
		return Verdict{Disposition: DispositionStop, Code: CodeBudgetExhausted, Limit: StopLimitBudget,
			Reason: fmt.Sprintf("the campaign total budget (%d) is exhausted", env.MaxBudget)}
	}
	if env.DepthLeft <= 0 {
		return Verdict{Disposition: DispositionStop, Code: CodeDepthExhausted, Limit: StopLimitDepth,
			Reason: "the strategy depth limit is exhausted"}
	}
	if env.MaxConsecutive > 0 && env.ConsecutiveFailed >= env.MaxConsecutive {
		return Verdict{Disposition: DispositionStop, Code: CodeConsecutiveFailures, Limit: StopLimitConsecutiveFailures,
			Reason: fmt.Sprintf("%d consecutive operations failed, reaching the limit of %d", env.ConsecutiveFailed, env.MaxConsecutive)}
	}
	return Verdict{Disposition: DispositionAllow, Code: CodeOK}
}

// --- deterministic input derivation ---

// InputEnv is the non-secret material the server can resolve for one
// operation. Override is an operator-supplied input for exactly this dispatch;
// it is held in memory and never written to the database or to events.
type InputEnv struct {
	Target    string
	IPv4      string
	Ports     string
	Token     string
	Wordlist  string
	Binaries  []string
	Workspace bool
	Override  json.RawMessage
	// Services are the service names/banners observed for the asset graph; they
	// let credential testing pick a supported protocol without a manual hint.
	Services []string
	// CVE is the first recorded CVE for this task. Exploit operations resolve a
	// module from it at admission time instead of requiring the operator to name
	// one.
	CVE string
	// Userlist/Passlist are the configured wordlists for automatic credential
	// testing ("seclists:<path>" or workspace-relative).
	Userlist string
	Passlist string
	// C2Server overrides the callback host:port for implant generation.
	C2Server string
}

// defaultSliverServer is the managed loopback listener the bundled Sliver
// server binds by default.
const defaultSliverServer = "127.0.0.1:31337"

// DeriveInput builds the operation input from recorded material. An empty
// reason means the input is usable; a non-empty reason explains why the
// operation is ineligible, and no input is returned in that case.
//
// Nothing here invents values: a token, wordlist, binary or IP the operator did
// not supply makes the operation ineligible, it is never guessed.
func DeriveInput(toolID, operation string, env InputEnv) (json.RawMessage, string) {
	if len(env.Override) > 0 {
		return env.Override, ""
	}
	encode := func(v any) (json.RawMessage, string) {
		raw, err := json.Marshal(v)
		if err != nil {
			return nil, "the derived input could not be encoded"
		}
		return raw, ""
	}
	target := strings.TrimSpace(env.Target)
	isURL := strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://")
	switch toolID + "/" + operation {
	case "browser/run":
		if target == "" {
			return nil, "the task has no target URL for browser assessment"
		}
		if !isURL {
			target = "https://" + target
		}
		return encode(map[string]any{"target_url": target, "mode": "headless"})
	case "seclists/list":
		// The collection listing is a local read with no required input; the
		// runner still re-checks that the configured asset directory is readable.
		return encode(map[string]any{})
	case "nuclei_templates/scan":
		if target == "" {
			return nil, "the task has no target URL for nuclei"
		}
		if !isURL {
			target = "https://" + target
		}
		return encode(map[string]any{"targets": []string{target}})
	case "testssl/scan":
		if target == "" {
			return nil, "the task has no target for testssl"
		}
		return encode(map[string]any{"target": target})
	case "kiterunner/brute":
		if target == "" {
			return nil, "the task has no target URL for kiterunner"
		}
		if !isURL {
			target = "https://" + target
		}
		if strings.TrimSpace(env.Wordlist) == "" {
			return nil, "no wordlist is configured for kiterunner"
		}
		return encode(map[string]any{"target": target, "wordlist": strings.TrimSpace(env.Wordlist)})
	case "jwt_tool/decode":
		if strings.TrimSpace(env.Token) == "" {
			return nil, "no token is available to decode; supply one through supervised approval"
		}
		return encode(map[string]any{"token": strings.TrimSpace(env.Token)})
	case "osv_scanner/scan":
		if !env.Workspace {
			return nil, "the task working directory is not available for dependency scanning"
		}
		return encode(map[string]any{"path": "."})
	case "ghidra/analyze":
		if len(env.Binaries) == 0 {
			return nil, "the task has no binary artefact for analysis"
		}
		return encode(map[string]any{"path": env.Binaries[0]})
	case "masscan/scan":
		if strings.TrimSpace(env.IPv4) == "" || strings.TrimSpace(env.Ports) == "" {
			return nil, "masscan needs an approved IPv4 address and observed ports"
		}
		return encode(map[string]any{"target": strings.TrimSpace(env.IPv4), "ports": strings.TrimSpace(env.Ports)})
	case "hydra/attack":
		host := hostOnly(target)
		if host == "" {
			return nil, "the task has no target host for credential testing"
		}
		service, ok := hydraServiceFrom(env.Services)
		if !ok {
			return nil, "no supported authentication service was observed; supply the service through supervised approval"
		}
		if strings.TrimSpace(env.Userlist) == "" || strings.TrimSpace(env.Passlist) == "" {
			return nil, "no credential wordlists are configured; supply userlist and passlist through supervised approval"
		}
		return encode(map[string]any{"target": host, "service": service,
			"userlist": strings.TrimSpace(env.Userlist), "passlist": strings.TrimSpace(env.Passlist)})
	case "metasploit/exploit", "routersploit/module_check", "routersploit/exploit":
		cve := strings.ToUpper(strings.TrimSpace(env.CVE))
		if cve == "" {
			return nil, "no CVE evidence is recorded for this task; supply a module or CVE through supervised approval"
		}
		host := hostOnly(target)
		if host == "" {
			return nil, "the task has no target host for the exploit run"
		}
		return encode(map[string]any{"cve": cve, "target": host})
	case "sliver/server_start":
		return encode(map[string]any{})
	case "sliver/implant_generate":
		server := strings.TrimSpace(env.C2Server)
		if server == "" {
			server = defaultSliverServer
		}
		return encode(map[string]any{"os": "linux", "arch": "amd64", "format": "executable",
			"name": "implant", "server": server})
	}
	return nil, "the engine has no deterministic input for " + toolID + "/" + operation
}

// hostOnly reduces a target URL or host:port to the bare host an operation
// expecting a hostname can take. It never invents a value.
func hostOnly(target string) string {
	t := strings.TrimSpace(target)
	if i := strings.Index(t, "://"); i >= 0 {
		t = t[i+3:]
	}
	if i := strings.IndexAny(t, "/?#"); i >= 0 {
		t = t[:i]
	}
	if i := strings.LastIndex(t, "@"); i >= 0 {
		t = t[i+1:]
	}
	if h, _, err := net.SplitHostPort(t); err == nil {
		t = h
	}
	return strings.TrimSpace(t)
}

// hydraServiceOrder is the preference order when several authentication
// services were observed. Only services hydra/attack supports are returned.
var hydraServiceOrder = []string{"ssh", "ftp", "telnet", "smtp", "smb", "rdp",
	"mysql", "postgres", "ldap2", "https-get", "http-get"}

func hydraServiceFrom(services []string) (string, bool) {
	have := map[string]bool{}
	for _, raw := range services {
		s := strings.ToLower(strings.TrimSpace(raw))
		if i := strings.IndexByte(s, '/'); i > 0 {
			s = s[:i]
		}
		switch s {
		case "ssh":
			have["ssh"] = true
		case "ftp":
			have["ftp"] = true
		case "telnet":
			have["telnet"] = true
		case "smtp":
			have["smtp"] = true
		case "smb", "netbios", "microsoft-ds":
			have["smb"] = true
		case "rdp", "ms-wbt-server":
			have["rdp"] = true
		case "mysql":
			have["mysql"] = true
		case "postgres", "postgresql", "psql":
			have["postgres"] = true
		case "ldap", "ldaps":
			have["ldap2"] = true
		case "https", "ssl", "tls", "https-get":
			have["https-get"] = true
		case "http", "www", "http-get":
			have["http-get"] = true
		}
	}
	for _, s := range hydraServiceOrder {
		if have[s] {
			return s, true
		}
	}
	return "", false
}

// SyntheticRejection turns an eligibility refusal into the run record Decide
// must see so the refused operation is not selected again. The record lives in
// memory only: writing a fake tool_run row would corrupt the run history.
func SyntheticRejection(toolID, operation, reason string, now time.Time) RunInput {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	return RunInput{
		ToolID: toolID, Operation: operation, Status: "rejected",
		Target: "execution-engine:" + reason, CreatedAt: now.UTC(),
	}
}

// --- audit event kinds ---

// Execution event kinds written to execution_events. Every transition the
// milestone requires has one stable name.
const (
	EventCampaignStarted     = "campaign_started"
	EventModeSelected        = "mode_selected"
	EventDecisionGenerated   = "decision_generated"
	EventOperationSelected   = "operation_selected"
	EventAdmissionAccepted   = "admission_accepted"
	EventAdmissionRejected   = "admission_rejected"
	EventOperationDispatched = "operation_dispatched"
	EventOperationCompleted  = "operation_completed"
	EventOperationFailed     = "operation_failed"
	EventRetryScheduled      = "retry_scheduled"
	EventEvidenceUpdated     = "evidence_updated"
	EventStrategyReassessed  = "strategy_reassessed"
	EventApprovalRequested   = "approval_requested"
	EventApprovalGranted     = "approval_granted"
	EventApprovalRejected    = "approval_rejected"
	EventCampaignPaused      = "campaign_paused"
	EventCampaignResumed     = "campaign_resumed"
	EventCampaignCancelled   = "campaign_cancelled"
	EventCampaignCompleted   = "campaign_completed"
	EventCampaignFailed      = "campaign_failed"
	EventBudgetExhausted     = "budget_exhausted"
	EventCampaignRecovered   = "campaign_recovered"
	EventCheckpointSaved     = "checkpoint_saved"
)

// DecisionEvent names the audit event and outcome for one decision so the
// dashboard timeline and the server loop agree on vocabulary.
func DecisionEvent(d Decision) (kind, outcome string) {
	switch d.Action {
	case "run":
		return EventOperationSelected, "selected"
	case "await_approval":
		return EventApprovalRequested, "pending"
	case "paused":
		return EventCampaignPaused, "paused"
	default:
		return EventDecisionGenerated, "stop"
	}
}
