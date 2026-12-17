package strategy

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/advtool"
)

func testSelection(tool, operation string) advtool.Selection {
	return advtool.Selection{ToolID: tool, Operation: operation}
}

func healthyEnv() EligibilityEnv {
	return EligibilityEnv{
		Mode: ModeAutonomous, TaskExists: true, TaskActive: true, TaskOwned: true,
		TargetAssigned: true, InScope: true, GateRequired: true, GateAllowed: true,
		ToolEnabled: true, ToolHealthy: true, PrivilegeOK: true, EgressAllowed: true,
		MaxOperations: 10, MaxPerVersion: 5, DepthLeft: 8, MaxRepeated: 0,
		MaxConsecutive: 2, InputAvailable: true,
	}
}

func TestExecStateMachine(t *testing.T) {
	cases := []struct{ from, event, want string }{
		{ExecCreated, ExecEventStart, ExecRunning},
		{ExecPaused, ExecEventResume, ExecReady},
		{ExecReady, ExecEventStart, ExecRunning},
		{ExecRunning, ExecEventPause, ExecPaused},
		{ExecWaitingApproval, ExecEventApprove, ExecReady},
		{ExecWaitingApproval, ExecEventRejectApproval, ExecRunning},
		{ExecRunning, ExecEventStopRequest, ExecStopping},
		{ExecStopping, ExecEventStopped, ExecCancelled},
		{ExecRunning, ExecEventBudget, ExecBudgetExhausted},
		{ExecRunning, ExecEventComplete, ExecCompleted},
		{ExecRunning, ExecEventFail, ExecFailed},
		{ExecRunning, ExecEventCancel, ExecCancelled},
		{ExecCreated, ExecEventRecoverCreated, ExecFailed},
		{ExecRunning, ExecEventRecoverActive, ExecPaused},
		{ExecStopping, ExecEventRecoverActive, ExecPaused},
	}
	for _, c := range cases {
		got, err := NextExecState(c.from, c.event)
		if err != nil || got != c.want {
			t.Errorf("%s + %s = %q, %v; want %q", c.from, c.event, got, err, c.want)
		}
	}
	// Illegal moves are rejected, never silently coerced.
	for _, bad := range [][2]string{
		{ExecCompleted, ExecEventStart},
		{ExecCancelled, ExecEventResume},
		{ExecPaused, ExecEventApprove},
		{ExecCreated, ExecEventStopped},
		{ExecCreated, "teleport"},
		{"bogus", ExecEventStart},
	} {
		if next, err := NextExecState(bad[0], bad[1]); err == nil {
			t.Errorf("%s + %s accepted as %q", bad[0], bad[1], next)
		}
	}
	if !ValidExecTransition(ExecRunning, ExecPaused) || ValidExecTransition(ExecCompleted, ExecRunning) {
		t.Error("ValidExecTransition disagrees with the table")
	}
	if !ExecStateTerminal(ExecBudgetExhausted) || ExecStateTerminal(ExecPaused) {
		t.Error("terminal classification is wrong")
	}
}

func TestExecutionLimitsDefaultsAndValidation(t *testing.T) {
	l := DefaultExecutionLimits()
	if err := ValidateExecutionLimits(l); err != nil {
		t.Fatalf("defaults must validate: %v", err)
	}
	if l.MaxOperations != 50 || l.MaxParallel != 4 || l.MaxRepeatedOperations != 5 {
		t.Fatalf("unexpected defaults: %+v", l)
	}
	bad := l
	bad.MaxOperations = 0
	if err := ValidateExecutionLimits(bad); err == nil {
		t.Fatal("zero max_operations accepted")
	}
	bad = l
	bad.MaxParallel = 5
	if err := ValidateExecutionLimits(bad); err == nil {
		t.Fatal("max_parallel above range accepted")
	}
	bad = l
	bad.MaxRetries = 9
	if err := ValidateExecutionLimits(bad); err == nil {
		t.Fatal("max_retries above range accepted")
	}
	bad = l
	bad.OperationTimeoutSeconds = -1
	if err := ValidateExecutionLimits(bad); err == nil {
		t.Fatal("negative timeout accepted")
	}
	// The limits struct and the persisted JSONB column agree on names.
	raw, _ := json.Marshal(l)
	for _, key := range []string{"max_operations", "max_operations_per_version", "max_parallel",
		"max_depth", "max_duration_minutes", "operation_timeout_seconds", "max_retries",
		"max_consecutive_failures", "max_repeated_operations", "max_budget"} {
		if !strings.Contains(string(raw), `"`+key+`"`) {
			t.Errorf("limits JSON is missing %q: %s", key, raw)
		}
	}
}

func TestCheckEligibilityPrecedenceAndPolicy(t *testing.T) {
	hydra := testSelection("hydra", "attack")
	hydra.RequiresAuthorization = true
	if v := CheckEligibility(hydra, healthyEnv()); v.Disposition != DispositionOperatorOnly || v.Code != CodeOperatorOnly {
		t.Fatalf("hydra verdict=%+v; it must never be campaign-dispatchable", v)
	}

	masscan := testSelection("masscan", "scan")
	masscan.RequiresPrivilege = true
	env := healthyEnv()
	env.PrivilegeOK = false
	if v := CheckEligibility(masscan, env); v.Disposition != DispositionReject || v.Code != CodePrivilegeUnavailable {
		t.Fatalf("masscan without privilege verdict=%+v", v)
	}
	if strings.Contains(strings.ToLower(vString(CheckEligibility(masscan, env))), "success") {
		t.Fatal("a privilege refusal must not claim success")
	}
	env.PrivilegeOK = true
	if v := CheckEligibility(masscan, env); !v.Allowed() {
		t.Fatalf("masscan with privilege verdict=%+v", v)
	}

	// Scope and gate block before budget, so a rejected target never reaches
	// admission with a misleading budget reason.
	env = healthyEnv()
	env.InScope = false
	env.TotalOperations = 99
	if v := CheckEligibility(testSelection("nuclei_templates", "scan"), env); v.Code != CodeOutOfScope {
		t.Fatalf("out-of-scope verdict=%+v", v)
	}
	env = healthyEnv()
	env.GateAllowed = false
	env.GateReason = "target is not approved"
	if v := CheckEligibility(testSelection("nuclei_templates", "scan"), env); v.Disposition != DispositionPause || v.Code != CodeGateRequired {
		t.Fatalf("gate verdict=%+v", v)
	}

	sel := testSelection("nuclei_templates", "scan")
	stopCases := []struct {
		mutate func(*EligibilityEnv)
		limit  string
	}{
		{func(e *EligibilityEnv) { e.TotalOperations = 10 }, StopLimitOperations},
		{func(e *EligibilityEnv) { e.OpsThisVersion = 5 }, StopLimitPerVersion},
		{func(e *EligibilityEnv) { e.DepthLeft = 0 }, StopLimitDepth},
		{func(e *EligibilityEnv) { e.ConsecutiveFailed = 2 }, StopLimitConsecutiveFailures},
		{func(e *EligibilityEnv) { e.CompletedForOp = 1 }, StopLimitRepeated},
		{func(e *EligibilityEnv) { e.FailedForOp = 2 }, StopLimitRetries},
	}
	for i, c := range stopCases {
		env := healthyEnv()
		c.mutate(&env)
		v := CheckEligibility(sel, env)
		if v.Disposition != DispositionStop || v.Limit != c.limit {
			t.Errorf("stop case %d verdict=%+v, want limit %s", i, v, c.limit)
		}
	}

	env = healthyEnv()
	env.AlreadyCompleted = true
	if v := CheckEligibility(sel, env); v.Disposition != DispositionReject || v.Code != CodeAlreadyCompleted {
		t.Fatalf("completed verdict=%+v", v)
	}
	env = healthyEnv()
	env.ToolEnabled = false
	if v := CheckEligibility(sel, env); v.Disposition != DispositionPause || v.Code != CodeToolDisabled {
		t.Fatalf("disabled tool verdict=%+v", v)
	}
	env = healthyEnv()
	env.InputAvailable = false
	if v := CheckEligibility(sel, env); v.Disposition != DispositionReject || v.Code != CodeInputUnavailable {
		t.Fatalf("missing input verdict=%+v", v)
	}
}

func vString(v Verdict) string { return string(v.Disposition) + ":" + v.Code + ":" + v.Reason }

func TestDeriveInputIsDeterministicAndHonest(t *testing.T) {
	raw, why := DeriveInput("nuclei_templates", "scan", InputEnv{Target: "example.test"})
	if why != "" {
		t.Fatal(why)
	}
	var got struct{ Targets []string }
	if err := json.Unmarshal(raw, &got); err != nil || len(got.Targets) != 1 || got.Targets[0] != "https://example.test" {
		t.Fatalf("nuclei input=%s err=%v", raw, err)
	}

	if _, why := DeriveInput("jwt_tool", "decode", InputEnv{}); why == "" {
		t.Fatal("jwt decode without a token must be ineligible")
	}
	if raw, why := DeriveInput("jwt_tool", "decode", InputEnv{Token: "a.b.c"}); why != "" || !strings.Contains(string(raw), `"a.b.c"`) {
		t.Fatalf("jwt input=%s why=%q", raw, why)
	}

	if _, why := DeriveInput("masscan", "scan", InputEnv{Target: "example.test"}); why == "" {
		t.Fatal("masscan without an IPv4 address must be ineligible")
	}
	if raw, why := DeriveInput("masscan", "scan", InputEnv{IPv4: "10.0.0.5", Ports: "80,443"}); why != "" || !strings.Contains(string(raw), "10.0.0.5") {
		t.Fatalf("masscan input=%s why=%q", raw, why)
	}

	override := json.RawMessage(`{"token":"x.y.z"}`)
	raw, why = DeriveInput("jwt_tool", "decode", InputEnv{Override: override})
	if why != "" || string(raw) != string(override) {
		t.Fatalf("override input=%s why=%q", raw, why)
	}

	if _, why := DeriveInput("sliver", "version", InputEnv{}); why == "" {
		t.Fatal("an unknown derivation must report a reason")
	}
	if _, why := DeriveInput("osv_scanner", "scan", InputEnv{}); why == "" {
		t.Fatal("osv without a workspace must be ineligible")
	}
}

func TestSyntheticRejectionStopsReselection(t *testing.T) {
	now := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	s := Strategy{
		Version: 1, Status: StatusActive, CreatedAt: now.Add(-time.Minute),
		Constraints: Constraints{Budget: 5, MaxDepth: 8, MaxRetries: 1, TimeLimitMinutes: 60},
		Plan: advtool.ChainPlan{Selected: []advtool.Selection{
			testSelection("masscan", "scan"), testSelection("jwt_tool", "decode"),
		}},
	}
	first := Decide(s, nil, now)
	if first.Action != "run" || first.ToolID != "masscan" {
		t.Fatalf("first decision=%+v", first)
	}
	runs := []RunInput{SyntheticRejection("masscan", "scan", "privilege unavailable", now)}
	second := Decide(s, runs, now)
	if second.Action != "run" || second.ToolID != "jwt_tool" {
		t.Fatalf("second decision=%+v; the rejected op must not be selected again", second)
	}
	// The synthetic record is in memory only: nothing about it is executed.
	if len(runs) != 1 || runs[0].Status != "rejected" || runs[0].ID != 0 {
		t.Fatalf("synthetic rejection=%+v", runs[0])
	}
}

func TestDecisionStopLimitAndDuration(t *testing.T) {
	cases := []struct {
		reason string
		want   string
	}{
		{"The 60-minute time limit for this strategy version was reached.", StopLimitDuration},
		{"The depth limit (8 executions) for this strategy version was reached.", StopLimitDepth},
		{"The operation budget (5) for this strategy version is exhausted.", StopLimitPerVersion},
		{"Every selected operation has run; no further operation is justified by the current evidence.", ""},
		{"", ""},
	}
	for _, c := range cases {
		if got := DecisionStopLimit(Decision{StopReason: c.reason}); got != c.want {
			t.Errorf("DecisionStopLimit(%q)=%q, want %q", c.reason, got, c.want)
		}
	}

	start := time.Date(2026, 11, 21, 10, 0, 0, 0, time.UTC)
	if DurationExceeded(nil, start, 60) {
		t.Error("a campaign without started_at cannot exceed its duration")
	}
	if DurationExceeded(&start, start.Add(59*time.Minute), 60) {
		t.Error("under the limit reported as exceeded")
	}
	if !DurationExceeded(&start, start.Add(61*time.Minute), 60) {
		t.Error("over the limit not reported")
	}
	if DurationExceeded(&start, start.Add(1000*time.Hour), 0) {
		t.Error("zero minutes must disable the wall-clock limit")
	}
}

func TestDecisionEventVocabulary(t *testing.T) {
	cases := []struct{ action, kind, outcome string }{
		{"run", EventOperationSelected, "selected"},
		{"await_approval", EventApprovalRequested, "pending"},
		{"paused", EventCampaignPaused, "paused"},
		{"stop", EventDecisionGenerated, "stop"},
	}
	for _, c := range cases {
		kind, outcome := DecisionEvent(Decision{Action: c.action})
		if kind != c.kind || outcome != c.outcome {
			t.Errorf("DecisionEvent(%s)=(%s,%s), want (%s,%s)", c.action, kind, outcome, c.kind, c.outcome)
		}
	}
}

func TestDeriveInputAutonomousAdvanced(t *testing.T) {
	env := InputEnv{
		Target: "https://app.example:8443/login", Workspace: true,
		Services: []string{"ssh", "https"},
		Userlist: "seclists:Usernames/top-usernames-shortlist.txt",
		Passlist: "seclists:Passwords/Common-Credentials/10-million-password-list-top-100.txt",
		CVE:      "cve-2021-44228",
	}
	raw, why := DeriveInput("hydra", "attack", env)
	if why != "" {
		t.Fatal(why)
	}
	var hydraInput struct{ Target, Service, Userlist, Passlist string }
	if err := json.Unmarshal(raw, &hydraInput); err != nil {
		t.Fatal(err)
	}
	if hydraInput.Target != "app.example" || hydraInput.Service != "ssh" ||
		hydraInput.Userlist == "" || hydraInput.Passlist == "" {
		t.Fatalf("hydra input=%s", raw)
	}
	if _, why := DeriveInput("hydra", "attack", InputEnv{Target: "x.example", Services: []string{"ssh"}}); why == "" {
		t.Fatal("hydra without wordlists must be ineligible, never guessed")
	}
	if _, why := DeriveInput("hydra", "attack", InputEnv{Target: "x.example",
		Userlist: "u", Passlist: "p"}); why == "" {
		t.Fatal("hydra without an observed auth service must be ineligible")
	}

	for _, tc := range []struct{ tool, op, prefix string }{
		{"metasploit", "exploit", "exploit/"}, {"routersploit", "module_check", "exploits/"},
		{"routersploit", "exploit", "exploits/"},
	} {
		raw, why := DeriveInput(tc.tool, tc.op, env)
		if why != "" {
			t.Fatalf("%s/%s: %s", tc.tool, tc.op, why)
		}
		var in struct{ CVE, Target string }
		if err := json.Unmarshal(raw, &in); err != nil {
			t.Fatal(err)
		}
		if in.CVE != "CVE-2021-44228" || in.Target != "app.example" {
			t.Fatalf("%s/%s input=%s", tc.tool, tc.op, raw)
		}
		if _, why := DeriveInput(tc.tool, tc.op, InputEnv{Target: "x.example"}); why == "" {
			t.Fatalf("%s/%s without a CVE must be ineligible", tc.tool, tc.op)
		}
	}

	raw, why = DeriveInput("sliver", "server_start", InputEnv{})
	if why != "" || string(raw) != "{}" {
		t.Fatalf("server_start input=%s why=%q", raw, why)
	}
	raw, why = DeriveInput("sliver", "implant_generate", InputEnv{})
	if why != "" {
		t.Fatal(why)
	}
	var imp struct{ OS, Arch, Format, Server, Name string }
	if err := json.Unmarshal(raw, &imp); err != nil {
		t.Fatal(err)
	}
	if imp.OS != "linux" || imp.Server != defaultSliverServer || imp.Name == "" {
		t.Fatalf("implant input=%s", raw)
	}
}
