package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// isolateRuntimeEnv clears every known DEVNOX_* variable and points config
// resolution at an empty file, so a developer's real configuration cannot leak
// into a test result.
func isolateRuntimeEnv(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte("{}"), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	t.Setenv("ARTEX_CONFIG", path)
	var names []string
	for name := range runtimeBoolKeys {
		names = append(names, name)
	}
	for name := range runtimeIntKeys {
		names = append(names, name)
	}
	for name := range toolEnvKeys {
		names = append(names, name)
	}
	names = append(names, "DEVNOX_VERIFICATION_LEVEL")
	for _, name := range names {
		name := name
		if v, ok := os.LookupEnv(name); ok {
			t.Cleanup(func() { os.Setenv(name, v) })
		}
		if err := os.Unsetenv(name); err != nil {
			t.Fatalf("unset %s: %v", name, err)
		}
	}
}

func writeRuntimeConfig(t *testing.T, body string) {
	t.Helper()
	path := os.Getenv("ARTEX_CONFIG")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
}

func hasIssue(issues []Issue, substr string) bool {
	for _, i := range issues {
		if strings.Contains(i.Message, substr) || strings.Contains(i.Source, substr) || strings.Contains(i.Key, substr) {
			return true
		}
	}
	return false
}

func TestDefaultRuntime(t *testing.T) {
	isolateRuntimeEnv(t)
	report := LoadRuntime()
	rt := report.Effective
	if !rt.AutonomousPlanning || !rt.AutonomousExecution || !rt.AdaptiveChaining || !rt.ToolExecution ||
		!rt.IntrusiveVerification || !rt.IsolatedProof || !rt.RemediationRetest || !rt.DetectionValidation {
		t.Fatalf("defaults must enable every implemented feature, got %+v", rt)
	}
	if rt.CampaignBudget != 50 || rt.ExecutionDepth != 30 {
		t.Fatalf("default bounds: budget=%d depth=%d, want 50/30", rt.CampaignBudget, rt.ExecutionDepth)
	}
	if rt.VerificationLevel != "intrusive" {
		t.Fatalf("default verification level = %q, want intrusive", rt.VerificationLevel)
	}
	if report.Sources["tool_execution"] != "default" {
		t.Fatalf("tool_execution source = %q, want default", report.Sources["tool_execution"])
	}
	if len(report.Mandatory) == 0 {
		t.Fatal("mandatory controls must be reported")
	}
}

func TestRuntimeFileOverrides(t *testing.T) {
	isolateRuntimeEnv(t)
	writeRuntimeConfig(t, `{"runtime":{
		"tool_execution":"false",
		"campaign_budget":"12",
		"verification_level":"isolated",
		"tool.hydra":"false",
		"typo_setting":"1"
	}}`)
	report := LoadRuntime()
	rt := report.Effective
	if rt.ToolExecution {
		t.Fatal("config.json tool_execution=false was not applied")
	}
	if rt.CampaignBudget != 12 {
		t.Fatalf("campaign_budget = %d, want 12", rt.CampaignBudget)
	}
	if rt.VerificationLevel != "isolated" {
		t.Fatalf("verification_level = %q, want isolated", rt.VerificationLevel)
	}
	if rt.ToolEnabled("hydra", true) {
		t.Fatal("tool.hydra=false must override a stored enabled setting")
	}
	if report.Sources["tool_execution"] != "config.json" {
		t.Fatalf("tool_execution source = %q, want config.json", report.Sources["tool_execution"])
	}
	if !hasIssue(report.Issues, "typo_setting") {
		t.Fatalf("unknown runtime key must be reported, issues=%+v", report.Issues)
	}
}

func TestRuntimeEnvOverridesFile(t *testing.T) {
	isolateRuntimeEnv(t)
	writeRuntimeConfig(t, `{"runtime":{"tool_execution":"false","tool_timeout_seconds":"30"}}`)
	t.Setenv("DEVNOX_TOOL_EXECUTION", "true")
	t.Setenv("DEVNOX_TOOL_TIMEOUT_SECONDS", "120")
	report := LoadRuntime()
	if !report.Effective.ToolExecution {
		t.Fatal("environment must win over config.json")
	}
	if report.Effective.ToolTimeoutSec != 120 {
		t.Fatalf("tool_timeout_seconds = %d, want 120", report.Effective.ToolTimeoutSec)
	}
	if report.Sources["tool_execution"] != "env DEVNOX_TOOL_EXECUTION" {
		t.Fatalf("source = %q", report.Sources["tool_execution"])
	}
}

func TestRuntimeInvalidValuesKeepPrevious(t *testing.T) {
	isolateRuntimeEnv(t)
	writeRuntimeConfig(t, `{"runtime":{"campaign_budget":"9"}}`)
	t.Setenv("DEVNOX_CAMPAIGN_BUDGET", "999")
	t.Setenv("DEVNOX_TOOL_EXECUTION", "not-a-bool")
	t.Setenv("DEVNOX_VERIFICATION_LEVEL", "paranoid")
	report := LoadRuntime()
	if report.Effective.CampaignBudget != 9 {
		t.Fatalf("out-of-range budget must keep the previous value 9, got %d", report.Effective.CampaignBudget)
	}
	if !report.Effective.ToolExecution {
		t.Fatal("unparseable boolean must keep the previous value (true)")
	}
	if report.Effective.VerificationLevel != "intrusive" {
		t.Fatalf("unknown level must keep the previous value, got %q", report.Effective.VerificationLevel)
	}
	for _, want := range []string{"campaign_budget", "tool_execution", "verification_level"} {
		if !hasIssue(report.Issues, want) {
			t.Fatalf("missing issue for %s, issues=%+v", want, report.Issues)
		}
	}
}

func TestRuntimeUnknownVariableReported(t *testing.T) {
	isolateRuntimeEnv(t)
	t.Setenv("DEVNOX_TOOL_EXEUCTION", "false")
	report := LoadRuntime()
	if !hasIssue(report.Issues, "DEVNOX_TOOL_EXEUCTION") {
		t.Fatalf("unknown variable must be reported, issues=%+v", report.Issues)
	}
}

func TestRuntimeToolOverrides(t *testing.T) {
	isolateRuntimeEnv(t)
	t.Setenv("DEVNOX_HYDRA_ENABLED", "false")
	report := LoadRuntime()
	if report.Effective.ToolEnabled("hydra", true) {
		t.Fatal("DEVNOX_HYDRA_ENABLED=false must disable hydra")
	}
	if !report.Effective.ToolEnabled("masscan", true) {
		t.Fatal("an override for one tool must not affect another")
	}
	if report.Effective.ToolEnabled("masscan", false) {
		t.Fatal("a tool without an override must keep its stored disabled setting")
	}
	if report.Sources["tool:hydra"] != "env DEVNOX_HYDRA_ENABLED" {
		t.Fatalf("source = %q", report.Sources["tool:hydra"])
	}
}

func TestVerificationAllows(t *testing.T) {
	rt := DefaultRuntime()
	if !rt.VerificationAllows("fixture") || !rt.VerificationAllows("isolated") || !rt.VerificationAllows("intrusive") {
		t.Fatal("intrusive level must allow every strength")
	}
	rt.VerificationLevel = "isolated"
	if !rt.VerificationAllows("isolated") || rt.VerificationAllows("intrusive") {
		t.Fatal("isolated level must allow isolated but not intrusive")
	}
	rt.VerificationLevel = "fixture"
	if !rt.VerificationAllows("fixture") || rt.VerificationAllows("isolated") {
		t.Fatal("fixture level must allow only fixture")
	}
	rt.VerificationLevel = "unknown"
	if rt.VerificationAllows("fixture") {
		t.Fatal("an unknown level must not silently allow anything")
	}
}
