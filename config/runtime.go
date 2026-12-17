package config

import (
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
)

// Runtime is the operator-facing runtime configuration introduced by the
// DEVNOX configuration layer. Values come from, in increasing precedence:
// built-in defaults, config.json's "runtime" object, and DEVNOX_* environment
// variables. None of these settings can relax target authorization, target
// scope, egress, credential protection or audit: those controls are mandatory
// and have no configuration switch.
type Runtime struct {
	// Feature switches.
	AutonomousPlanning    bool `json:"autonomous_planning"`
	AutonomousExecution   bool `json:"autonomous_execution"`
	AdaptiveChaining      bool `json:"adaptive_chaining"`
	ToolExecution         bool `json:"tool_execution"`
	IntrusiveVerification bool `json:"intrusive_verification"`
	IsolatedProof         bool `json:"isolated_proof"`
	RemediationRetest     bool `json:"remediation_retest"`
	DetectionValidation   bool `json:"detection_validation"`

	// Per-tool enable overrides. A tool absent from the map keeps its stored
	// dashboard setting; a present entry wins.
	ToolOverrides map[string]bool `json:"tool_overrides"`

	// Bounds.
	CampaignBudget    int    `json:"campaign_budget"`
	ExecutionDepth    int    `json:"execution_depth"`
	ToolTimeoutSec    int    `json:"tool_timeout_seconds"`
	ToolConcurrency   int    `json:"tool_concurrency"`
	ToolRetries       int    `json:"tool_retries"`
	ToolRateLimitMS   int    `json:"tool_rate_limit_ms"`
	VerificationLevel string `json:"verification_level"`
}

// Issue is one configuration problem discovered at startup or on read.
type Issue struct {
	Source  string `json:"source"`  // "env DEVNOX_X" or "config.json"
	Key     string `json:"key"`     // setting name
	Message string `json:"message"` // readable explanation
}

// RuntimeReport is the effective configuration plus provenance and problems.
type RuntimeReport struct {
	Effective Runtime           `json:"effective"`
	Sources   map[string]string `json:"sources"`
	Issues    []Issue           `json:"issues"`
	Mandatory []string          `json:"mandatory_controls"`
}

// DefaultRuntime returns the built-in defaults: every implemented feature is
// available, authorization is still required per operation.
func DefaultRuntime() Runtime {
	return Runtime{
		AutonomousPlanning:    true,
		AutonomousExecution:   true,
		AdaptiveChaining:      true,
		ToolExecution:         true,
		IntrusiveVerification: true,
		IsolatedProof:         true,
		RemediationRetest:     true,
		DetectionValidation:   true,
		ToolOverrides:         map[string]bool{},
		CampaignBudget:        50,
		ExecutionDepth:        30,
		ToolTimeoutSec:        0,
		ToolConcurrency:       0,
		ToolRetries:           0,
		ToolRateLimitMS:       0,
		VerificationLevel:     "intrusive",
	}
}

// toolEnvKeys maps DEVNOX_<TOOL>_ENABLED to the registry id.
var toolEnvKeys = map[string]string{
	"DEVNOX_HYDRA_ENABLED":        "hydra",
	"DEVNOX_MASSCAN_ENABLED":      "masscan",
	"DEVNOX_METASPLOIT_ENABLED":   "metasploit",
	"DEVNOX_SLIVER_ENABLED":       "sliver",
	"DEVNOX_EMPIRE_ENABLED":       "empire",
	"DEVNOX_STARKILLER_ENABLED":   "starkiller",
	"DEVNOX_ROUTERSPLOIT_ENABLED": "routersploit",
}

// runtimeBoolKeys maps DEVNOX_* boolean switches to their effective field.
var runtimeBoolKeys = map[string]string{
	"DEVNOX_AUTONOMOUS_PLANNING":    "autonomous_planning",
	"DEVNOX_AUTONOMOUS_EXECUTION":   "autonomous_execution",
	"DEVNOX_ADAPTIVE_CHAINING":      "adaptive_chaining",
	"DEVNOX_TOOL_EXECUTION":         "tool_execution",
	"DEVNOX_INTRUSIVE_VERIFICATION": "intrusive_verification",
	"DEVNOX_ISOLATED_PROOF":         "isolated_proof",
	"DEVNOX_REMEDIATION_RETEST":     "remediation_retest",
	"DEVNOX_DETECTION_VALIDATION":   "detection_validation",
}

// runtimeIntKeys maps DEVNOX_* integer settings to their field and range.
var runtimeIntKeys = map[string]struct {
	Key string
	Min int
	Max int
}{
	"DEVNOX_CAMPAIGN_BUDGET":      {"campaign_budget", 1, 50},
	"DEVNOX_EXECUTION_DEPTH":      {"execution_depth", 1, 30},
	"DEVNOX_TOOL_TIMEOUT_SECONDS": {"tool_timeout_seconds", 0, 3600},
	"DEVNOX_TOOL_CONCURRENCY":     {"tool_concurrency", 0, 16},
	"DEVNOX_TOOL_RETRIES":         {"tool_retries", 0, 5},
	"DEVNOX_TOOL_RATE_LIMIT_MS":   {"tool_rate_limit_ms", 0, 60000},
}

// verificationLevels is the ordered strength of verification.
var verificationLevels = map[string]int{"fixture": 1, "isolated": 2, "intrusive": 3}

// MandatoryControls lists the security controls that configuration cannot turn
// off. They are reported in the effective-configuration view so the boundary is
// visible, not merely asserted in documentation.
func MandatoryControls() []string {
	return []string{
		"target ownership/scope approval (Target Gate) is always enforced",
		"network egress policy and redirect validation are always enforced",
		"explicit operator authorization is required for authorization-gated operations",
		"credentials are sealed at rest and never returned by the API or written to logs",
		"advanced-tool audit records and run history are always written",
	}
}

// LoadRuntime resolves the effective runtime configuration, validates it and
// records where each value came from. Invalid values are reported as issues and
// fall back to the previous value; they never silently take effect.
func LoadRuntime() RuntimeReport {
	rt := DefaultRuntime()
	sources := map[string]string{}
	for k := range runtimeBoolKeys {
		sources[runtimeBoolKeys[k]] = "default"
	}
	for _, v := range runtimeIntKeys {
		sources[v.Key] = "default"
	}
	sources["verification_level"] = "default"
	for _, tool := range toolEnvKeys {
		sources["tool:"+tool] = "default"
	}

	var issues []Issue
	if c, err := Load(); err == nil && c.Runtime != nil {
		applyRuntimeFile(&rt, c.Runtime, sources, &issues)
	} else if err != nil {
		issues = append(issues, Issue{Source: "config.json", Message: err.Error()})
	}

	for env, field := range runtimeBoolKeys {
		raw, ok := os.LookupEnv(env)
		if !ok {
			continue
		}
		v, err := strconv.ParseBool(strings.TrimSpace(raw))
		if err != nil {
			issues = append(issues, Issue{Source: "env " + env, Key: field,
				Message: fmt.Sprintf("%q is not a boolean; keeping the previous value", raw)})
			continue
		}
		setBool(&rt, field, v)
		sources[field] = "env " + env
	}
	for env, spec := range runtimeIntKeys {
		raw, ok := os.LookupEnv(env)
		if !ok {
			continue
		}
		n, err := strconv.Atoi(strings.TrimSpace(raw))
		if err != nil || n < spec.Min || n > spec.Max {
			issues = append(issues, Issue{Source: "env " + env, Key: spec.Key,
				Message: fmt.Sprintf("%q must be an integer between %d and %d; keeping the previous value", raw, spec.Min, spec.Max)})
			continue
		}
		setInt(&rt, spec.Key, n)
		sources[spec.Key] = "env " + env
	}
	if raw, ok := os.LookupEnv("DEVNOX_VERIFICATION_LEVEL"); ok {
		v := strings.ToLower(strings.TrimSpace(raw))
		if _, known := verificationLevels[v]; !known {
			issues = append(issues, Issue{Source: "env DEVNOX_VERIFICATION_LEVEL", Key: "verification_level",
				Message: fmt.Sprintf("%q must be one of fixture, isolated, intrusive; keeping %q", raw, rt.VerificationLevel)})
		} else {
			rt.VerificationLevel = v
			sources["verification_level"] = "env DEVNOX_VERIFICATION_LEVEL"
		}
	}
	for env, tool := range toolEnvKeys {
		raw, ok := os.LookupEnv(env)
		if !ok {
			continue
		}
		v, err := strconv.ParseBool(strings.TrimSpace(raw))
		if err != nil {
			issues = append(issues, Issue{Source: "env " + env, Key: "tool:" + tool,
				Message: fmt.Sprintf("%q is not a boolean; keeping the stored dashboard setting", raw)})
			continue
		}
		rt.ToolOverrides[tool] = v
		sources["tool:"+tool] = "env " + env
	}

	// Unknown DEVNOX_ variables are almost always typos; report them instead of
	// letting an operator believe a setting is active.
	known := map[string]bool{"DEVNOX_VERIFICATION_LEVEL": true}
	for k := range runtimeBoolKeys {
		known[k] = true
	}
	for k := range runtimeIntKeys {
		known[k] = true
	}
	for k := range toolEnvKeys {
		known[k] = true
	}
	var unknown []string
	for _, kv := range os.Environ() {
		name := kv
		if i := strings.IndexByte(kv, '='); i >= 0 {
			name = kv[:i]
		}
		if strings.HasPrefix(name, "DEVNOX_") && !known[name] {
			unknown = append(unknown, name)
		}
	}
	sort.Strings(unknown)
	for _, name := range unknown {
		issues = append(issues, Issue{Source: "env " + name,
			Message: "unknown DEVNOX configuration variable; it is ignored (check the spelling)"})
	}

	return RuntimeReport{
		Effective: rt, Sources: sources, Issues: issues,
		Mandatory: MandatoryControls(),
	}
}

// VerificationAllows reports whether the configured verification level permits
// a verification of the given strength ("fixture", "isolated", "intrusive").
func (r Runtime) VerificationAllows(level string) bool {
	want, ok := verificationLevels[strings.ToLower(strings.TrimSpace(level))]
	if !ok {
		return false
	}
	return verificationLevels[r.VerificationLevel] >= want
}

// ToolEnabled reports the effective enablement decision for a tool given its
// stored dashboard setting.
func (r Runtime) ToolEnabled(toolID string, stored bool) bool {
	if v, ok := r.ToolOverrides[toolID]; ok {
		return v
	}
	return stored
}

func applyRuntimeFile(rt *Runtime, file map[string]string, sources map[string]string, issues *[]Issue) {
	for key, raw := range file {
		switch key {
		case "autonomous_planning", "autonomous_execution", "adaptive_chaining", "tool_execution",
			"intrusive_verification", "isolated_proof", "remediation_retest", "detection_validation":
			v, err := strconv.ParseBool(strings.TrimSpace(raw))
			if err != nil {
				*issues = append(*issues, Issue{Source: "config.json runtime." + key,
					Message: fmt.Sprintf("%q is not a boolean; keeping the default", raw)})
				continue
			}
			setBool(rt, key, v)
			sources[key] = "config.json"
		case "campaign_budget", "execution_depth", "tool_timeout_seconds", "tool_concurrency",
			"tool_retries", "tool_rate_limit_ms":
			n, err := strconv.Atoi(strings.TrimSpace(raw))
			if err != nil || n < 0 {
				*issues = append(*issues, Issue{Source: "config.json runtime." + key,
					Message: fmt.Sprintf("%q is not a non-negative integer; keeping the default", raw)})
				continue
			}
			setInt(rt, key, n)
			sources[key] = "config.json"
		case "verification_level":
			v := strings.ToLower(strings.TrimSpace(raw))
			if _, ok := verificationLevels[v]; !ok {
				*issues = append(*issues, Issue{Source: "config.json runtime." + key,
					Message: fmt.Sprintf("%q must be one of fixture, isolated, intrusive; keeping %q", raw, rt.VerificationLevel)})
				continue
			}
			rt.VerificationLevel = v
			sources[key] = "config.json"
		default:
			// "tool.<id>": false disables one tool regardless of its stored
			// dashboard setting.
			if id, ok := strings.CutPrefix(key, "tool."); ok {
				v, err := strconv.ParseBool(strings.TrimSpace(raw))
				if err != nil {
					*issues = append(*issues, Issue{Source: "config.json runtime." + key,
						Message: fmt.Sprintf("%q is not a boolean; keeping the stored dashboard setting", raw)})
					continue
				}
				rt.ToolOverrides[id] = v
				sources["tool:"+id] = "config.json"
				continue
			}
			*issues = append(*issues, Issue{Source: "config.json runtime." + key,
				Message: "unknown runtime setting; it is ignored"})
		}
	}
}

func setBool(rt *Runtime, field string, v bool) {
	switch field {
	case "autonomous_planning":
		rt.AutonomousPlanning = v
	case "autonomous_execution":
		rt.AutonomousExecution = v
	case "adaptive_chaining":
		rt.AdaptiveChaining = v
	case "tool_execution":
		rt.ToolExecution = v
	case "intrusive_verification":
		rt.IntrusiveVerification = v
	case "isolated_proof":
		rt.IsolatedProof = v
	case "remediation_retest":
		rt.RemediationRetest = v
	case "detection_validation":
		rt.DetectionValidation = v
	}
}

func setInt(rt *Runtime, field string, n int) {
	switch field {
	case "campaign_budget":
		rt.CampaignBudget = n
	case "execution_depth":
		rt.ExecutionDepth = n
	case "tool_timeout_seconds":
		rt.ToolTimeoutSec = n
	case "tool_concurrency":
		rt.ToolConcurrency = n
	case "tool_retries":
		rt.ToolRetries = n
	case "tool_rate_limit_ms":
		rt.ToolRateLimitMS = n
	}
}
