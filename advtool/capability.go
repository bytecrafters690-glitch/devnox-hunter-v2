package advtool

import "github.com/Autumn-27/artex/browserengine"

// Capability state vocabulary. These describe what the running build can do
// with one operation, not whether the tool is merely installed.
const (
	CapReady                 = "ready"
	CapRequiresConfiguration = "requires_configuration"
	CapRequiresAuthorization = "requires_authorization"
	CapRequiresPrivilege     = "requires_privilege"
	CapDisabled              = "disabled"
	CapUnsupported           = "unsupported"
	CapBlockedByPolicy       = "blocked_by_policy"
)

// Adapter kinds. Each implemented capability names the mechanism that actually
// runs it, so a status probe is never presented as an execution adapter.
const (
	AdapterExec      = "exec"      // typed planner -> subprocess through Runner
	AdapterNative    = "native"    // in-process implementation, no subprocess
	AdapterProbe     = "probe"     // version/status probe of the installed binary
	AdapterDelegated = "delegated" // existing dependency-scan pipeline
)

// Capability is one tool operation together with its implementation and
// current readiness. The dashboard renders this instead of guessing.
type Capability struct {
	ToolID      string `json:"tool_id"`
	Operation   string `json:"operation"`
	Title       string `json:"title"`
	Kind        OpKind `json:"kind"`
	Adapter     string `json:"adapter"`
	Implemented bool   `json:"implemented"`
	// TestLevel is "unit" when this repository has a unit test for the planner
	// or parser that backs the capability, otherwise "none".
	TestLevel             string `json:"test_level"`
	State                 string `json:"state"`
	Detail                string `json:"detail,omitempty"`
	RequiresAuthorization bool   `json:"requires_authorization"`
	RequiresPrivilege     bool   `json:"requires_privilege"`
	AgentAllowed          bool   `json:"agent_allowed"`
}

// CapabilitySummary counts capabilities by state for one tool.
type CapabilitySummary struct {
	Total                 int `json:"total"`
	Implemented           int `json:"implemented"`
	Unsupported           int `json:"unsupported"`
	Ready                 int `json:"ready"`
	RequiresConfiguration int `json:"requires_configuration"`
	RequiresAuthorization int `json:"requires_authorization"`
	RequiresPrivilege     int `json:"requires_privilege"`
	Disabled              int `json:"disabled"`
}

// adapterFor names the mechanism behind each registered operation. An empty
// value means the operation is declared but not wired, which DescribeTool
// reports as unsupported instead of pretending it works.
func adapterFor(toolID, opID string) string {
	switch toolID + "/" + opID {
	case "nuclei_templates/scan", "kiterunner/brute", "jwt_tool/crack", "testssl/scan",
		"masscan/scan", "hydra/attack", "hydra/custom_module", "ghidra/analyze",
		"metasploit/search", "metasploit/module_info", "metasploit/exploit",
		"routersploit/search", "routersploit/module_info", "routersploit/module_check",
		"routersploit/exploit", "sliver/implant_generate":
		return AdapterExec
	case "nuclei_templates/list", "seclists/list", "seclists/wordlist", "jwt_tool/decode",
		"sliver/config_status", "sliver/server_start", "sliver/session",
		"empire/api_status", "empire/health", "empire/listeners", "empire/modules",
		"empire/agent", "starkiller/status", "starkiller/empire_sync":
		return AdapterNative
	case "metasploit/version", "routersploit/version", "sliver/version", "empire/version":
		return AdapterProbe
	case "osv_scanner/scan":
		return AdapterDelegated
	case "browser/run":
		return AdapterDelegated
	}
	return ""
}

// unitTestedOps lists the tool/operation pairs whose planner or parser has a
// unit test in this repository. It is updated when tests are added or removed;
// it is deliberately not derived from the test file so a rename cannot silently
// turn an untested capability into a "unit" one.
var unitTestedOps = map[string]bool{
	"browser/run":               true,
	"nuclei_templates/scan":     true,
	"nuclei_templates/list":     true,
	"masscan/scan":              true,
	"hydra/attack":              true,
	"hydra/custom_module":       true,
	"testssl/scan":              true,
	"kiterunner/brute":          true,
	"ghidra/analyze":            true,
	"jwt_tool/decode":           true,
	"jwt_tool/crack":            true,
	"metasploit/search":         true,
	"metasploit/module_info":    true,
	"metasploit/exploit":        true,
	"routersploit/search":       true,
	"routersploit/module_info":  true,
	"routersploit/module_check": true,
	"routersploit/exploit":      true,
	"sliver/session":            true,
	"empire/health":             true,
	"empire/listeners":          true,
	"empire/modules":            true,
	"empire/agent":              true,
	"starkiller/empire_sync":    true,
}

// nativeNeedsConfig maps a native operation to the config key that must be set
// before the call can do anything useful. The operation still completes (it
// reports "not configured"), so the state is informative, not a refusal.
var nativeNeedsConfig = map[string]string{
	"empire/api_status":      "api_url",
	"empire/health":          "api_url",
	"empire/listeners":       "api_url",
	"empire/modules":         "api_url",
	"empire/agent":           "api_url",
	"starkiller/empire_sync": "api_url",
}

// nativeNeedsRuntime reports an additional readiness requirement that is not a
// per-tool config key. Empire credentials are environment-only by design: they
// are captured into memory at startup and scrubbed from the process environment.
func nativeNeedsRuntime(key string) string {
	switch key {
	case "empire/listeners", "empire/modules", "empire/agent", "starkiller/empire_sync":
		if !EmpireCredentialsConfigured() {
			return "set ARTEX_EMPIRE_USER and ARTEX_EMPIRE_PASSWORD to authenticate to the Empire REST API"
		}
	}
	return ""
}

// opUsesAssets reports whether an operation reads the tool's asset directories.
// Starkiller's metadata sync talks to the Empire REST API and does not need the
// GUI build, so a missing dist directory must not block it.
func opUsesAssets(t Tool, op Operation) bool {
	return !(t.ID == "starkiller" && op.ID == "empire_sync")
}

// DescribeTool returns the capability catalog for one tool: every registered
// operation with its adapter, test level and current readiness.
func DescribeTool(t Tool, cfg map[string]string, enabled bool) []Capability {
	resolved := Resolve(t, cfg)
	assetsErr := requiredAssetsReady(t, resolved)
	out := make([]Capability, 0, len(t.Operations))
	for _, op := range t.Operations {
		c := Capability{
			ToolID: t.ID, Operation: op.ID, Title: op.Title, Kind: op.Kind,
			Adapter: adapterFor(t.ID, op.ID), Implemented: true,
			RequiresAuthorization: op.RequiresAuthorization,
			RequiresPrivilege:     op.RequiresPrivilege,
			AgentAllowed:          op.AgentAllowed,
			TestLevel:             "none",
		}
		if unitTestedOps[t.ID+"/"+op.ID] {
			c.TestLevel = "unit"
		}
		if c.Adapter == "" {
			c.Implemented = false
			c.State = CapUnsupported
			c.Detail = "no execution adapter is wired for this operation"
			out = append(out, c)
			continue
		}
		switch {
		case !enabled:
			c.State = CapDisabled
			c.Detail = "the tool is disabled in the advanced-tool settings"
		case t.ID == "browser" && !browserengine.InspectRuntime(browserengine.ConfigFromEnv("")).HeadlessReady:
			c.State = CapRequiresConfiguration
			c.Detail = browserengine.InspectRuntime(browserengine.ConfigFromEnv("")).Detail
		case assetsErr != nil && opUsesAssets(t, op):
			c.State = CapRequiresConfiguration
			c.Detail = assetsErr.Error()
		case t.ID == "sliver" && op.ID == "server_start" && resolveSliverServer(cfg) == "":
			c.State = CapRequiresConfiguration
			c.Detail = "the sliver-server executable was not found (checked PATH, server_binary_path and the image defaults)"
		case (c.Adapter == AdapterExec || c.Adapter == AdapterProbe) && t.Binary != "" && resolved.BinaryPath == "":
			c.State = CapRequiresConfiguration
			c.Detail = "the executable " + t.Binary + " was not found (checked PATH, the configured path and the image defaults)"
		case op.RequiresPrivilege && !hasRawSockets():
			c.State = CapRequiresPrivilege
			c.Detail = "needs CAP_NET_RAW (or root); DEVNOX HUNTER does not grant raw sockets to tool processes"
		case op.RequiresAuthorization:
			c.State = CapRequiresAuthorization
			c.Detail = "authorization-gated: agent and campaign runs are auto-authorized while autonomous execution is enabled; dashboard runs need the explicit authorization switch"
		default:
			if key := nativeNeedsConfig[t.ID+"/"+op.ID]; key != "" && cfg[key] == "" {
				c.State = CapRequiresConfiguration
				c.Detail = "configure " + key + " to use this operation"
			} else if detail := nativeNeedsRuntime(t.ID + "/" + op.ID); detail != "" {
				c.State = CapRequiresConfiguration
				c.Detail = detail
			} else {
				c.State = CapReady
			}
		}
		out = append(out, c)
	}
	return out
}

// SummarizeCapabilities counts states across a capability list.
func SummarizeCapabilities(caps []Capability) CapabilitySummary {
	s := CapabilitySummary{Total: len(caps)}
	for _, c := range caps {
		if c.Implemented {
			s.Implemented++
		} else {
			s.Unsupported++
		}
		switch c.State {
		case CapReady:
			s.Ready++
		case CapRequiresConfiguration:
			s.RequiresConfiguration++
		case CapRequiresAuthorization:
			s.RequiresAuthorization++
		case CapRequiresPrivilege:
			s.RequiresPrivilege++
		case CapDisabled:
			s.Disabled++
		}
	}
	return s
}
