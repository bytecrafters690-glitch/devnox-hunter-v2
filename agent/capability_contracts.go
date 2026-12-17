package agent

// CapabilityContract (PART 2) — declarative contract for the roadmap-built
// capabilities (Steps 4-18). The registry is the audit surface: every entry
// names its reference set (PART 6.1) and whether it touches the network.
// TestCapabilityContracts enforces the load rules: a network capability must
// expose Targets and every capability must name Reference tools.

import "time"

// CostClass budgets a capability's resource draw.
type CostClass string

const (
	CostCheap    CostClass = "cheap"
	CostNetwork  CostClass = "network"
	CostBrowser  CostClass = "browser"
	CostCompute  CostClass = "compute"
)

// CapabilityContract describes one roadmap capability's contract.
type CapabilityContract struct {
	Name          string
	Package       string // owning package, e.g. "probe", "diff", "replay"
	Tool          string // agent tool name, "" for internal packages
	Deterministic bool
	Network       bool   // sends traffic to targets (gate + evidence rules apply)
	Cost          CostClass
	Idempotent    bool
	Timeout       time.Duration
	Reference     []string // best-in-class tools this must match (PART 6.1)
}

// capabilityRegistry lists every roadmap capability. Internal packages with
// no agent tool carry Tool="".
var capabilityRegistry = []CapabilityContract{
	{Name: "recon_pipeline", Package: "recon", Tool: "", Deterministic: true, Network: true, Cost: CostNetwork, Idempotent: true, Timeout: 10 * time.Minute,
		Reference: []string{"subfinder", "amass", "puredns", "dnsx", "massdns", "naabu", "masscan", "rustscan", "httpx", "katana", "gospider", "hakrawler", "ffuf", "feroxbuster", "gobuster", "dirsearch", "arjun", "paramspider", "nuclei", "nikto", "wpscan"}},
	{Name: "host_scheduler", Package: "server/sched", Tool: "", Deterministic: true, Network: false, Cost: CostCheap, Idempotent: true, Timeout: time.Second,
		Reference: []string{"internal pacing — no external analogue"}},
	{Name: "oob_correlator", Package: "oob", Tool: "", Deterministic: true, Network: true, Cost: CostNetwork, Idempotent: false, Timeout: 2 * time.Minute,
		Reference: []string{"interactsh", "Collaborator", "SSRFmap"}},
	{Name: "identity_diff", Package: "diff", Tool: "identity_diff", Deterministic: true, Network: true, Cost: CostNetwork, Idempotent: true, Timeout: 2 * time.Minute,
		Reference: []string{"Autorize-style authz matrices", "manual curl diffing"}},
	{Name: "payload_authoring", Package: "db/payload_library", Tool: "payload_select", Deterministic: true, Network: false, Cost: CostCheap, Idempotent: true, Timeout: 5 * time.Second,
		Reference: []string{"sqlmap payload corpus", "commix", "xsstrike", "dalfox"}},
	{Name: "payload_author", Package: "db/payload_library", Tool: "payload_author", Deterministic: false, Network: false, Cost: CostCheap, Idempotent: false, Timeout: 30 * time.Second,
		Reference: []string{"xsstrike", "dalfox generators"}},
	{Name: "payload_outcome", Package: "db/payload_library", Tool: "payload_outcome", Deterministic: true, Network: false, Cost: CostCheap, Idempotent: true, Timeout: 5 * time.Second,
		Reference: []string{"sqlmap hit/miss telemetry"}},
	{Name: "exploit_package", Package: "db/payload_library", Tool: "exploit_package", Deterministic: true, Network: false, Cost: CostCheap, Idempotent: true, Timeout: 10 * time.Second,
		Reference: []string{"manual exploit write-ups"}},
	{Name: "vuln_probe", Package: "probe", Tool: "vuln_probe", Deterministic: true, Network: true, Cost: CostNetwork, Idempotent: true, Timeout: 2 * time.Minute,
		Reference: []string{"nuclei", "nikto", "wpscan", "corsy", "SSRFmap", "subjack", "ysoserial markers"}},
	{Name: "business_logic", Package: "bizlogic", Tool: "business_logic", Deterministic: true, Network: false, Cost: CostCheap, Idempotent: true, Timeout: 30 * time.Second,
		Reference: []string{"custom — no single OSS equivalent"}},
	{Name: "adversarial_verifier", Package: "agent", Tool: "adversarial_verifier", Deterministic: false, Network: false, Cost: CostCheap, Idempotent: false, Timeout: time.Minute,
		Reference: []string{"manual adversarial re-test"}},
	{Name: "chain_engine", Package: "db/chains", Tool: "chain_engine", Deterministic: true, Network: false, Cost: CostCheap, Idempotent: false, Timeout: 30 * time.Second,
		Reference: []string{"attack-path reasoning — no tool analogue"}},
	{Name: "policy_ingestion", Package: "db/policies", Tool: "policy_ingestion", Deterministic: true, Network: false, Cost: CostCheap, Idempotent: false, Timeout: 10 * time.Second,
		Reference: []string{"Burp scope export", "manual policy config"}},
	{Name: "coverage_scheduler", Package: "covsched", Tool: "coverage_scheduler", Deterministic: true, Network: false, Cost: CostCheap, Idempotent: true, Timeout: 5 * time.Second,
		Reference: []string{"nuclei stats", "ffuf coverage dashboards"}},
	{Name: "eval_replay", Package: "replay", Tool: "eval_harness", Deterministic: true, Network: false, Cost: CostCheap, Idempotent: true, Timeout: 2 * time.Minute,
		Reference: []string{"CI regression corpus — generic"}},
	{Name: "postmortem", Package: "postmortem", Tool: "postmortem", Deterministic: true, Network: false, Cost: CostCheap, Idempotent: false, Timeout: 10 * time.Minute,
		Reference: []string{"manual retest write-ups"}},
	{Name: "report_hardening", Package: "report", Tool: "", Deterministic: true, Network: false, Cost: CostCheap, Idempotent: true, Timeout: 30 * time.Second,
		Reference: []string{"reconftw", "reNgine", "Osmedeus", "H1 report templates"}},
	{Name: "observability", Package: "server", Tool: "", Deterministic: true, Network: false, Cost: CostCheap, Idempotent: true, Timeout: time.Hour,
		Reference: []string{"generic APM — not a security-tool parity item"}},
}

// CapabilityContracts returns a copy of the registry.
func CapabilityContracts() []CapabilityContract { return append([]CapabilityContract(nil), capabilityRegistry...) }

// ContractForTool resolves the contract for an agent tool name.
func ContractForTool(tool string) (CapabilityContract, bool) {
	for _, c := range capabilityRegistry {
		if c.Tool == tool {
			return c, true
		}
	}
	return CapabilityContract{}, false
}
