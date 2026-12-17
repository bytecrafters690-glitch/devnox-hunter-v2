package agent

import "testing"

// PART 2 load rules: every capability must name a Reference set, carry a
// package, and network capabilities must be marked so gate/evidence rules
// apply. Tool-bound contracts must name a real tool.
func TestCapabilityContracts(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range CapabilityContracts() {
		if c.Name == "" || c.Package == "" {
			t.Fatalf("contract missing name/package: %+v", c)
		}
		if len(c.Reference) == 0 {
			t.Fatalf("%s: Reference set empty (PART 6.1 requires one)", c.Name)
		}
		if c.Network && c.Cost != CostNetwork && c.Cost != CostBrowser {
			t.Fatalf("%s: network capability must declare network/browser cost", c.Name)
		}
		if c.Timeout <= 0 {
			t.Fatalf("%s: timeout must be bounded", c.Name)
		}
		if seen[c.Name] {
			t.Fatalf("duplicate contract %s", c.Name)
		}
		seen[c.Name] = true
		if c.Tool != "" {
			if _, ok := ContractForTool(c.Tool); !ok {
				t.Fatalf("%s: ContractForTool(%q) failed", c.Name, c.Tool)
			}
		}
	}
	// Every roadmap tool must appear in the registry.
	for _, tool := range []string{
		"identity_diff", "payload_select", "payload_author", "payload_outcome", "exploit_package",
		"vuln_probe", "business_logic", "adversarial_verifier", "chain_engine",
		"policy_ingestion", "coverage_scheduler", "eval_harness", "postmortem",
	} {
		if _, ok := ContractForTool(tool); !ok {
			t.Fatalf("tool %s has no CapabilityContract", tool)
		}
	}
}
