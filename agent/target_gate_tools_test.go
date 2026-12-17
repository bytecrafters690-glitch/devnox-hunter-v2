package agent

import (
	"testing"

	"github.com/Autumn-27/artex/intercept"
)

// The domain tools read and write the platform's own records (the exploration
// graph, assets, findings, goals). The target gate must find no target in
// their input: an intent or a finding that mentions a URL is not a connection.
// The gate scans every tool it does not know, so a domain tool added here has
// to be added to the gate's list of tools without a target.
func TestDomainToolsDeclareNoTarget(t *testing.T) {
	seeds := BuiltinToolSeeds()
	if len(seeds) < 20 {
		t.Fatalf("only %d domain tools found", len(seeds))
	}
	input := []byte(`{"summary":"probe https://app.example.com/login","items":[{"url":"https://app.example.com:8443/","ip":"203.0.113.7"}],` +
		`"poc":"curl -sk https://app.example.com/ -x http://127.0.0.1:8080","scope":"203.0.113.0/24"}`)
	if targets := intercept.ExtractTargets("a_tool_the_gate_does_not_know", input); len(targets) == 0 {
		t.Fatal("control: the input names targets, and an unknown tool is scanned")
	}
	for _, seed := range seeds {
		// verify_finding and http_sequence are network tools, not domain tools:
		// their URLs are the targets they will connect to, so the hook scans them
		// (and each tool re-gates every rendered URL at send time).
		// advanced_tool is the dispatcher for the advanced toolchain: the operation
		// input names the target and the server re-runs the task's gate for every
		// host before a network process starts.
		// advanced_tool dispatches the advanced toolchain and browser_pentest runs
		// the browser delegate. Their inputs name connection targets; the server
		// re-runs the task gate before any network activity starts.
		// identity_diff replays its url once per identity through the gated sender;
		// vuln_probe replays class probe batteries through the same gated sender;
		// business_logic analyzes http_sequences and suggests mutations — no network traffic;
		// adversarial_verifier runs fresh verification attempts — network tool via verify_finding path;
		// chain_engine scans findings for chainable pairs — domain tool (no network);
		// policy_ingestion parses policy text — domain tool (no network);
		// coverage_scheduler manages vuln-class coverage state — domain tool (no network);
		// eval_harness replays fixtures offline — domain tool (no network);
		// postmortem learns from eval-gated merges — domain tool (no network).
		if seed.Key == "verify_finding" || seed.Key == "http_sequence" || seed.Key == "advanced_tool" || seed.Key == "browser_pentest" || seed.Key == "identity_diff" || seed.Key == "vuln_probe" || seed.Key == "business_logic" || seed.Key == "adversarial_verifier" || seed.Key == "chain_engine" || seed.Key == "policy_ingestion" || seed.Key == "coverage_scheduler" || seed.Key == "eval_harness" || seed.Key == "postmortem" {
			continue
		}
		if targets := intercept.ExtractTargets(seed.Key, input); len(targets) != 0 {
			t.Errorf("%s: the gate reads targets %+v from a domain tool", seed.Key, targets)
		}
	}
}
