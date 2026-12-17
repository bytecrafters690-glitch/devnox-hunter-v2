package intercept

import (
	"testing"
)

// Step 3 proof: an intercept_rules row created through the real DB path is
// loaded by the interceptor and fires on a matching tool call. Runs against
// the package-suffixed test database (ARTEX_PG_DSN + SuffixTestDatabase), so
// it never touches live rules.
func TestInterceptRuleFiresFromDatabase(t *testing.T) {
	d := targetTestDB(t)

	rule, err := d.CreateInterceptRule(
		"step3-fire-probe", "tool_name", "string", "Bash",
		"deny", "step3 probe: bash denied by rule", 999, true,
		true, 60, "deny")
	if err != nil {
		t.Fatalf("create rule: %v", err)
	}
	t.Cleanup(func() { _ = d.DeleteInterceptRule(rule.ID) })

	ic := New(d)
	dec, matched := ic.Match("Bash", []byte(`{"command":"echo hi"}`))
	if !matched {
		t.Fatal("rule did not fire on matching tool call")
	}
	if dec.Action != "deny" || dec.RuleID != rule.ID || dec.RuleName != "step3-fire-probe" {
		t.Fatalf("decision = %+v, want deny from rule %d", dec, rule.ID)
	}

	// A non-matching tool must pass through untouched.
	if _, matched := ic.Match("Read", []byte(`{"file_path":"/etc/hostname"}`)); matched {
		t.Fatal("rule fired on a non-matching tool")
	}

	// Disabling the rule stops it firing.
	if _, err := d.Exec(`UPDATE intercept_rules SET enabled=false WHERE id=$1`, rule.ID); err != nil {
		t.Fatal(err)
	}
	ic.Invalidate()
	if _, matched := ic.Match("Bash", []byte(`{"command":"echo hi"}`)); matched {
		t.Fatal("disabled rule still fired")
	}
}
