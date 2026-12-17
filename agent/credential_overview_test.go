package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// The per-round credential overview must never carry the password: the block is
// re-sent every turn, so a password here would transit to the provider on every
// request. has_password only says one exists.
func TestCredentialOverviewOmitsPassword(t *testing.T) {
	const secret = "overview-secret-0042"
	entries := credentialOverviewEntries([]db.TaskCredential{
		{Domain: "target.example", Username: "tester", Password: secret, Source: "agent"},
		{Domain: "target.example", Username: "pending", Source: "user"},
	})
	if len(entries) != 2 {
		t.Fatalf("entries = %d, want 2", len(entries))
	}
	raw, err := json.Marshal(entries)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), secret) {
		t.Fatalf("overview leaks the password: %s", raw)
	}
	if _, ok := entries[0]["password"]; ok {
		t.Fatal("overview has a password field")
	}
	if entries[0]["has_password"] != true {
		t.Fatalf("has_password = %v, want true", entries[0]["has_password"])
	}
	if _, ok := entries[1]["has_password"]; ok {
		t.Fatal("empty password must not advertise has_password")
	}
	if _, ok := entries[1]["instruction"]; !ok {
		t.Fatal("empty password must carry the register-and-record instruction")
	}
}
