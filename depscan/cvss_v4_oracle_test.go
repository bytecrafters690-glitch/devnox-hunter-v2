package depscan

import (
	"encoding/json"
	"os"
	"testing"
)

// TestCVSSV4OracleExhaustive compares the Go scorer with scores produced by the
// official FIRST reference implementation. It runs only when CVSS_V4_ORACLE
// points at the oracle JSON (a development check; the committed table test in
// cvss_v4_test.go pins a representative subset).
func TestCVSSV4OracleExhaustive(t *testing.T) {
	path := os.Getenv("CVSS_V4_ORACLE")
	if path == "" {
		t.Skip("CVSS_V4_ORACLE is not set")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read oracle: %v", err)
	}
	var want map[string]float64
	if err := json.Unmarshal(data, &want); err != nil {
		t.Fatalf("parse oracle: %v", err)
	}
	var mismatches []string
	for vector, expected := range want {
		cv, err := ParseCVSSV4Base(vector)
		if err != nil {
			mismatches = append(mismatches, vector+": "+err.Error())
			continue
		}
		if cv.Score != expected {
			mismatches = append(mismatches, vector+": go="+formatScore(cv.Score)+" js="+formatScore(expected))
		}
	}
	if len(mismatches) > 0 {
		n := len(mismatches)
		if n > 20 {
			mismatches = mismatches[:20]
		}
		t.Fatalf("%d mismatches (of %d vectors); first: %v", n, len(want), mismatches)
	}
	t.Logf("verified %d base vectors", len(want))
}

func formatScore(f float64) string {
	b, _ := json.Marshal(f)
	return string(b)
}
