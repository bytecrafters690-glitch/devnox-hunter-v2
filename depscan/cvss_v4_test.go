package depscan

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// TestCVSSV4Fixture pins one vector per reachable base MacroVector, with the
// expected score produced by the official FIRST reference implementation. The
// exhaustive check over all 104,976 base vectors runs through
// TestCVSSV4OracleExhaustive when CVSS_V4_ORACLE is set.
func TestCVSSV4Fixture(t *testing.T) {
	data, err := os.ReadFile("testdata/cvss_v4_vectors.json")
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	var rows []struct {
		Vector string  `json:"vector"`
		Score  float64 `json:"score"`
		Macro  string  `json:"macro"`
	}
	if err := json.Unmarshal(data, &rows); err != nil {
		t.Fatalf("parse fixture: %v", err)
	}
	if len(rows) < 30 {
		t.Fatalf("fixture has %d rows; expected one per reachable MacroVector", len(rows))
	}
	for _, row := range rows {
		t.Run(row.Macro, func(t *testing.T) {
			cv, err := ParseCVSSV4Base(row.Vector)
			if err != nil {
				t.Fatalf("ParseCVSSV4Base(%q): %v", row.Vector, err)
			}
			if cv.Score != row.Score {
				t.Fatalf("score: got %v, want %v", cv.Score, row.Score)
			}
			if got := macroVectorKeyV4(macroVectorV4(parseVectorForTest(row.Vector))); got != row.Macro {
				t.Fatalf("macrovector: got %s, want %s", got, row.Macro)
			}
		})
	}
}

// TestCVSSV4KnownExamples checks vectors whose scores are published as
// reference examples.
func TestCVSSV4KnownExamples(t *testing.T) {
	cases := []struct {
		vector string
		score  float64
		rating string
	}{
		{
			vector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
			score:  9.3,
			rating: "critical",
		},
		{
			vector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N",
			score:  0,
			rating: "none",
		},
		{
			vector: "CVSS:4.0/AV:L/AC:H/AT:P/PR:H/UI:A/VC:L/VI:L/VA:L/SC:L/SI:L/SA:L",
			score:  1.0,
			rating: "low",
		},
		// Threat and environmental metrics do not change the base score.
		{
			vector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:U/CR:L/IR:L/AR:L",
			score:  9.3,
			rating: "critical",
		},
	}
	for _, tc := range cases {
		t.Run(tc.vector, func(t *testing.T) {
			cv, err := ParseCVSSV4Base(tc.vector)
			if err != nil {
				t.Fatalf("ParseCVSSV4Base: %v", err)
			}
			if cv.Score != tc.score {
				t.Fatalf("score: got %v, want %v", cv.Score, tc.score)
			}
			if got := Rating(cv.Score); got != tc.rating {
				t.Fatalf("rating: got %q, want %q", got, tc.rating)
			}
		})
	}
}

func TestCVSSV4RejectsMalformed(t *testing.T) {
	bad := []string{
		"",
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		"AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N",
		"CVSS:4.0/AV:Z/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:S/SA:N",
		"CVSS:4.0/AV:N/AC/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
	}
	for _, v := range bad {
		if _, err := ParseCVSSV4Base(v); err == nil {
			t.Fatalf("expected an error for %q", v)
		}
	}
}

// parseVectorForTest splits a v4 vector into the metric map the scorer uses.
func parseVectorForTest(vector string) map[string]string {
	m := map[string]string{}
	for _, part := range strings.Split(vector, "/")[1:] {
		kv := strings.SplitN(part, ":", 2)
		if len(kv) == 2 {
			m[kv[0]] = kv[1]
		}
	}
	return m
}
