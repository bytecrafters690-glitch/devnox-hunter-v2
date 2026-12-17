package depscan

import "testing"

func TestParseCVSSV3Base(t *testing.T) {
	cases := []struct {
		name   string
		vector string
		score  float64
		rating string
	}{
		{
			name:   "critical network RCE",
			vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
			score:  9.8,
			rating: "critical",
		},
		{
			name:   "high confidentiality only",
			vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
			score:  7.5,
			rating: "high",
		},
		{
			name:   "medium scope changed",
			vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
			score:  6.1,
			rating: "medium",
		},
		{
			name:   "medium high complexity",
			vector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
			score:  5.9,
			rating: "medium",
		},
		{
			name:   "low local",
			vector: "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N",
			score:  3.3,
			rating: "low",
		},
		{
			name:   "bare vector without prefix",
			vector: "AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
			score:  7.8,
			rating: "high",
		},
		{
			name:   "no impact scores zero",
			vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
			score:  0,
			rating: "none",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cv, err := ParseCVSSV3Base(tc.vector)
			if err != nil {
				t.Fatalf("ParseCVSSV3Base: %v", err)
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

func TestParseCVSSV3BaseRejectsMalformed(t *testing.T) {
	bad := []string{
		"",
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
		"CVSS:3.1/AV:N/AC:L",
		"CVSS:3.1/AV:Z/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		"CVSS:3.1/AV:N/AC:L/PR:Z/UI:N/S:U/C:H/I:H/A:H",
		"not-a-vector",
	}
	for _, v := range bad {
		if _, err := ParseCVSSV3Base(v); err == nil {
			t.Fatalf("expected an error for %q", v)
		}
	}
}
