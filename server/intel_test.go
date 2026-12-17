package server

import "testing"

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"2.4.49", "2.4.50", -1},
		{"2.4.50", "2.4.49", 1},
		{"2.4.49", "2.4.49", 0},
		{"8.9p1", "9.7p1", -1},
		{"1.2.10", "1.2.9", 1},
		{"5.3.17", "5.3.18", -1},
	}
	for _, c := range cases {
		got := compareVersions(c.a, c.b)
		if (got < 0) != (c.want < 0) || (got > 0) != (c.want > 0) {
			t.Errorf("compare(%s,%s)=%d want sign %d", c.a, c.b, got, c.want)
		}
	}
}

func TestIntelCPEVerdict(t *testing.T) {
	// Exact version.
	row := intelCPERow{version: "2.4.49"}
	if status, _, ok := intelCPEVerdict(row, "2.4.49"); !ok || status != "affected" {
		t.Fatalf("exact: %s %v", status, ok)
	}
	if _, _, ok := intelCPEVerdict(row, "2.4.50"); ok {
		t.Fatal("exact mismatch must not apply")
	}
	// Half-open range [2.0, 2.15.0).
	row = intelCPERow{startIncl: "2.0.0", endExcl: "2.15.0"}
	if status, _, ok := intelCPEVerdict(row, "2.14.1"); !ok || status != "affected" {
		t.Fatalf("in range: %s %v", status, ok)
	}
	if _, _, ok := intelCPEVerdict(row, "2.15.0"); ok {
		t.Fatal("end-exclusive bound must exclude 2.15.0")
	}
	if _, _, ok := intelCPEVerdict(row, "1.9.0"); ok {
		t.Fatal("below start must not apply")
	}
	// Range with no recorded asset version is a lead, not a verdict.
	if status, _, ok := intelCPEVerdict(row, ""); !ok || status != "review" {
		t.Fatalf("unknown version: %s %v", status, ok)
	}
	// Wildcard CPE applies to every version.
	if status, _, ok := intelCPEVerdict(intelCPERow{}, "9.9.9"); !ok || status != "affected" {
		t.Fatalf("wildcard: %s %v", status, ok)
	}
}

func TestNVDParseCPE(t *testing.T) {
	part, vendor, product, version, ok := nvdParseCPE("cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*")
	if !ok || part != "a" || vendor != "apache" || product != "http_server" || version != "2.4.49" {
		t.Fatalf("parse: %s %s %s %s %v", part, vendor, product, version, ok)
	}
	if _, _, _, version, ok := nvdParseCPE("cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*"); !ok || version != "" {
		t.Fatalf("wildcard version: %q %v", version, ok)
	}
	if _, _, _, _, ok := nvdParseCPE("not-a-cpe"); ok {
		t.Fatal("non-CPE accepted")
	}
}

func TestIntelTokensAndVersion(t *testing.T) {
	tokens := intelTokens("Apache HTTP Server 2.4.49 (Debian)")
	set := map[string]bool{}
	for _, v := range tokens {
		set[v] = true
	}
	if !set["http_server"] || !set["apache_http"] {
		t.Fatalf("expected product bigrams, got %v", tokens)
	}
	if set["http"] || set["server"] {
		t.Fatalf("generic words must be filtered: %v", tokens)
	}
	if v := intelVersion("Apache HTTP Server 2.4.49 (Debian)"); v != "2.4.49" {
		t.Fatalf("version: %q", v)
	}
	if v := intelVersion("nginx"); v != "" {
		t.Fatalf("no version expected: %q", v)
	}
}

func TestIntelIntervalParsing(t *testing.T) {
	t.Setenv("DEVNOX_TEST_INTEL_INTERVAL", "")
	if got := intelInterval("DEVNOX_TEST_INTEL_INTERVAL", nvdDefaultEvery); got != nvdDefaultEvery {
		t.Fatalf("default: %s", got)
	}
	t.Setenv("DEVNOX_TEST_INTEL_INTERVAL", "3")
	if got := intelInterval("DEVNOX_TEST_INTEL_INTERVAL", nvdDefaultEvery); got.Hours() != 3 {
		t.Fatalf("bare hours: %s", got)
	}
	t.Setenv("DEVNOX_TEST_INTEL_INTERVAL", "1m")
	if got := intelInterval("DEVNOX_TEST_INTEL_INTERVAL", nvdDefaultEvery); got.Minutes() != 15 {
		t.Fatalf("floor: %s", got)
	}
}
