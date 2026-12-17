package db

import "testing"

func TestTierScore(t *testing.T) {
	mk := func(class string, tech, param []string) *PayloadEntry {
		return &PayloadEntry{Class: class, Tech: tech, ParamType: param}
	}
	in := PayloadSelectInput{Class: "sqli", Tech: "mysql", ParamType: "query"}

	// Exact class+tech+param.
	if s, ok := tierScore(mk("sqli", []string{"mysql"}, []string{"query"}), in); !ok || s != 3 {
		t.Fatalf("exact = %d,%v", s, ok)
	}
	// class+tech only.
	if s, ok := tierScore(mk("sqli", []string{"mysql"}, nil), in); !ok || s != 2 {
		t.Fatalf("tech = %d,%v", s, ok)
	}
	// class+param only.
	if s, ok := tierScore(mk("sqli", nil, []string{"query"}), in); !ok || s != 2 {
		t.Fatalf("param = %d,%v", s, ok)
	}
	// class only, neither requested dim matched → excluded when dims requested.
	if _, ok := tierScore(mk("sqli", []string{"pgsql"}, []string{"body"}), in); ok {
		t.Fatal("unmatched dims should be excluded")
	}
	// Wrong class excluded.
	if _, ok := tierScore(mk("xss", []string{"mysql"}, []string{"query"}), in); ok {
		t.Fatal("wrong class should be excluded")
	}
	// Empty class query: any class allowed.
	anyIn := PayloadSelectInput{Tech: "mysql"}
	if _, ok := tierScore(mk("sqli", []string{"mysql"}, nil), anyIn); !ok {
		t.Fatal("empty class should match any")
	}
}

func TestEffectiveConfidenceBounds(t *testing.T) {
	p := &PayloadEntry{Confidence: 0.3, HitCount: 100, MissCount: 0}
	if p.EffectiveConfidence() != 0.95 {
		t.Fatalf("cap = %v", p.EffectiveConfidence())
	}
	p.HitCount, p.MissCount = 0, 100
	if p.EffectiveConfidence() != 0.05 {
		t.Fatalf("floor = %v", p.EffectiveConfidence())
	}
}

func TestPgTextArray(t *testing.T) {
	if got := pgTextArray(nil); got != "{}" {
		t.Fatalf("empty = %q", got)
	}
	if got := pgTextArray([]string{"mysql", `we"ird`}); got != `{"mysql","we\"ird"}` {
		t.Fatalf("array = %q", got)
	}
}
