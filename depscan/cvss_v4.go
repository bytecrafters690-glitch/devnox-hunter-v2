package depscan

import (
	"fmt"
	"math"
	"strings"
)

// CVSSv4 is a parsed and scored CVSS v4.0 base vector. Only the eleven base
// metrics are scored: threat and environmental metrics are not part of the
// base score, and the base metric set is evaluated with the specification's
// defaults (E=A, CR=IR=AR=H, MSI=SI, MSA=SA).
type CVSSv4 struct {
	Vector string
	Score  float64
}

// The metric level tables below are the ones the FIRST reference
// implementation feeds to the severity-distance step. They are relative
// positions, not scores.
var (
	cvssV4AVLevels   = map[string]float64{"N": 0.0, "A": 0.1, "L": 0.2, "P": 0.3}
	cvssV4PRLevels   = map[string]float64{"N": 0.0, "L": 0.1, "H": 0.2}
	cvssV4UILevels   = map[string]float64{"N": 0.0, "P": 0.1, "A": 0.2}
	cvssV4ACLevels   = map[string]float64{"L": 0.0, "H": 0.1}
	cvssV4ATLevels   = map[string]float64{"N": 0.0, "P": 0.1}
	cvssV4VLevels    = map[string]float64{"H": 0.0, "L": 0.1, "N": 0.2} // VC, VI, VA
	cvssV4SCLevels   = map[string]float64{"H": 0.1, "L": 0.2, "N": 0.3}
	cvssV4SIALevels  = map[string]float64{"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3} // SI, SA (S is modified-only)
	cvssV4CRIRLevels = map[string]float64{"H": 0.0, "M": 0.1, "L": 0.2}
	cvssV4ELevels    = map[string]float64{"A": 0.0, "P": 0.1, "U": 0.2}
)

// cvssV4MaxSeverity holds the depth of each EQ as published by FIRST: the
// maximum severity distance inside the MacroVector plus one.
var (
	cvssV4MaxEQ1    = map[int]float64{0: 1, 1: 4, 2: 5}
	cvssV4MaxEQ2    = map[int]float64{0: 1, 1: 2}
	cvssV4MaxEQ3EQ6 = map[int]map[int]float64{
		0: {0: 7, 1: 6},
		1: {0: 8, 1: 8},
		2: {1: 10},
	}
	cvssV4MaxEQ4 = map[int]float64{0: 6, 1: 5, 2: 4}
	cvssV4MaxEQ5 = map[int]float64{0: 1, 1: 1, 2: 1}
)

// cvssV4MaxComposed holds, per EQ level, the alternative combinations of
// metric values that compose a highest-severity vector of that MacroVector.
// Each string is one alternative; the scorer tries them in order.
var (
	cvssV4MaxEQ1Composed = map[int][]string{
		0: {"AV:N/PR:N/UI:N/"},
		1: {"AV:A/PR:N/UI:N/", "AV:N/PR:L/UI:N/", "AV:N/PR:N/UI:P/"},
		2: {"AV:P/PR:N/UI:N/", "AV:A/PR:L/UI:P/"},
	}
	cvssV4MaxEQ2Composed = map[int][]string{
		0: {"AC:L/AT:N/"},
		1: {"AC:H/AT:N/", "AC:L/AT:P/"},
	}
	cvssV4MaxEQ3Composed = map[int]map[int][]string{
		0: {
			0: {"VC:H/VI:H/VA:H/CR:H/IR:H/AR:H/"},
			1: {"VC:H/VI:H/VA:L/CR:M/IR:M/AR:H/", "VC:H/VI:H/VA:H/CR:M/IR:M/AR:M/"},
		},
		1: {
			0: {"VC:L/VI:H/VA:H/CR:H/IR:H/AR:H/", "VC:H/VI:L/VA:H/CR:H/IR:H/AR:H/"},
			1: {"VC:L/VI:H/VA:L/CR:H/IR:M/AR:H/", "VC:L/VI:H/VA:H/CR:H/IR:M/AR:M/", "VC:H/VI:L/VA:H/CR:M/IR:H/AR:M/", "VC:H/VI:L/VA:L/CR:M/IR:H/AR:H/", "VC:L/VI:L/VA:H/CR:H/IR:H/AR:M/"},
		},
		2: {
			1: {"VC:L/VI:L/VA:L/CR:H/IR:H/AR:H/"},
		},
	}
	cvssV4MaxEQ4Composed = map[int][]string{
		0: {"SC:H/SI:S/SA:S/"},
		1: {"SC:H/SI:H/SA:H/"},
		2: {"SC:L/SI:L/SA:L/"},
	}
	cvssV4MaxEQ5Composed = map[int][]string{
		0: {"E:A/"},
		1: {"E:P/"},
		2: {"E:U/"},
	}
)

// ParseCVSSV4Base parses a CVSS v4.0 base vector and computes its base score
// with the FIRST MacroVector algorithm. All eleven base metrics are required;
// threat and environmental metrics, when present, are ignored for the base
// score. The "CVSS:4.0/" prefix is required: a bare v4 vector cannot be told
// apart from a v3 vector with the same leading metric.
func ParseCVSSV4Base(vector string) (CVSSv4, error) {
	v := strings.TrimSpace(vector)
	if v == "" {
		return CVSSv4{}, fmt.Errorf("empty CVSS vector")
	}
	parts := strings.Split(v, "/")
	if !strings.EqualFold(parts[0], "CVSS:4.0") {
		return CVSSv4{}, fmt.Errorf("not a CVSS v4.0 vector: %q", parts[0])
	}

	metrics := map[string]string{}
	for _, comp := range parts[1:] {
		comp = strings.TrimSpace(comp)
		if comp == "" {
			continue
		}
		kv := strings.SplitN(comp, ":", 2)
		if len(kv) != 2 || kv[0] == "" || kv[1] == "" {
			return CVSSv4{}, fmt.Errorf("malformed CVSS component %q", comp)
		}
		metrics[strings.ToUpper(kv[0])] = strings.ToUpper(kv[1])
	}

	base := []struct {
		key    string
		levels map[string]float64
	}{
		{"AV", cvssV4AVLevels},
		{"AC", cvssV4ACLevels},
		{"AT", cvssV4ATLevels},
		{"PR", cvssV4PRLevels},
		{"UI", cvssV4UILevels},
		{"VC", cvssV4VLevels},
		{"VI", cvssV4VLevels},
		{"VA", cvssV4VLevels},
		{"SC", cvssV4SCLevels},
		{"SI", cvssV4SIALevels},
		{"SA", cvssV4SIALevels},
	}
	for _, b := range base {
		val, ok := metrics[b.key]
		if !ok {
			return CVSSv4{}, fmt.Errorf("CVSS vector is missing %s", b.key)
		}
		if _, ok := b.levels[val]; !ok {
			return CVSSv4{}, fmt.Errorf("invalid %s %q", b.key, val)
		}
	}
	// S is only meaningful for the modified SI/SA metrics; a base SI:S or SA:S
	// is not a valid base vector.
	for _, k := range []string{"SI", "SA"} {
		if metrics[k] == "S" {
			return CVSSv4{}, fmt.Errorf("invalid %s %q for a base vector", k, metrics[k])
		}
	}

	return CVSSv4{Vector: v, Score: scoreCVSSV4Base(metrics)}, nil
}

// scoreCVSSV4Base implements the base-score path of the FIRST reference
// algorithm. The inputs are validated by the caller.
func scoreCVSSV4Base(m map[string]string) float64 {
	// Exception: no impact on any of the six impacted systems.
	if m["VC"] == "N" && m["VI"] == "N" && m["VA"] == "N" &&
		m["SC"] == "N" && m["SI"] == "N" && m["SA"] == "N" {
		return 0
	}

	eq := macroVectorV4(m)
	key := macroVectorKeyV4(eq)
	value, ok := cvssV4Lookup[key]
	if !ok {
		// Every valid base vector maps to a published MacroVector. Reaching
		// here means the tables disagree; report zero rather than invent a
		// score.
		return 0
	}

	// Next lower MacroVector per EQ. EQ3 and EQ6 are related and share a step.
	next := func(idx, delta int) string {
		cp := eq
		cp[idx] += delta
		return macroVectorKeyV4(cp)
	}
	eq1Next := next(0, 1)
	eq2Next := next(1, 1)
	eq4Next := next(3, 1)
	eq5Next := next(4, 1)

	var eq3eq6Next string
	var eq3eq6Left, eq3eq6Right string
	switch {
	case eq[2] == 1 && eq[5] == 1:
		eq3eq6Next = next(2, 1) // 11 -> 21
	case eq[2] == 0 && eq[5] == 1:
		eq3eq6Next = next(2, 1) // 01 -> 11
	case eq[2] == 1 && eq[5] == 0:
		eq3eq6Next = next(5, 1) // 10 -> 11
	case eq[2] == 0 && eq[5] == 0:
		eq3eq6Left = next(5, 1)  // 00 -> 01
		eq3eq6Right = next(2, 1) // 00 -> 10
	default:
		eq3eq6Next = macroVectorKeyV4([6]int{eq[0], eq[1], eq[2] + 1, eq[3], eq[4], eq[5] + 1})
	}

	lookup := func(k string) (float64, bool) {
		s, ok := cvssV4Lookup[k]
		return s, ok
	}
	eq1Score, haveEQ1 := lookup(eq1Next)
	eq2Score, haveEQ2 := lookup(eq2Next)
	eq4Score, haveEQ4 := lookup(eq4Next)
	_, haveEQ5 := lookup(eq5Next)

	var eq3eq6Score float64
	var haveEQ3EQ6 bool
	if eq[2] == 0 && eq[5] == 0 {
		left, okLeft := lookup(eq3eq6Left)
		right, okRight := lookup(eq3eq6Right)
		switch {
		case okLeft && okRight:
			if left > right {
				eq3eq6Score = left
			} else {
				eq3eq6Score = right
			}
			haveEQ3EQ6 = true
		case okLeft:
			eq3eq6Score, haveEQ3EQ6 = left, true
		case okRight:
			eq3eq6Score, haveEQ3EQ6 = right, true
		}
	} else {
		eq3eq6Score, haveEQ3EQ6 = lookup(eq3eq6Next)
	}

	// Severity distance from the selected vector to a highest-severity vector
	// of the same MacroVector. The first feasible composition is used, in the
	// reference implementation's order. The base score is evaluated with the
	// specification defaults for the threat/environmental metrics that the
	// distance step reads (E=A, CR=IR=AR=H).
	sel := make(map[string]string, len(m)+4)
	for k, v := range m {
		sel[k] = v
	}
	sel["E"] = "A"
	sel["CR"], sel["IR"], sel["AR"] = "H", "H", "H"
	distEq1, distEq2, distEq3EQ6, distEq4, found := v4DistanceToMax(sel, eq)
	if !found {
		return value
	}

	const step = 0.1
	sum := 0.0
	existing := 0
	add := func(available float64, have bool, distance, maxSeverity float64) {
		if !have || maxSeverity <= 0 {
			return
		}
		existing++
		sum += available * (distance / maxSeverity)
	}
	add(value-eq1Score, haveEQ1, distEq1, cvssV4MaxEQ1[eq[0]]*step)
	add(value-eq2Score, haveEQ2, distEq2, cvssV4MaxEQ2[eq[1]]*step)
	add(value-eq3eq6Score, haveEQ3EQ6, distEq3EQ6, cvssV4MaxEQ3EQ6[eq[2]][eq[5]]*step)
	add(value-eq4Score, haveEQ4, distEq4, cvssV4MaxEQ4[eq[3]]*step)
	// EQ5 distance is always zero at base: E defaults to A in both the vector
	// and every max composition, so it only contributes to the denominator.
	if haveEQ5 {
		existing++
	}

	mean := 0.0
	if existing > 0 {
		mean = sum / float64(existing)
	}
	score := value - mean
	if score < 0 {
		score = 0
	}
	if score > 10 {
		score = 10
	}
	return math.Round(score*10) / 10
}

// macroVectorV4 derives the six EQ digits for a base metric set with the
// specification defaults E=A and CR=IR=AR=H, MSI=SI, MSA=SA.
func macroVectorV4(m map[string]string) [6]int {
	var eq [6]int

	av, pr, ui := m["AV"], m["PR"], m["UI"]
	switch {
	case av == "N" && pr == "N" && ui == "N":
		eq[0] = 0
	case (av == "N" || pr == "N" || ui == "N") && av != "P":
		eq[0] = 1
	default:
		eq[0] = 2
	}

	if m["AC"] == "L" && m["AT"] == "N" {
		eq[1] = 0
	} else {
		eq[1] = 1
	}

	vc, vi, va := m["VC"], m["VI"], m["VA"]
	switch {
	case vc == "H" && vi == "H":
		eq[2] = 0
	case vc == "H" || vi == "H" || va == "H":
		eq[2] = 1
	default:
		eq[2] = 2
	}

	if m["SC"] == "H" || m["SI"] == "H" || m["SA"] == "H" {
		eq[3] = 1
	} else {
		eq[3] = 2
	}

	// E=A -> worst case -> 0.
	eq[4] = 0

	// CR=IR=AR=H, so the EQ6 condition collapses to "any base impact H".
	if vc == "H" || vi == "H" || va == "H" {
		eq[5] = 0
	} else {
		eq[5] = 1
	}
	return eq
}

func macroVectorKeyV4(eq [6]int) string {
	return fmt.Sprintf("%d%d%d%d%d%d", eq[0], eq[1], eq[2], eq[3], eq[4], eq[5])
}

type v4MetricRef struct {
	metric string
	levels map[string]float64
}

// v4DistanceToMax returns the summed severity distances per EQ. It tries the
// highest-severity compositions of the MacroVector in order and returns the
// first one no metric is above.
func v4DistanceToMax(m map[string]string, eq [6]int) (eq1, eq2, eq3eq6, eq4 float64, ok bool) {
	eq3eq6Maxes, found := cvssV4MaxEQ3Composed[eq[2]][eq[5]]
	if !found {
		return 0, 0, 0, 0, false
	}
	for _, f1 := range cvssV4MaxEQ1Composed[eq[0]] {
		for _, f2 := range cvssV4MaxEQ2Composed[eq[1]] {
			for _, f3 := range eq3eq6Maxes {
				for _, f4 := range cvssV4MaxEQ4Composed[eq[3]] {
					max := map[string]string{}
					for _, frag := range []string{f1, f2, f3, f4} {
						for k, v := range parseV4Fragment(frag) {
							max[k] = v
						}
					}
					d1, ok1 := v4Distance(m, max, []v4MetricRef{
						{"AV", cvssV4AVLevels}, {"PR", cvssV4PRLevels}, {"UI", cvssV4UILevels},
					})
					d2, ok2 := v4Distance(m, max, []v4MetricRef{
						{"AC", cvssV4ACLevels}, {"AT", cvssV4ATLevels},
					})
					d3, ok3 := v4Distance(m, max, []v4MetricRef{
						{"VC", cvssV4VLevels}, {"VI", cvssV4VLevels}, {"VA", cvssV4VLevels},
						{"CR", cvssV4CRIRLevels}, {"IR", cvssV4CRIRLevels}, {"AR", cvssV4CRIRLevels},
					})
					d4, ok4 := v4Distance(m, max, []v4MetricRef{
						{"SC", cvssV4SCLevels}, {"SI", cvssV4SIALevels}, {"SA", cvssV4SIALevels},
					})
					if !ok1 || !ok2 || !ok3 || !ok4 {
						continue
					}
					if d1 < 0 || d2 < 0 || d3 < 0 || d4 < 0 {
						continue
					}
					return d1, d2, d3, d4, true
				}
			}
		}
	}
	return 0, 0, 0, 0, false
}

// v4Distance sums (selected level - max level) over the metric pairs. ok is
// false when a metric is missing from either side; a negative sum means the
// composition is more severe than the selected vector and must be skipped.
func v4Distance(selected, max map[string]string, refs []v4MetricRef) (float64, bool) {
	sum := 0.0
	for _, ref := range refs {
		a, okA := ref.levels[selected[ref.metric]]
		b, okB := ref.levels[max[ref.metric]]
		if !okA || !okB {
			return 0, false
		}
		sum += a - b
	}
	return sum, true
}

// parseV4Fragment parses one "AV:N/PR:N/" style composition fragment.
func parseV4Fragment(s string) map[string]string {
	out := map[string]string{}
	for _, part := range strings.Split(s, "/") {
		if part == "" {
			continue
		}
		kv := strings.SplitN(part, ":", 2)
		if len(kv) != 2 {
			continue
		}
		out[strings.ToUpper(kv[0])] = strings.ToUpper(kv[1])
	}
	return out
}
