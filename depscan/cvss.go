package depscan

import (
	"fmt"
	"math"
	"strconv"
	"strings"
)

// CVSSv3 is a parsed and scored CVSS v3.0/v3.1 base vector.
type CVSSv3 struct {
	Vector  string
	Version string // "3.0" or "3.1"
	Score   float64
}

var cvssV3Weights = map[string]map[string]float64{
	"AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
	"AC": {"L": 0.77, "H": 0.44},
	"UI": {"N": 0.85, "R": 0.62},
	"C":  {"H": 0.56, "L": 0.22, "N": 0.0},
	"I":  {"H": 0.56, "L": 0.22, "N": 0.0},
	"A":  {"H": 0.56, "L": 0.22, "N": 0.0},
}

// cvssV3ScopeWeights: PR weights depend on the scope metric.
var cvssV3ScopeWeights = map[string]map[string]float64{
	"U": {"N": 0.85, "L": 0.62, "H": 0.27},
	"C": {"N": 0.85, "L": 0.68, "H": 0.50},
}

// ParseCVSSV3Base parses a CVSS v3.0 or v3.1 base vector and computes its base
// score exactly as the FIRST specification defines (Roundup to one decimal).
// A missing "CVSS:3.x" prefix is accepted because advisories sometimes store
// the bare vector.
func ParseCVSSV3Base(vector string) (CVSSv3, error) {
	v := strings.TrimSpace(vector)
	if v == "" {
		return CVSSv3{}, fmt.Errorf("empty CVSS vector")
	}
	version := ""
	body := v
	up := strings.ToUpper(v)
	if strings.HasPrefix(up, "CVSS:") {
		parts := strings.SplitN(v, "/", 2)
		head := strings.ToUpper(parts[0])
		switch head {
		case "CVSS:3.0":
			version = "3.0"
		case "CVSS:3.1":
			version = "3.1"
		default:
			return CVSSv3{}, fmt.Errorf("not a CVSS v3 vector: %q", head)
		}
		if len(parts) < 2 {
			return CVSSv3{}, fmt.Errorf("CVSS vector has no metrics")
		}
		body = parts[1]
	}

	metrics := map[string]string{}
	for _, comp := range strings.Split(body, "/") {
		comp = strings.TrimSpace(comp)
		if comp == "" {
			continue
		}
		kv := strings.SplitN(comp, ":", 2)
		if len(kv) != 2 || kv[0] == "" || kv[1] == "" {
			return CVSSv3{}, fmt.Errorf("malformed CVSS component %q", comp)
		}
		metrics[strings.ToUpper(kv[0])] = strings.ToUpper(kv[1])
	}

	for _, key := range []string{"AV", "AC", "PR", "UI", "S", "C", "I", "A"} {
		if _, ok := metrics[key]; !ok {
			return CVSSv3{}, fmt.Errorf("CVSS vector is missing %s", key)
		}
	}
	scope := metrics["S"]
	if scope != "U" && scope != "C" {
		return CVSSv3{}, fmt.Errorf("invalid scope %q", metrics["S"])
	}

	weight := func(metric string) (float64, error) {
		if metric == "PR" {
			w, ok := cvssV3ScopeWeights[scope][metrics["PR"]]
			if !ok {
				return 0, fmt.Errorf("invalid PR %q", metrics["PR"])
			}
			return w, nil
		}
		w, ok := cvssV3Weights[metric][metrics[metric]]
		if !ok {
			return 0, fmt.Errorf("invalid %s %q", metric, metrics[metric])
		}
		return w, nil
	}

	av, err := weight("AV")
	if err != nil {
		return CVSSv3{}, err
	}
	ac, err := weight("AC")
	if err != nil {
		return CVSSv3{}, err
	}
	pr, err := weight("PR")
	if err != nil {
		return CVSSv3{}, err
	}
	ui, err := weight("UI")
	if err != nil {
		return CVSSv3{}, err
	}
	c, err := weight("C")
	if err != nil {
		return CVSSv3{}, err
	}
	i, err := weight("I")
	if err != nil {
		return CVSSv3{}, err
	}
	a, err := weight("A")
	if err != nil {
		return CVSSv3{}, err
	}

	iss := 1 - ((1 - c) * (1 - i) * (1 - a))
	var impact float64
	if scope == "C" {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	} else {
		impact = 6.42 * iss
	}
	exploitability := 8.22 * av * ac * pr * ui

	score := 0.0
	switch {
	case impact <= 0:
		score = 0
	case scope == "C":
		score = roundUp(math.Min(1.08*(impact+exploitability), 10))
	default:
		score = roundUp(math.Min(impact+exploitability, 10))
	}

	if version == "" {
		// A bare vector is almost always 3.1 in advisories; the score is
		// identical between 3.0 and 3.1 for the base metrics.
		version = "3.1"
	}
	return CVSSv3{Vector: v, Version: version, Score: score}, nil
}

// roundUp implements the FIRST specification's Roundup: the smallest number
// with one decimal place equal to or above x.
func roundUp(x float64) float64 {
	i := int(math.Round(x * 100000))
	if i%10000 == 0 {
		return float64(i) / 100000
	}
	return float64(i/10000+1) / 10
}

// Rating maps a CVSS base score to the findings severity vocabulary. 0.0 is
// "none" (CVSS), which the findings table does not store as a severity.
func Rating(score float64) string {
	switch {
	case score >= 9.0:
		return "critical"
	case score >= 7.0:
		return "high"
	case score >= 4.0:
		return "medium"
	case score > 0:
		return "low"
	default:
		return "none"
	}
}

// parseScore accepts a numeric score ("9.8") as well as a vector.
func parseScore(raw string) (float64, bool) {
	f, err := strconv.ParseFloat(strings.TrimSpace(raw), 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) || f < 0 || f > 10 {
		return 0, false
	}
	return f, true
}
