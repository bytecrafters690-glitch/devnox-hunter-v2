// Package covsched implements the vuln-class coverage scheduler (Step 14).
// Deterministic per-endpoint × vuln-class prioritisation: high-value classes
// first, dead-end pruning, pending-state tracking.
package covsched

import "sort"

// ClassPriority ranks vuln classes for scheduling. Higher = earlier.
// High-value injection/auth classes first; low-signal exposure classes last.
var ClassPriority = map[string]int{
	// critical injection / auth
	"sqli": 100, "xss": 95, "ssrf": 95, "rce": 100, "cmdi": 98,
	"auth_bypass": 97, "idor": 96, "bola": 96, "jwt": 90,
	"xxe": 90, "ssti": 88, "deserialization": 88, "lfi": 85,
	// business / logic
	"mass_assignment": 80, "hpp": 78, "open_redirect": 70,
	"crlf": 65, "csrf": 60, "cache_poison": 55,
	// info / exposure
	"cors": 50, "graphql_introspect": 45, "exposure": 40,
	"subdomain_takeover": 35, "secret_validation": 30,
	"prototype_pollution": 42, "sqli_error": 92,
}

// DefaultClassList is the canonical class set used when seeding coverage.
var DefaultClassList = []string{
	"sqli", "xss", "ssrf", "rce", "cmdi", "auth_bypass", "idor", "bola",
	"jwt", "xxe", "ssti", "deserialization", "lfi", "mass_assignment",
	"hpp", "open_redirect", "crlf", "csrf", "cache_poison", "cors",
	"graphql_introspect", "exposure", "subdomain_takeover",
	"secret_validation", "prototype_pollution", "sqli_error",
}

// Priority returns the scheduling priority for a class (0 if unknown).
func Priority(class string) int { return ClassPriority[class] }

// EndpointCell is a (endpoint, class) work item.
type EndpointCell struct {
	AssetID   int64  `json:"asset_id"`
	Endpoint  string `json:"endpoint"`
	VulnClass string `json:"vuln_class"`
	Priority  int    `json:"priority"`
	State     string `json:"state"`
}

// Plan produces a deterministic schedule: pending cells sorted by class
// priority desc, then endpoint asc. Cells in terminal states
// (hit/exhausted/skipped) are excluded — dead-end pruning.
func Plan(cells []EndpointCell, limit int) []EndpointCell {
	var pending []EndpointCell
	for _, c := range cells {
		switch c.State {
		case "hit", "exhausted", "skipped":
			continue // terminal — pruned
		}
		pending = append(pending, c)
	}
	sort.SliceStable(pending, func(i, j int) bool {
		if pending[i].Priority != pending[j].Priority {
			return pending[i].Priority > pending[j].Priority
		}
		if pending[i].Endpoint != pending[j].Endpoint {
			return pending[i].Endpoint < pending[j].Endpoint
		}
		return pending[i].VulnClass < pending[j].VulnClass
	})
	if limit > 0 && len(pending) > limit {
		pending = pending[:limit]
	}
	return pending
}

// CoverageGap reports classes never attempted on any endpoint.
func CoverageGap(scheduledClasses []string, attempted map[string]bool) []string {
	var gaps []string
	for _, c := range scheduledClasses {
		if !attempted[c] {
			gaps = append(gaps, c)
		}
	}
	return gaps
}
