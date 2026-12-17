// Package flags provides opt-in feature flags for behaviours that shipped
// after the baseline (PART 5.3). Every flag has a registered default equal to
// the legacy/current behaviour; operators override via environment:
//
//	ARTEX_FLAGS="+postmortem_auto,-obs_retention"   // add/remove from defaults
//	ARTEX_FLAG_POSTMORTEM_AUTO=1                      // per-flag override
//
// Flag names are stable public surface — record changes in
// SURFACE-CHANGELOG.md. A flag may be removed one release after its default
// flips and parity is proven on the eval corpus.
package flags

import (
	"os"
	"strings"
	"sync"
)

type flagDef struct {
	def  bool
	desc string
}

// registry holds every known flag and its default. Adding a flag requires a
// SURFACE-CHANGELOG entry.
var registry = map[string]flagDef{
	// postmortem_auto: on task settle, run the eval-gated postmortem learner
	// automatically. Default off — legacy behaviour is the manual/on-demand
	// postmortem tool only.
	"postmortem_auto": {def: false, desc: "run postmortem learner automatically when a task settles"},
	// obs_retention: run the ARTEX_RETENTION_DAYS activity-prune sweep.
	// Default on — current behaviour; flag exists so operators can disable
	// pruning without unsetting the day count.
	"obs_retention": {def: true, desc: "activity retention sweep in runObsSweep"},
	// hardened_reports: serve GET /api/exploration/findings/hardened.
	// Default on — endpoint is additive; flag allows disabling without a deploy.
	"hardened_reports": {def: true, desc: "schema-gated hardened finding reports endpoint"},
}

var (
	once sync.Once
	over map[string]bool
)

// parseEnv resolves overrides from ARTEX_FLAGS and ARTEX_FLAG_<NAME> env vars.
// Pure function for testability; getenv abstracts os.LookupEnv.
func parseEnv(getenv func(string) (string, bool)) map[string]bool {
	out := map[string]bool{}
	if raw, ok := getenv("ARTEX_FLAGS"); ok {
		for _, spec := range strings.Split(raw, ",") {
			spec = strings.TrimSpace(spec)
			if spec == "" {
				continue
			}
			neg := strings.HasPrefix(spec, "-")
			pos := strings.HasPrefix(spec, "+")
			body := strings.TrimPrefix(strings.TrimPrefix(spec, "+"), "-")
			name := body
			val := true
			if i := strings.Index(body, "="); i >= 0 {
				name = body[:i]
				v := strings.ToLower(body[i+1:])
				val = v == "on" || v == "true" || v == "1" || v == "yes"
			}
			name = strings.TrimSpace(name)
			if _, ok := registry[name]; !ok {
				continue // unknown flags are ignored, never fatal
			}
			if neg {
				out[name] = false
			} else if pos || !strings.Contains(spec, "=") {
				out[name] = val
			} else {
				out[name] = val
			}
		}
	}
	// Per-flag env overrides win over ARTEX_FLAGS.
	for name := range registry {
		if v, ok := getenv("ARTEX_FLAG_" + strings.ToUpper(name)); ok {
			lv := strings.ToLower(strings.TrimSpace(v))
			out[name] = lv == "1" || lv == "true" || lv == "on" || lv == "yes"
		}
	}
	return out
}

func load() {
	over = parseEnv(os.LookupEnv)
}

// Enabled reports whether flag name is on. Unknown names return false.
func Enabled(name string) bool {
	once.Do(load)
	if v, ok := over[name]; ok {
		return v
	}
	if d, ok := registry[name]; ok {
		return d.def
	}
	return false
}

// Defaults returns the registered defaults (for diagnostics/tests).
func Defaults() map[string]bool {
	out := make(map[string]bool, len(registry))
	for k, d := range registry {
		out[k] = d.def
	}
	return out
}
