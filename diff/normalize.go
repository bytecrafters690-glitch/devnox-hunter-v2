package diff

// Normalizer canonicalizes response bodies before comparison so per-request
// noise (CSRF tokens, timestamps, nonces, request ids, session tokens, content
// hashes) does not masquerade as an identity difference. It is deliberately
// conservative: only values that are unambiguously volatile are replaced;
// everything else stays byte-identical.

import (
	"regexp"
	"strings"
)

// volatileField matches key/value pairs whose key names a volatile field, in
// JSON ("key":"value"), form (&key=value), HTML hidden inputs
// (name="key" value="..." handled separately) and query strings.
// volatileField matches key names of volatile fields. It is a substring match
// on the lowercased-insensitive key, so only terms that cannot collide with
// ordinary field names are listed: bare "sig"/"sess"/"id" are excluded —
// "design"/"assess"/"id" are signal, not noise.
var volatileField = regexp.MustCompile(`(?i)(csrf[a-z0-9_]*|xsrf[a-z0-9_]*|nonce|authenticity_token|request_?id|trace_?id|x-request-id|session_?id|_?token|access_?token|id_?token|bearer|jwt|signature|hash|checksum|etag|last-?modified)`)

// keyValue matches "key":"value" and key="value" pairs (quoted values only;
// unquoted form fields are covered by volatilePair). RE2 has no backrefs, so
// the quotes are matched independently — canonical output does not preserve
// the original quoting anyway.
var keyValue = regexp.MustCompile(`["']?([A-Za-z0-9_.\-]{2,40})["']?\s*[:=]\s*["']([^"'\r\n]{4,512})["']`)

var (
	uuidRe   = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	hexRe    = regexp.MustCompile(`\b[0-9a-fA-F]{16,}\b`)
	epochRe  = regexp.MustCompile(`\b1[5-9][0-9]{8}(?:[0-9]{3})?\b`) // ~2017-2038 epoch s/ms/us
	b64Re    = regexp.MustCompile(`\b[A-Za-z0-9+/]{32,}={0,2}\b`)
	dateRe   = regexp.MustCompile(`\b(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun), \d{2} [A-Z][a-z]{2} \d{4} [0-9:]{8} GMT\b`)
	// pairKV matches unquoted key=value form fields (?a=1&b=2, ;a=1, leading).
	pairKV = regexp.MustCompile(`(?i)([?&;\s]|^)([A-Za-z0-9_.\-]{2,40})=([^&\s"']{4,512})`)
)

// Normalize returns a canonical form of body: volatile values replaced by
// stable placeholders, nothing else touched. Safe on binary-ish input (it
// only rewrites ASCII runs).
func Normalize(body []byte) []byte {
	if len(body) == 0 {
		return body
	}
	s := string(body)

	// 1. Keyed volatile fields — JSON, form, query and header-ish text.
	s = keyValue.ReplaceAllStringFunc(s, func(m string) string {
		sub := keyValue.FindStringSubmatch(m)
		if len(sub) < 3 {
			return m
		}
		if volatileField.MatchString(sub[1]) {
			return sub[1] + `:"<VOLATILE>"`
		}
		return m
	})
	// key=value form (unquoted values) — same volatile-key rule as keyValue.
	s = pairKV.ReplaceAllStringFunc(s, func(m string) string {
		sub := pairKV.FindStringSubmatch(m)
		if len(sub) < 4 {
			return m
		}
		if volatileField.MatchString(sub[2]) {
			return sub[1] + sub[2] + "=<VOLATILE>"
		}
		return m
	})

	// 2. Standalone volatile literals.
	s = uuidRe.ReplaceAllString(s, "<UUID>")
	s = hexRe.ReplaceAllString(s, "<HEX>")
	s = epochRe.ReplaceAllString(s, "<TS>")
	s = dateRe.ReplaceAllString(s, "<DATE>")
	s = b64Re.ReplaceAllString(s, "<B64>")
	// Client IPs are signal, not noise — deliberately NOT stripped.

	// 3. Collapse whitespace runs so formatting jitter does not score.
	return []byte(normalizeWhitespace(s))
}

// normalizeWhitespace trims each line and drops blank lines, preserving order.
// It does not reflow content — token streams stay comparable.
func normalizeWhitespace(s string) string {
	lines := strings.Split(s, "\n")
	out := make([]string, 0, len(lines))
	for _, ln := range lines {
		ln = strings.TrimSpace(ln)
		if ln != "" {
			out = append(out, ln)
		}
	}
	return strings.Join(out, "\n")
}

// keptHeaderNames are response headers compared pairwise. Hop-by-hop and
// per-request volatile headers (date, request ids, content-length) are
// excluded — they differ on every response by design.
var keptHeaderNames = []string{
	"content-type", "location", "www-authenticate", "x-frame-options",
	"content-security-policy", "strict-transport-security", "x-content-type-options",
	"cache-control", "server", "x-powered-by", "allow", "vary",
}

// CompareHeaders returns the names of kept headers whose values differ.
func CompareHeaders(a, b map[string][]string) []string {
	var delta []string
	for _, name := range keptHeaderNames {
		av := strings.Join(a[name], ",")
		bv := strings.Join(b[name], ",")
		if av != bv {
			delta = append(delta, name)
		}
	}
	return delta
}
