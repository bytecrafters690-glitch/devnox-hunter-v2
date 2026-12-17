package cvekb

import (
	"regexp"
	"strings"
)

// verTokenRe splits a version into alternating numeric and alphabetic runs, so
// "2.4.49", "9.7p1", "2.0-beta9" and "2023.05.3" compare by their parts instead
// of as strings.
var verTokenRe = regexp.MustCompile(`[0-9]+|[A-Za-z]+`)

func verTokens(v string) []string {
	return verTokenRe.FindAllString(strings.ToLower(strings.TrimSpace(v)), -1)
}

// Compare orders two version strings. It is deterministic and total (never
// equal for different inputs unless their tokens are equal). Missing trailing
// parts are treated as a release: "1.2" > "1.2-rc1" but "1.2" < "1.2.1".
func Compare(a, b string) int {
	ta, tb := verTokens(a), verTokens(b)
	n := len(ta)
	if len(tb) > n {
		n = len(tb)
	}
	for i := 0; i < n; i++ {
		if i >= len(ta) {
			return -trailingOrder(tb[i:])
		}
		if i >= len(tb) {
			return trailingOrder(ta[i:])
		}
		na, nb := isNum(ta[i]), isNum(tb[i])
		switch {
		case na && nb:
			if c := cmpNum(ta[i], tb[i]); c != 0 {
				return c
			}
		case !na && !nb:
			if c := strings.Compare(ta[i], tb[i]); c != 0 {
				return c
			}
		case na:
			// Numeric part is a release; an alphabetic part is a pre-release tag.
			return 1
		default:
			return -1
		}
	}
	return 0
}

// trailingOrder orders the extra tokens of the longer version: trailing zeros
// are equal (2.15 == 2.15.0), a non-zero numeric token is a later release
// (larger), and an alphabetic first token ("rc", "beta") is a pre-release
// (smaller).
func trailingOrder(rest []string) int {
	for _, tok := range rest {
		switch {
		case isNum(tok):
			if strings.Trim(tok, "0") != "" {
				return 1
			}
		default:
			return -1
		}
	}
	return 0
}

func isNum(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}

func cmpNum(a, b string) int {
	a = strings.TrimLeft(a, "0")
	b = strings.TrimLeft(b, "0")
	if len(a) != len(b) {
		if len(a) < len(b) {
			return -1
		}
		return 1
	}
	return strings.Compare(a, b)
}

// InRange reports whether version falls inside one of the affected ranges:
// introduced (inclusive, empty = unbounded) <= version < fixed (exclusive,
// empty = still affected).
func InRange(version string, ranges []Range) (bool, bool) {
	if strings.TrimSpace(version) == "" || len(ranges) == 0 {
		return false, false
	}
	for _, r := range ranges {
		if r.Introduced != "" && Compare(version, r.Introduced) < 0 {
			continue
		}
		if r.Fixed != "" && Compare(version, r.Fixed) >= 0 {
			continue
		}
		return true, true
	}
	return false, true
}
