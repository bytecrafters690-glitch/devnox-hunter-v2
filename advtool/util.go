package advtool

import (
	"bytes"
	"encoding/base64"
	"regexp"
	"strings"
	"sync"
)

// truncate shortens s to at most n runes and appends an ellipsis when cut.
func truncate(s string, n int) string {
	if n <= 0 {
		return ""
	}
	if len(s) <= n {
		return s
	}
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

func base64URLDecode(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
}

// boundedBuffer keeps at most limit bytes and counts the rest as truncated. It
// never blocks the child: Write always reports success.
type boundedBuffer struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func newBoundedBuffer(limit int) *boundedBuffer { return &boundedBuffer{limit: limit} }

func (b *boundedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.buf.Len() >= b.limit {
		b.truncated = true
		return len(p), nil
	}
	room := b.limit - b.buf.Len()
	if len(p) > room {
		b.buf.Write(p[:room])
		b.truncated = true
		return len(p), nil
	}
	b.buf.Write(p)
	return len(p), nil
}

func (b *boundedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	s := b.buf.String()
	if b.truncated {
		s += "\n[output truncated]"
	}
	return s
}

var (
	jwtTokenRe   = regexp.MustCompile(`[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*`)
	passwordRe   = regexp.MustCompile(`(?i)(password|pass|secret)(\s*[:=]\s*)("[^"]*"|\S+)`)
	redactedMark = "[redacted]"
)

// redactOutput removes credentials that a tool may echo to its console: JWT
// values and password/secret assignments. Tool-specific adapters additionally
// never persist raw artifacts.
func redactOutput(s string) string {
	if s == "" {
		return ""
	}
	s = jwtTokenRe.ReplaceAllStringFunc(s, maskToken)
	s = passwordRe.ReplaceAllStringFunc(s, func(m string) string {
		sub := passwordRe.FindStringSubmatch(m)
		if len(sub) != 4 {
			return m
		}
		return sub[1] + sub[2] + redactedMark
	})
	return s
}

// maskedArgv returns the command for display, with JWT-shaped arguments masked.
func maskedArgv(argv []string) []string {
	if len(argv) == 0 {
		return nil
	}
	out := make([]string, len(argv))
	for i, a := range argv {
		if jwtRe.MatchString(a) {
			out[i] = maskToken(a)
		} else {
			out[i] = a
		}
	}
	return out
}

// boundedMap copies key/value pairs returned by tools, dropping entries whose
// rendered length would make a stored result row unbounded.
func copySummary(in map[string]any, maxItems int) map[string]any {
	if in == nil {
		return map[string]any{}
	}
	out := make(map[string]any, len(in))
	n := 0
	for k, v := range in {
		if n >= maxItems {
			out["truncated"] = true
			break
		}
		out[k] = v
		n++
	}
	return out
}
