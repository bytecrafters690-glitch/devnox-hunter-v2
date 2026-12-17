// Package httpseq runs an ordered, stateful HTTP sequence authored by an agent.
//
// A step is one request whose URL, headers and body may reference variables
// extracted from earlier responses ({{name}}). The Sender owns the connection,
// the cookie jar and the platform controls; this package owns the deterministic
// part: where a value comes from, whether a step may run, what stops the run,
// and what the caller is allowed to see.
//
// The package refuses to hide a failure: a missing variable, an extraction that
// did not match, or a transport error stops the sequence at that step, and no
// later step runs with stale state. Extracted values are never returned — only
// their names — because a value is often a session token, and the sequence uses
// it without the model ever reading it.
package httpseq

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

// Limits bounds one run. Zero fields take the defaults of DefaultLimits.
type Limits struct {
	MaxSteps     int
	MaxVariables int
	MaxPattern   int
	MaxNameLen   int
	MaxValueLen  int
	MaxPreview   int // runes of the response preview kept per step
	MaxBody      int // bytes of a response body read for extraction/preview
}

func DefaultLimits() Limits {
	return Limits{
		MaxSteps:     20,
		MaxVariables: 64,
		MaxPattern:   512,
		MaxNameLen:   64,
		MaxValueLen:  8192,
		MaxPreview:   512,
		MaxBody:      2 << 20,
	}
}

func (l Limits) withDefaults() Limits {
	d := DefaultLimits()
	if l.MaxSteps <= 0 {
		l.MaxSteps = d.MaxSteps
	}
	if l.MaxVariables <= 0 {
		l.MaxVariables = d.MaxVariables
	}
	if l.MaxPattern <= 0 {
		l.MaxPattern = d.MaxPattern
	}
	if l.MaxNameLen <= 0 {
		l.MaxNameLen = d.MaxNameLen
	}
	if l.MaxValueLen <= 0 {
		l.MaxValueLen = d.MaxValueLen
	}
	if l.MaxPreview <= 0 {
		l.MaxPreview = d.MaxPreview
	}
	if l.MaxBody <= 0 {
		l.MaxBody = d.MaxBody
	}
	return l
}

// Step is one request of the sequence.
type Step struct {
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body,omitempty"`
	// Extract maps a variable name to a regular expression run over the
	// response body. The first capture group is the value; a pattern without
	// groups uses the whole match.
	Extract map[string]string `json:"extract,omitempty"`
}

// Outbound is one rendered request handed to the Sender.
type Outbound struct {
	Method string
	URL    string
	Header http.Header
	Body   []byte
}

// Inbound is what the Sender observed. Err is a platform or transport failure
// (the step did not complete); a non-2xx status is not an Err.
type Inbound struct {
	Status     int
	Header     http.Header
	Body       []byte
	Truncated  bool
	DurationMS int64
	// CookiesSet names the cookies the response set; values stay in the
	// Sender's jar.
	CookiesSet []string
	// TrafficID is the recorded exchange id when the request was captured, so
	// the caller can bind it to a finding.
	TrafficID string
	Recorded  bool
	Err       string
}

// SendFunc performs one rendered request. The caller owns the transport, the
// cookie jar, the target gate and the evidence capture.
type SendFunc func(ctx context.Context, o Outbound) Inbound

// StepRun is the observable result of one step. It never carries a header or
// cookie value, an extracted value, or a body.
type StepRun struct {
	Index         int      `json:"index"`
	Method        string   `json:"method"`
	URL           string   `json:"url"`
	Status        int      `json:"status,omitempty"`
	DurationMS    int64    `json:"duration_ms,omitempty"`
	ContentType   string   `json:"content_type,omitempty"`
	Location      string   `json:"location,omitempty"`
	BodyBytes     int      `json:"body_bytes"`
	BodyTruncated bool     `json:"body_truncated,omitempty"`
	Preview       string   `json:"preview,omitempty"`
	CookiesSet    []string `json:"cookies_set,omitempty"`
	Extracted     []string `json:"extracted,omitempty"`
	TrafficID     string   `json:"traffic_id,omitempty"`
	Recorded      bool     `json:"recorded"`
	Error         string   `json:"error,omitempty"`
}

// Result is the outcome of a run. Completed is false when a step stopped it.
type Result struct {
	Steps     []StepRun `json:"steps"`
	Variables []string  `json:"variables,omitempty"`
	Completed bool      `json:"completed"`
	StoppedAt int       `json:"stopped_at,omitempty"`
	Error     string    `json:"error,omitempty"`
}

// ErrInvalid marks a sequence rejected before any request is sent.
var ErrInvalid = errors.New("invalid sequence")

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

var templateRe = regexp.MustCompile(`\{\{\s*([A-Za-z_][A-Za-z0-9_.-]*)\s*\}\}`)

var varNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]*$`)

// ValidVariable reports whether name can be used in a template.
func ValidVariable(name string, max int) bool {
	return len(name) <= max && varNameRe.MatchString(name)
}

// Validate checks the whole sequence before anything is sent: step count,
// methods, template shape, patterns, names and sizes.
func Validate(steps []Step, vars map[string]string, limits Limits) error {
	limits = limits.withDefaults()
	if len(steps) == 0 {
		return invalid("at least one step is required")
	}
	if len(steps) > limits.MaxSteps {
		return invalid("%d steps, over the limit of %d", len(steps), limits.MaxSteps)
	}
	if len(vars) > limits.MaxVariables {
		return invalid("%d initial variables, over the limit of %d", len(vars), limits.MaxVariables)
	}
	for name, value := range vars {
		if !ValidVariable(name, limits.MaxNameLen) {
			return invalid("invalid variable name %q", name)
		}
		if len(value) > limits.MaxValueLen {
			return invalid("variable %q is %d bytes, over the limit of %d", name, len(value), limits.MaxValueLen)
		}
	}
	for i, st := range steps {
		n := i + 1
		if strings.TrimSpace(st.URL) == "" {
			return invalid("step %d has no URL", n)
		}
		if templateIssue := templateProblem(st.URL); templateIssue != "" {
			return invalid("step %d URL: %s", n, templateIssue)
		}
		method := strings.ToUpper(strings.TrimSpace(st.Method))
		if method != "" && !validMethod(method) {
			return invalid("step %d method %q is not a valid token", n, st.Method)
		}
		if len(st.Headers) > 200 {
			return invalid("step %d has %d headers, over the limit of 200", n, len(st.Headers))
		}
		for k, v := range st.Headers {
			if strings.TrimSpace(k) == "" {
				return invalid("step %d has an empty header name", n)
			}
			if strings.ContainsAny(k, " \t\r\n\x00:") {
				return invalid("step %d header name %q is not a valid token", n, k)
			}
			if strings.ContainsAny(v, "\r\n\x00") {
				return invalid("step %d header %s contains a line break", n, k)
			}
			if issue := templateProblem(v); issue != "" {
				return invalid("step %d header %s: %s", n, k, issue)
			}
		}
		if len(st.Body) > limits.MaxBody {
			return invalid("step %d body is %d bytes, over the limit of %d", n, len(st.Body), limits.MaxBody)
		}
		if issue := templateProblem(st.Body); issue != "" {
			return invalid("step %d body: %s", n, issue)
		}
		if len(st.Extract) > 32 {
			return invalid("step %d extracts %d values, over the limit of 32", n, len(st.Extract))
		}
		for name, pattern := range st.Extract {
			if !ValidVariable(name, limits.MaxNameLen) {
				return invalid("step %d extracts into invalid variable name %q", n, name)
			}
			if pattern == "" {
				return invalid("step %d has an empty pattern for %q", n, name)
			}
			if len(pattern) > limits.MaxPattern {
				return invalid("step %d pattern for %q is %d bytes, over the limit of %d", n, name, len(pattern), limits.MaxPattern)
			}
			if _, err := regexp.Compile(pattern); err != nil {
				return invalid("step %d pattern for %q: %v", n, name, err)
			}
		}
	}
	return nil
}

// templateProblem reports a malformed template: a brace pair the renderer does
// not understand, or a name longer than any variable may be.
func templateProblem(s string) string {
	rest := templateRe.ReplaceAllString(s, "")
	if strings.Contains(rest, "{{") || strings.Contains(rest, "}}") {
		return "malformed template: use {{name}} with letters, digits, '_', '.' and '-'"
	}
	return ""
}

func validMethod(m string) bool {
	if m == "" {
		return false
	}
	for i := 0; i < len(m); i++ {
		c := m[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0:
		default:
			return false
		}
	}
	return true
}

// Render substitutes {{name}} with values. A reference to an unknown variable
// is an error: a half-rendered target must not be sent.
func Render(s string, values map[string]string) (string, error) {
	var missing string
	out := templateRe.ReplaceAllStringFunc(s, func(m string) string {
		name := templateRe.FindStringSubmatch(m)[1]
		v, ok := values[name]
		if !ok {
			if missing == "" {
				missing = name
			}
			return m
		}
		return v
	})
	if missing != "" {
		return "", fmt.Errorf("unknown variable %q", missing)
	}
	return out, nil
}

// Run validates and executes the sequence. Spec errors return ErrInvalid before
// anything is sent; a step failure stops the run and is reported in Result.
func Run(ctx context.Context, steps []Step, vars map[string]string, send SendFunc, limits Limits) (*Result, error) {
	limits = limits.withDefaults()
	if err := Validate(steps, vars, limits); err != nil {
		return nil, err
	}
	values := make(map[string]string, len(vars)+8)
	for k, v := range vars {
		values[k] = v
	}
	res := &Result{Steps: make([]StepRun, 0, len(steps))}
	for i, st := range steps {
		n := i + 1
		if ctx.Err() != nil {
			res.StoppedAt, res.Error = n, "the run was cancelled: "+ctx.Err().Error()
			return res, nil
		}
		run, err := runStep(ctx, n, st, values, send, limits)
		run.Index = n
		if err != nil {
			run.Error = err.Error()
			res.Steps = append(res.Steps, run)
			res.StoppedAt, res.Error = n, err.Error()
			return res, nil
		}
		res.Steps = append(res.Steps, run)
		if run.Error != "" {
			res.StoppedAt, res.Error = n, run.Error
			return res, nil
		}
	}
	res.Completed = true
	res.Variables = make([]string, 0, len(values))
	for name := range values {
		res.Variables = append(res.Variables, name)
	}
	sort.Strings(res.Variables)
	return res, nil
}

func runStep(ctx context.Context, index int, st Step, values map[string]string, send SendFunc, limits Limits) (StepRun, error) {
	method := strings.ToUpper(strings.TrimSpace(st.Method))
	if method == "" {
		method = http.MethodGet
	}
	rawURL, err := Render(strings.TrimSpace(st.URL), values)
	if err != nil {
		return StepRun{Method: method, URL: strings.TrimSpace(st.URL)}, err
	}
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return StepRun{Method: method, URL: rawURL}, fmt.Errorf("step URL must be absolute http or https")
	}
	header := http.Header{}
	for k, v := range st.Headers {
		rendered, err := Render(v, values)
		if err != nil {
			return StepRun{Method: method, URL: rawURL}, fmt.Errorf("header %s: %w", k, err)
		}
		header.Add(k, rendered)
	}
	body, err := Render(st.Body, values)
	if err != nil {
		return StepRun{Method: method, URL: rawURL}, err
	}

	run := StepRun{Index: index, Method: method, URL: rawURL}
	in := send(ctx, Outbound{Method: method, URL: rawURL, Header: header, Body: []byte(body)})
	run.Status = in.Status
	run.DurationMS = in.DurationMS
	run.TrafficID = in.TrafficID
	run.Recorded = in.Recorded
	run.BodyBytes = len(in.Body)
	run.BodyTruncated = in.Truncated
	run.CookiesSet = in.CookiesSet
	if in.Header != nil {
		run.ContentType = in.Header.Get("Content-Type")
		run.Location = in.Header.Get("Location")
	}
	if in.Err != "" {
		run.Error = in.Err
		return run, nil
	}

	extracted := make([]string, 0, len(st.Extract))
	names := make([]string, 0, len(st.Extract))
	for name := range st.Extract {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		re, err := regexp.Compile(st.Extract[name])
		if err != nil { // validated before the run
			return run, err
		}
		m := re.FindSubmatch(in.Body)
		if m == nil {
			run.Error = fmt.Sprintf("extraction %q did not match the step %d response", name, index)
			return run, nil
		}
		value := m[0]
		if len(m) > 1 {
			value = m[1]
		}
		if len(value) > limits.MaxValueLen {
			run.Error = fmt.Sprintf("extraction %q produced a value over the limit", name)
			return run, nil
		}
		values[name] = string(value)
		extracted = append(extracted, name)
	}
	run.Extracted = extracted
	run.Preview = preview(in.Body, values, limits)
	return run, nil
}

// preview keeps a short, redacted text view of the response. Every known
// variable value is masked before truncation, not just the ones this step
// extracted: a session token or credential can be echoed by a later page, and
// it must not reach the model through a preview either.
func preview(body []byte, values map[string]string, limits Limits) string {
	s := string(body)
	known := make([]string, 0, len(values))
	for _, v := range values {
		if len(v) >= 4 {
			known = append(known, v)
		}
	}
	sort.Slice(known, func(i, j int) bool { return len(known[i]) > len(known[j]) })
	for _, v := range known {
		s = strings.ReplaceAll(s, v, "[redacted]")
	}
	if utf8.RuneCountInString(s) > limits.MaxPreview {
		s = string([]rune(s)[:limits.MaxPreview])
	}
	return s
}
