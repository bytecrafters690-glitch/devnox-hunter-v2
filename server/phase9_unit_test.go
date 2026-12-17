package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/httpseq"
)

func TestValidRelativeScanPath(t *testing.T) {
	valid := []string{".", "src", "a/b/c", `a\b`, "package-lock.json", ""}
	for _, p := range valid {
		if err := validRelativeScanPath(p); err != nil {
			t.Fatalf("valid path %q rejected: %v", p, err)
		}
	}
	invalid := []string{
		"/etc/passwd",
		`\\server\share`,
		`C:\Windows`,
		"c:relative",
		"a/../b",
		"a/..",
		"..",
		"a\x00b",
		strings.Repeat("a", 1025),
	}
	for _, p := range invalid {
		if err := validRelativeScanPath(p); err == nil {
			t.Fatalf("invalid path %q accepted", p)
		}
	}
}

func TestRedactURLMasksCredentials(t *testing.T) {
	cases := map[string]string{
		"":                                           "",
		"https://user:pass@example.com/x":            "https://%5Bredacted%5D@example.com/x",
		"https://example.com/x?token=abc&page=2":     "https://example.com/x?page=2&token=%5Bredacted%5D",
		"https://example.com/x?API_KEY=abc":          "https://example.com/x?API_KEY=%5Bredacted%5D",
		"https://example.com/x?filter=a":             "https://example.com/x?filter=a",
		"https://example.com/x?session=a&query=b":    "https://example.com/x?query=b&session=%5Bredacted%5D",
		"https://example.com/x?access_token=a&sig=b": "https://example.com/x?access_token=%5Bredacted%5D&sig=%5Bredacted%5D",
	}
	for in, want := range cases {
		if got := redactURL(in); got != want {
			t.Fatalf("redactURL(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSequenceHostsDedupesAndSkipsTemplates(t *testing.T) {
	steps := []httpseq.Step{
		{URL: "https://B.example.com/one"},
		{URL: "https://b.example.com/two"},
		{URL: "http://a.example.com:8080/three"},
		{URL: "  https://c.example.com/x  "},
		{URL: "{{base}}/login"},
		{URL: "not a url"},
	}
	got := sequenceHosts(steps)
	want := []string{"a.example.com", "b.example.com", "c.example.com"}
	if len(got) != len(want) {
		t.Fatalf("hosts = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("hosts = %v, want %v", got, want)
		}
	}
}

func TestCheckSequenceTargetsRejectsNonHTTPAndReportsStep(t *testing.T) {
	// With the target gate off (zero Task), only the absolute-http(s) rule applies.
	task := &Task{}
	steps := []httpseq.Step{{URL: "https://example.com/a"}, {URL: "ftp://example.com/file"}}
	msg, err := checkSequenceTargets(context.Background(), task, steps, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(msg, "step 2") {
		t.Fatalf("message = %q, want it to name step 2", msg)
	}

	// An unresolved templated URL is left to the run-time gate.
	msg, err = checkSequenceTargets(context.Background(), task, []httpseq.Step{{URL: "{{base}}/login"}}, nil)
	if err != nil || msg != "" {
		t.Fatalf("templated URL: msg=%q err=%v", msg, err)
	}
	// A rendered templated URL with an unknown variable that resolves to https is allowed.
	msg, err = checkSequenceTargets(context.Background(), task, []httpseq.Step{{URL: "https://{{host}}/login"}}, map[string]string{"host": "example.com"})
	if err != nil || msg != "" {
		t.Fatalf("renderable templated URL: msg=%q err=%v", msg, err)
	}
	// A templated URL that does not resolve to http(s) is refused.
	msg, err = checkSequenceTargets(context.Background(), task, []httpseq.Step{{URL: "x{{scheme}}//example.com"}}, map[string]string{"scheme": "yz"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if msg == "" {
		t.Fatal("templated non-http URL was accepted")
	}
}

func TestRedactSequenceSpecHidesSecrets(t *testing.T) {
	spec := json.RawMessage(`{
		"steps": [{
			"method": "POST",
			"url": "https://user:pw@example.com/login?token=abc&view=full",
			"headers": {"Authorization": "Bearer super-secret-token", "X-Api-Key": "k-123"},
			"body": "password=super-secret-token",
			"extract": {"csrf": "name=\"csrf\""}
		}],
		"timeout_ms": 7000
	}`)
	view := redactSequenceSpec(spec)
	if view["timeout_ms"] != 7000 {
		t.Fatalf("timeout = %v", view["timeout_ms"])
	}
	steps, ok := view["steps"].([]map[string]any)
	if !ok || len(steps) != 1 {
		t.Fatalf("steps = %#v", view["steps"])
	}
	st := steps[0]
	headers, _ := st["headers"].([]string)
	if len(headers) != 2 || headers[0] != "Authorization" || headers[1] != "X-Api-Key" {
		t.Fatalf("header names = %v", headers)
	}
	if st["headers_sealed"] != true || st["body_bytes"] != len("password=super-secret-token") {
		t.Fatalf("sealed=%v body_bytes=%v", st["headers_sealed"], st["body_bytes"])
	}
	if extract, _ := st["extract"].([]string); len(extract) != 1 || extract[0] != "csrf" {
		t.Fatalf("extract = %v", st["extract"])
	}
	url, _ := st["url"].(string)
	if strings.Contains(url, "abc") || strings.Contains(url, "pw") || !strings.Contains(url, "view=full") {
		t.Fatalf("url not redacted: %q", url)
	}
	raw, _ := json.Marshal(view)
	if strings.Contains(string(raw), "super-secret-token") || strings.Contains(string(raw), "k-123") {
		t.Fatalf("redacted view leaked a secret: %s", raw)
	}

	// An unreadable spec is reported, never partially exposed.
	bad := redactSequenceSpec(json.RawMessage(`{`))
	if bad["unreadable"] != true {
		t.Fatalf("bad spec view = %#v", bad)
	}
}

func TestSanitizeSequenceStepsKeepsOnlySafeFields(t *testing.T) {
	steps := []httpseq.StepRun{{
		Index: 1, Method: "POST", URL: "https://example.com/x?token=abc", Status: 302,
		DurationMS: 12, ContentType: "text/html", Location: "https://example.com/next?session=s1",
		BodyBytes: 42, BodyTruncated: true, Preview: "redacted preview",
		CookiesSet: []string{"sid"}, Extracted: []string{"csrf"}, TrafficID: "t-1", Recorded: true,
	}}
	out := sanitizeSequenceSteps(steps)
	if len(out) != 1 {
		t.Fatalf("n = %d", len(out))
	}
	st := out[0]
	if strings.Contains(st["url"].(string), "abc") || strings.Contains(st["location"].(string), "s1") {
		t.Fatalf("step URL/location leaked a secret: %v", st)
	}
	for _, k := range []string{"status", "duration_ms", "content_type", "body_bytes", "traffic_id", "recorded", "cookies_set", "extracted"} {
		if _, ok := st[k]; !ok {
			t.Fatalf("missing field %q in %v", k, st)
		}
	}
	if _, ok := st["headers"]; ok {
		t.Fatal("sanitized step carries headers")
	}
}

func TestDecodeStoredSequenceRoundTrip(t *testing.T) {
	spec := json.RawMessage(`{"steps":[{"method":"GET","url":"https://example.com/a","headers":{"X-Test":"1"},"body":"b","extract":{"v":"x"}}],"timeout_ms":5000}`)
	steps, timeoutMS, err := decodeStoredSequence(spec)
	if err != nil {
		t.Fatal(err)
	}
	if timeoutMS != 5000 || len(steps) != 1 {
		t.Fatalf("timeout=%d steps=%d", timeoutMS, len(steps))
	}
	if steps[0].Method != "GET" || steps[0].URL != "https://example.com/a" || steps[0].Headers["X-Test"] != "1" || steps[0].Extract["v"] != "x" {
		t.Fatalf("step = %+v", steps[0])
	}
	if _, _, err := decodeStoredSequence(json.RawMessage(`{`)); err == nil {
		t.Fatal("malformed spec decoded")
	}
}

func TestOperationJobViewShape(t *testing.T) {
	job := &db.OperationJob{ID: 7, TaskID: 3, Kind: db.OperationSecretScan, Target: ".", Status: db.OperationQueued, DedupKey: "secret_scan|."}
	view := operationJobView(job)
	if view["id"] != int64(7) || view["job_id"] != int64(7) || view["task_id"] != int64(3) {
		t.Fatalf("ids = %v", view)
	}
	if view["kind"] != db.OperationSecretScan || view["status"] != db.OperationQueued {
		t.Fatalf("kind/status = %v", view)
	}
	if _, ok := view["dedup_key"]; ok {
		t.Fatal("dedup key must stay internal")
	}
	for _, k := range []string{"created_at", "started_at", "completed_at", "result", "error", "progress"} {
		if _, ok := view[k]; !ok {
			t.Fatalf("missing %q in job view", k)
		}
	}
}
