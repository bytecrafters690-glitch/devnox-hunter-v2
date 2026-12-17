package traffic

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// A capture tag sent through the real recording proxy never reaches the target,
// is stripped from the recorded exchange, and resolves to that exchange's id.
// A tag the proxy does not know, or one whose request is sent twice, binds
// nothing and does not panic.
func TestCaptureTagBindsRecordedExchange(t *testing.T) {
	tr, _, proxyURL := startProxy(t)

	var mu sync.Mutex
	seen := map[string]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen[r.URL.Path] = r.Header.Get(captureTagHeader)
		mu.Unlock()
		_, _ = io.WriteString(w, "ok "+r.URL.Path)
	}))
	defer srv.Close()
	c := proxyClient(t, tr, proxyURL)

	send := func(path, tag string) {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, srv.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if tag != "" {
			req.Header.Set(captureTagHeader, tag)
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s: %d", path, resp.StatusCode)
		}
	}

	tag, err := tr.CaptureTag()
	if err != nil {
		t.Fatal(err)
	}
	defer tr.ReleaseCaptureTag(tag)
	send("/tagged", tag)

	id, ok := tr.ExchangeIDForTag(tag, 5*time.Second)
	if !ok || id == "" {
		t.Fatalf("tag did not resolve to an exchange id (ok=%v id=%q)", ok, id)
	}
	mu.Lock()
	got := seen["/tagged"]
	mu.Unlock()
	if got != "" {
		t.Fatalf("target saw the capture tag %q", got)
	}
	reqText, _, err := tr.Get(id)
	if err != nil {
		t.Fatalf("recorded exchange %q unreadable: %v", id, err)
	}
	if strings.Contains(strings.ToLower(reqText), strings.ToLower(captureTagHeader)) {
		t.Fatalf("recorded request still carries the capture tag:\n%s", reqText)
	}

	// A tag the proxy does not know is stripped but binds nothing, and a
	// registered tag used twice keeps the first exchange.
	send("/forged", strings.Repeat("ab", 16))
	if _, ok := tr.ExchangeIDForTag(strings.Repeat("ab", 16), 100*time.Millisecond); ok {
		t.Fatal("an unregistered tag resolved to an exchange")
	}
	again, err := tr.CaptureTag()
	if err != nil {
		t.Fatal(err)
	}
	defer tr.ReleaseCaptureTag(again)
	send("/first", again)
	first, ok := tr.ExchangeIDForTag(again, 5*time.Second)
	if !ok {
		t.Fatal("first use of a tag did not resolve")
	}
	send("/second", again)
	if got, ok := tr.ExchangeIDForTag(again, 0); !ok || got != first {
		t.Fatalf("reused tag resolved to %q (ok=%v), want the first exchange %q", got, ok, first)
	}

	// An unrecorded request (proxy bypassed) leaves the tag unresolved: the
	// client's wait expires instead of binding a wrong id.
	direct := &http.Client{Timeout: 5 * time.Second}
	orphan, err := tr.CaptureTag()
	if err != nil {
		t.Fatal(err)
	}
	defer tr.ReleaseCaptureTag(orphan)
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/direct", nil)
	req.Header.Set(captureTagHeader, orphan)
	resp, err := direct.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if id, ok := tr.ExchangeIDForTag(orphan, 100*time.Millisecond); ok {
		t.Fatalf("an unrecorded request resolved to %q", id)
	}
}
