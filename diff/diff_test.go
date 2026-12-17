package diff

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/verification"
)

func TestNormalizeStripsVolatile(t *testing.T) {
	body := []byte(`{"csrfmiddlewaretoken":"abc123xyz","user":"admin","ts":1700000000,"id":"3fa85f64-5717-4562-b3fc-2c963f66afa6","hash":"0123456789abcdef0123456789abcdef","fingerprint":"0123456789abcdef0123456789abcdef"}`)
	out := string(Normalize(body))
	for _, gone := range []string{"abc123xyz", "1700000000", "3fa85f64", "0123456789abcdef"} {
		if strings.Contains(out, gone) {
			t.Fatalf("volatile value survived normalization: %q in %s", gone, out)
		}
	}
	for _, kept := range []string{"csrfmiddlewaretoken", "<VOLATILE>", "<UUID>", "<TS>", `"user":"admin"`} {
		if !strings.Contains(out, kept) {
			t.Fatalf("expected %q in normalized output: %s", kept, out)
		}
	}
	// hash is a volatile KEY → <VOLATILE>; a standalone hex literal → <HEX>.
	if strings.Count(out, "<VOLATILE>") < 2 || !strings.Contains(out, "<HEX>") {
		t.Fatalf("placeholder mix wrong: %s", out)
	}
}

func TestNormalizePreservesSignal(t *testing.T) {
	a := Normalize([]byte(`{"user":"alice","role":"admin","items":[1,2,3]}`))
	b := Normalize([]byte(`{"user":"bob","role":"user","items":[1,2,3]}`))
	if string(a) == string(b) {
		t.Fatal("normalizer erased a real content difference")
	}
}

func TestNormalizeFormAndQueryVolatile(t *testing.T) {
	out := string(Normalize([]byte("GET /x?session_id=SESS999&n=1 HTTP/1.1\n\r\nuid=42&authenticity_token=tok_abc123")))
	if strings.Contains(out, "SESS999") || strings.Contains(out, "tok_abc123") {
		t.Fatalf("form/query volatile survived: %s", out)
	}
	if !strings.Contains(out, "uid=42") {
		t.Fatalf("stable field lost: %s", out)
	}
}

func TestTokenSimilarity(t *testing.T) {
	if got := tokenSimilarity([]byte("a b c"), []byte("a b c")); got != 1 {
		t.Fatalf("identical bodies sim=%v", got)
	}
	if got := tokenSimilarity([]byte("a b c"), []byte("x y z")); got != 0 {
		t.Fatalf("disjoint bodies sim=%v", got)
	}
	if got := tokenSimilarity([]byte("a b c d"), []byte("a b c e")); got <= 0.5 {
		t.Fatalf("near-identical bodies sim=%v", got)
	}
}

func TestScorePairBands(t *testing.T) {
	ident := Cell{Identity: "anon", Status: 200, Bytes: 100, DurationMS: 10}
	other := Cell{Identity: "user", Status: 200, Bytes: 100, DurationMS: 10}
	p := ScorePair(ident, other, []byte("same body"), []byte("same body"), nil, nil)
	if p.Score >= 0.4 {
		t.Fatalf("identical responses scored %v", p.Score)
	}
	div := Cell{Identity: "admin", Status: 200, Bytes: 5000, DurationMS: 50}
	p = ScorePair(ident, div, []byte("public page"), []byte("admin panel with secrets and many more tokens here"), nil, nil)
	if p.Score <= 0.4 {
		t.Fatalf("divergent responses scored only %v", p.Score)
	}
}

func TestRunnerMatrixAndJar(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := r.Header.Get("Cookie")
		switch {
		case strings.Contains(c, "sess=alice"):
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"user":"alice","secret":"alice-data","csrf":"t1","ts":1700000000}`)
		case strings.Contains(c, "sess=bob"):
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"user":"bob","secret":"bob-data","csrf":"t2","ts":1700000001}`)
		default:
			w.WriteHeader(403)
			fmt.Fprint(w, `{"error":"login required"}`)
		}
	}))
	defer srv.Close()

	// Real HTTP sender through net/http — same Request/Response contract the
	// platform sender implements.
	sender := senderFunc(func(ctx context.Context, req verification.Request) (verification.Response, error) {
		hreq, err := http.NewRequestWithContext(ctx, req.Method, req.URL, strings.NewReader(string(req.Body)))
		if err != nil {
			return verification.Response{}, err
		}
		for k, vs := range req.Header {
			for _, v := range vs {
				hreq.Header.Add(k, v)
			}
		}
		start := time.Now()
		resp, err := http.DefaultClient.Do(hreq)
		if err != nil {
			return verification.Response{}, err
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return verification.Response{Status: resp.StatusCode, Header: resp.Header, Body: body, Duration: time.Since(start)}, nil
	})

	ids := []Identity{
		{Name: "anon"},
		{Name: "alice", Headers: map[string]string{"Cookie": "sess=alice"}},
		{Name: "bob", Headers: map[string]string{"Cookie": "sess=bob"}},
	}
	res, err := (&Runner{Sender: sender}).Run(context.Background(), Request{Method: "GET", URL: srv.URL + "/api/me"}, ids)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Cells) != 3 || len(res.Pairs) != 3 {
		t.Fatalf("cells=%d pairs=%d", len(res.Cells), len(res.Pairs))
	}
	if res.Verdict == "uniform" || res.Confidence < 0.4 {
		t.Fatalf("expected divergence, got verdict=%s conf=%v", res.Verdict, res.Confidence)
	}
	// anon vs alice must differ (403 vs 200 + different bodies).
	found := false
	for _, p := range res.Pairs {
		if (p.A == "anon" && p.B == "alice") || (p.A == "alice" && p.B == "anon") {
			found = true
			if p.StatusDelta != 203 {
				t.Fatalf("anon/alice status delta=%d", p.StatusDelta)
			}
		}
	}
	if !found {
		t.Fatal("anon/alice pair missing")
	}
	// alice vs bob: same status, different normalized body → partial+ score.
	for _, p := range res.Pairs {
		if (p.A == "alice" && p.B == "bob") || (p.A == "bob" && p.B == "alice") {
			if p.Score < 0.2 {
				t.Fatalf("alice/bob should diverge on body, score=%v", p.Score)
			}
		}
	}
}

func TestRunnerCapturesSetCookieAndJarHelpers(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Set-Cookie", "sess=rotated; Path=/")
		w.Header().Add("Set-Cookie", "theme=dark; Path=/")
		fmt.Fprint(w, `{"ok":true}`)
	}))
	defer srv.Close()

	res, err := (&Runner{Sender: senderFunc(func(ctx context.Context, req verification.Request) (verification.Response, error) {
		resp, err := http.Get(req.URL)
		if err != nil {
			return verification.Response{}, err
		}
		defer resp.Body.Close()
		return verification.Response{Status: resp.StatusCode, Header: resp.Header, Body: []byte("{}"), Duration: time.Millisecond}, nil
	})}).Run(context.Background(), Request{Method: "GET", URL: srv.URL}, []Identity{{Name: "u"}})
	if err != nil {
		t.Fatal(err)
	}
	if res.Cells[0].SetCookies != 2 {
		t.Fatalf("set_cookies=%d want 2", res.Cells[0].SetCookies)
	}
	// Jar helpers: parse + join round-trip.
	jar := parseCookieHeader("sess=abc; theme=dark")
	if jar["sess"] != "abc" || jar["theme"] != "dark" {
		t.Fatalf("parseCookieHeader: %v", jar)
	}
	if got := joinCookies(jar); got != "sess=abc; theme=dark" {
		t.Fatalf("joinCookies: %q", got)
	}
}

type senderFunc func(ctx context.Context, req verification.Request) (verification.Response, error)

func (f senderFunc) Do(ctx context.Context, req verification.Request) (verification.Response, error) {
	return f(ctx, req)
}
