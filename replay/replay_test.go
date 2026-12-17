package replay

import (
	"context"
	"testing"

	"github.com/Autumn-27/artex/verification"
)

// TestCorpus is the CI gate: every known-bug case must produce its expected
// verdict through the real probe checks. A regression in any detector fails here.
func TestCorpus(t *testing.T) {
	results := Run(context.Background(), Corpus())
	passed, failed := Score(results)
	for _, r := range results {
		if !r.Pass {
			t.Errorf("case %s (%s): expect=%s got hits=%d misses=%d inconcl=%d err=%d — %s",
				r.Name, r.Class, r.Expect, r.Hits, r.Misses, r.Inconcl, r.Errors, r.Detail)
		}
	}
	if failed > 0 {
		t.Fatalf("eval corpus: %d/%d failed", failed, passed+failed)
	}
	t.Logf("eval corpus: %d/%d passed", passed, passed+failed)
}

func TestSenderExhaustedQueueRepeatsLast(t *testing.T) {
	s := NewSender(map[string][]verification.Response{
		"GET /x": {Resp(200, "one"), Resp(200, "two")},
	})
	ctx := context.Background()
	r1, err := s.Do(ctx, verification.Request{Method: "GET", URL: "http://h/x?a=1"})
	if err != nil || string(r1.Body) != "one" {
		t.Fatalf("first play: %v %q", err, r1.Body)
	}
	r2, _ := s.Do(ctx, verification.Request{Method: "GET", URL: "http://h/x?a=2"})
	r3, _ := s.Do(ctx, verification.Request{Method: "GET", URL: "http://h/x?a=3"})
	if string(r2.Body) != "two" || string(r3.Body) != "two" {
		t.Fatalf("queue should exhaust then repeat last: %q %q", r2.Body, r3.Body)
	}
}

func TestSenderMissingFixture(t *testing.T) {
	s := NewSender(nil)
	_, err := s.Do(context.Background(), verification.Request{Method: "GET", URL: "http://h/nope"})
	if err == nil {
		t.Fatal("expected error for missing fixture")
	}
}
