package sched

import (
	"context"
	"sync"
	"testing"
	"time"
)

func TestHostKey(t *testing.T) {
	cases := map[string]string{
		"HTTPS://Example.COM:8443/path": "example.com",
		"example.com:443":              "example.com",
		"SUB.Example.COM.":             "sub.example.com",
		"":                             "",
		"10.0.0.1:8080":                "10.0.0.1",
	}
	for in, want := range cases {
		if got := HostKey(in); got != want {
			t.Fatalf("HostKey(%q)=%q want %q", in, got, want)
		}
	}
}

func TestAcquireReleasePerHost(t *testing.T) {
	s := New(Config{MaxPerHost: 1, MaxGlobal: 4, MinHostInterval: 0})
	rel1, err := s.Acquire(context.Background(), []string{"a.com"})
	if err != nil {
		t.Fatal(err)
	}
	// Second acquire on same host must block.
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := s.Acquire(ctx, []string{"a.com"}); err == nil {
		t.Fatal("expected block on per-host semaphore")
	}
	// Different host unaffected.
	rel2, err := s.Acquire(context.Background(), []string{"b.com"})
	if err != nil {
		t.Fatal(err)
	}
	rel1()
	rel2()
	// Slot freed: acquire succeeds now.
	rel3, err := s.Acquire(context.Background(), []string{"a.com"})
	if err != nil {
		t.Fatal(err)
	}
	rel3()
}

func TestGlobalBudget(t *testing.T) {
	s := New(Config{MaxPerHost: 4, MaxGlobal: 1, MinHostInterval: 0})
	rel, err := s.Acquire(context.Background(), []string{"a.com", "b.com"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := s.Acquire(ctx, []string{"c.com"}); err == nil {
		t.Fatal("expected block on global budget")
	}
	rel()
	if _, err := s.Acquire(context.Background(), []string{"c.com"}); err != nil {
		t.Fatal(err)
	}
}

func TestPenaltyBackoff(t *testing.T) {
	s := New(Config{MaxPerHost: 4, MaxGlobal: 4, MinHostInterval: 0, BasePenalty: 80 * time.Millisecond, MaxPenalty: time.Second})
	s.Observe("victim.com", 429, 0)
	st := s.Status("victim.com")
	if st["strikes"].(int) != 1 {
		t.Fatalf("strikes: %v", st)
	}
	// Acquire must wait out the penalty.
	start := time.Now()
	rel, err := s.Acquire(context.Background(), []string{"victim.com"})
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d < 60*time.Millisecond {
		t.Fatalf("acquire did not honor penalty: %v", d)
	}
	rel()
	// Success decays strikes.
	s.Observe("victim.com", 200, 0)
	if s.Status("victim.com")["strikes"].(int) != 0 {
		t.Fatal("strikes not decayed")
	}
}

func TestRetryAfterHonored(t *testing.T) {
	s := New(Config{MaxPerHost: 4, MaxGlobal: 4, MinHostInterval: 0, BasePenalty: time.Millisecond, MaxPenalty: 5 * time.Second})
	s.Observe("slow.com", 503, 300*time.Millisecond)
	start := time.Now()
	rel, err := s.Acquire(context.Background(), []string{"slow.com"})
	if err != nil {
		t.Fatal(err)
	}
	rel()
	if d := time.Since(start); d < 250*time.Millisecond {
		t.Fatalf("Retry-After not honored: %v", d)
	}
}

func TestPolitenessSpacing(t *testing.T) {
	s := New(Config{MaxPerHost: 4, MaxGlobal: 4, MinHostInterval: 120 * time.Millisecond})
	rel1, _ := s.Acquire(context.Background(), []string{"p.com"})
	rel1()
	start := time.Now()
	rel2, err := s.Acquire(context.Background(), []string{"p.com"})
	if err != nil {
		t.Fatal(err)
	}
	rel2()
	if d := time.Since(start); d < 100*time.Millisecond {
		t.Fatalf("politeness spacing not enforced: %v", d)
	}
}

func TestConcurrentAcquire(t *testing.T) {
	s := New(Config{MaxPerHost: 2, MaxGlobal: 8, MinHostInterval: 0})
	var wg sync.WaitGroup
	var maxSeen int32
	var mu sync.Mutex
	cur := 0
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rel, err := s.Acquire(context.Background(), []string{"hot.com"})
			if err != nil {
				t.Error(err)
				return
			}
			mu.Lock()
			cur++
			if int32(cur) > maxSeen {
				maxSeen = int32(cur)
			}
			mu.Unlock()
			time.Sleep(20 * time.Millisecond)
			mu.Lock()
			cur--
			mu.Unlock()
			rel()
		}()
	}
	wg.Wait()
	if maxSeen > 2 {
		t.Fatalf("per-host cap violated: %d concurrent", maxSeen)
	}
}
