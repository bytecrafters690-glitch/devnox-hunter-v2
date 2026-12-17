// Package sched is the host-aware intent scheduler (Step 5). It wraps claim
// order — it never replaces claims: an intent still goes through
// ClaimIntentToken/heartbeat/settle exactly as before; the scheduler only
// decides WHEN a claimed intent may start its network work and how hosts
// back off after rate-limit responses.
//
// It complements egress.Governor, which paces individual HTTP requests. This
// layer schedules whole intents: per-host concurrency, a global parallel
// budget, adaptive 429/503 penalty backoff with jitter, and per-host start
// spacing (politeness).
package sched

import (
	"context"
	"math/rand"
	"net"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Config controls scheduler behaviour. Zero values select defaults.
type Config struct {
	// MaxPerHost bounds concurrent intents touching one host (default 2).
	MaxPerHost int
	// MaxGlobal bounds concurrent intents holding network slots (default 16;
	// 0 disables the global budget).
	MaxGlobal int
	// MinHostInterval is the minimum spacing between intent starts on one
	// host — per-host politeness (default 250ms; 0 disables).
	MinHostInterval time.Duration
	// BasePenalty seeds the 429/503 backoff; it doubles per consecutive
	// strike up to MaxPenalty (defaults 30s / 10m).
	BasePenalty time.Duration
	MaxPenalty  time.Duration
	// Jitter is the random fraction added to waits (default 0.2 = ±20%).
	Jitter float64
}

func (c Config) withDefaults() Config {
	if c.MaxPerHost <= 0 {
		c.MaxPerHost = 2
	}
	if c.MaxGlobal < 0 {
		c.MaxGlobal = 0
	}
	if c.MaxGlobal == 0 {
		c.MaxGlobal = 16
	}
	if c.MinHostInterval == 0 {
		c.MinHostInterval = 250 * time.Millisecond
	}
	if c.BasePenalty <= 0 {
		c.BasePenalty = 30 * time.Second
	}
	if c.MaxPenalty <= 0 {
		c.MaxPenalty = 10 * time.Minute
	}
	if c.Jitter <= 0 || c.Jitter > 1 {
		c.Jitter = 0.2
	}
	return c
}

// Scheduler tracks per-host slots, penalties and politeness.
type Scheduler struct {
	cfg Config

	mu      sync.Mutex
	hosts   map[string]*hostSlot
	global  chan struct{}
	rng     *rand.Rand
}

type hostSlot struct {
	sem       chan struct{} // capacity MaxPerHost
	notBefore time.Time     // penalty backoff end
	lastStart time.Time     // politeness spacing
	strikes   int           // consecutive 429/503 observations
}

// New builds a Scheduler.
func New(cfg Config) *Scheduler {
	cfg = cfg.withDefaults()
	return &Scheduler{
		cfg:    cfg,
		hosts:  map[string]*hostSlot{},
		global: make(chan struct{}, cfg.MaxGlobal),
		rng:    rand.New(rand.NewSource(time.Now().UnixNano())),
	}
}

// HostKey normalizes a target to the scheduler's per-host key: lowercased
// hostname without port (rate limits are per site, not per port).
func HostKey(raw string) string {
	raw = strings.TrimSpace(strings.ToLower(raw))
	if raw == "" {
		return ""
	}
	if u, err := url.Parse(raw); err == nil && u.Host != "" {
		raw = u.Hostname()
	} else if h, _, err := net.SplitHostPort(raw); err == nil {
		raw = h
	}
	return strings.TrimSuffix(raw, ".")
}

// HostsFromURLs extracts unique scheduler host keys from URL-ish strings.
func HostsFromURLs(urls []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, u := range urls {
		if k := HostKey(u); k != "" && !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

func (s *Scheduler) slot(host string) *hostSlot {
	if h, ok := s.hosts[host]; ok {
		return h
	}
	h := &hostSlot{sem: make(chan struct{}, s.cfg.MaxPerHost)}
	s.hosts[host] = h
	return h
}

// Acquire blocks until the intent may start: global token, every host's
// semaphore, that host's penalty backoff and politeness spacing. It returns
// a release function (idempotent) that frees every taken slot. ctx
// cancellation aborts the wait.
func (s *Scheduler) Acquire(ctx context.Context, hosts []string) (func(), error) {
	// Deterministic lock order avoids deadlock when intents share hosts.
	hosts = append([]string(nil), hosts...)
	sort.Strings(hosts)
	hosts = dedup(hosts)

	// Global budget first: a queued intent holds no host slots while waiting.
	select {
	case s.global <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	var taken []*hostSlot
	release := func() {
		for _, h := range taken {
			select {
			case <-h.sem:
			default:
			}
		}
		select {
		case <-s.global:
		default:
		}
	}

	for _, host := range hosts {
		if host == "" {
			continue
		}
		s.mu.Lock()
		h := s.slot(host)
		// Wait out penalty + politeness before competing for the semaphore.
		wait := time.Until(h.notBefore)
		if iv := s.cfg.MinHostInterval - time.Since(h.lastStart); iv > wait {
			wait = iv
		}
		if wait > 0 {
			s.mu.Unlock()
			if err := sleepCtx(ctx, wait); err != nil {
				release()
				return nil, err
			}
			s.mu.Lock()
			h = s.slot(host)
			// Recompute after sleeping: another intent may have extended it.
			wait = time.Until(h.notBefore)
			if iv := s.cfg.MinHostInterval - time.Since(h.lastStart); iv > wait {
				wait = iv
			}
			if wait > 0 {
				s.mu.Unlock()
				if err := sleepCtx(ctx, wait); err != nil {
					release()
					return nil, err
				}
				s.mu.Lock()
				h = s.slot(host)
			}
		}
		s.mu.Unlock()

		select {
		case h.sem <- struct{}{}:
			s.mu.Lock()
			h.lastStart = time.Now()
			s.mu.Unlock()
			taken = append(taken, h)
		case <-ctx.Done():
			release()
			return nil, ctx.Err()
		}
	}
	return release, nil
}

// Observe records an HTTP outcome for host. 429/503 start or extend the
// host's penalty backoff (Retry-After honoured when supplied, capped at
// MaxPenalty); any other status decays the strike count.
func (s *Scheduler) Observe(host string, status int, retryAfter time.Duration) {
	host = HostKey(host)
	if host == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	h := s.slot(host)
	if status == 429 || status == 503 {
		h.strikes++
		d := s.cfg.BasePenalty << min(h.strikes-1, 6)
		if retryAfter > 0 && retryAfter < s.cfg.MaxPenalty {
			if retryAfter > d {
				d = retryAfter
			}
		}
		if d > s.cfg.MaxPenalty {
			d = s.cfg.MaxPenalty
		}
		d += time.Duration(s.rng.Float64() * s.cfg.Jitter * float64(d))
		if until := time.Now().Add(d); until.After(h.notBefore) {
			h.notBefore = until
		}
		return
	}
	if status >= 200 && status < 400 {
		h.strikes = 0
	}
}

// Status reports a host's scheduler state for diagnostics/UI.
func (s *Scheduler) Status(host string) map[string]any {
	host = HostKey(host)
	s.mu.Lock()
	defer s.mu.Unlock()
	h, ok := s.hosts[host]
	if !ok {
		return map[string]any{"host": host, "known": false}
	}
	return map[string]any{
		"host":       host,
		"known":      true,
		"in_flight":  len(h.sem),
		"capacity":   cap(h.sem),
		"strikes":    h.strikes,
		"not_before": h.notBefore.UTC().Format(time.RFC3339),
	}
}

// Hosts returns the sorted set of hosts the scheduler knows.
func (s *Scheduler) Hosts() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.hosts))
	for h := range s.hosts {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

var (
	sharedOnce sync.Once
	shared     *Scheduler
)

// Shared returns the process-wide scheduler. Rate limits are a property of
// the target host, not the task, so all tasks and the traffic observer share
// one instance. Configuration comes from ARTEX_SCHED_* env vars.
func Shared() *Scheduler {
	sharedOnce.Do(func() { shared = New(FromEnv()) })
	return shared
}

// FromEnv builds a Config from ARTEX_SCHED_* variables.
func FromEnv() Config {
	cfg := Config{}
	if v := os.Getenv("ARTEX_SCHED_MAX_PER_HOST"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			cfg.MaxPerHost = n
		}
	}
	if v := os.Getenv("ARTEX_SCHED_MAX_GLOBAL"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			cfg.MaxGlobal = n
		}
	}
	if v := os.Getenv("ARTEX_SCHED_MIN_HOST_INTERVAL_MS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			cfg.MinHostInterval = time.Duration(n) * time.Millisecond
		}
	}
	if v := os.Getenv("ARTEX_SCHED_BASE_PENALTY_S"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			cfg.BasePenalty = time.Duration(n) * time.Second
		}
	}
	return cfg
}

func dedup(in []string) []string {
	seen := map[string]bool{}
	out := in[:0]
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
