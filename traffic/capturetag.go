package traffic

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// The platform's own multi-step HTTP client (the http_sequence agent tool) must
// know the recorded id of each exchange it sends through the recording proxy,
// so the step can be bound to a finding as evidence. The proxy names an
// exchange when it records it and cannot tell the client; a capture tag closes
// that gap without a second recording.
//
// The client registers a tag, sends it in captureTagHeader on exactly one
// request, and waits for the exchange id. The sink strips the header before the
// request leaves the proxy (the target never sees it) and, once the exchange is
// recorded, resolves the tag with that exchange's id. A tag is single-use and
// short-lived: the client releases it after the wait, whether or not it bound.

// captureTagHeader carries a capture tag from the platform's client through the
// proxy. It is stripped in the request hook, unconditionally.
const captureTagHeader = "X-ARTEX-Capture-Tag"

type captureTag struct {
	ready chan struct{}
	once  sync.Once
	id    string // the recorded exchange id; "" when recording did not happen
}

// CaptureTagHeader names the internal request header a capture tag travels in,
// for clients that do not import this package (the http_sequence tool).
func (t *Traffic) CaptureTagHeader() string { return captureTagHeader }

// CaptureTag registers a fresh capture tag. A caller that stops waiting must
// ReleaseCaptureTag it.
func (t *Traffic) CaptureTag() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("capture tag: %w", err)
	}
	tag := hex.EncodeToString(raw[:])
	t.captureTags.Store(tag, &captureTag{ready: make(chan struct{})})
	return tag, nil
}

// ReleaseCaptureTag drops a tag. Safe after the exchange resolved it.
func (t *Traffic) ReleaseCaptureTag(tag string) {
	t.captureTags.Delete(tag)
}

// ExchangeIDForTag waits up to wait for the exchange a tag was sent on to be
// recorded, and returns its id. ok is false when the exchange was not recorded
// (a passthrough host, a failed request, or the wait expired).
func (t *Traffic) ExchangeIDForTag(tag string, wait time.Duration) (string, bool) {
	v, found := t.captureTags.Load(tag)
	if !found {
		return "", false
	}
	ct, _ := v.(*captureTag)
	if ct == nil {
		return "", false
	}
	if wait <= 0 {
		select {
		case <-ct.ready:
			return ct.id, ct.id != ""
		default:
			return "", false
		}
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ct.ready:
		return ct.id, ct.id != ""
	case <-timer.C:
		return "", false
	}
}

// captureTagLive reports whether tag was registered and not yet released.
func (t *Traffic) captureTagLive(tag string) bool {
	_, ok := t.captureTags.Load(tag)
	return ok
}

// resolveCaptureTag closes a registered tag's wait with the recorded id. The
// first exchange to resolve wins: a tag sent on more than one request cannot
// re-close the wait or replace the id the client is about to read.
func (t *Traffic) resolveCaptureTag(tag, id string) {
	v, ok := t.captureTags.Load(tag)
	if !ok {
		return
	}
	ct, _ := v.(*captureTag)
	if ct == nil {
		return
	}
	ct.once.Do(func() {
		ct.id = id
		close(ct.ready)
	})
}

// takeCaptureTag removes every capture-tag header line from h and returns the
// single value when exactly one well-formed line was present.
func takeCaptureTag(h http.Header) (tag string, present bool) {
	if h == nil {
		return "", false
	}
	count := 0
	for k, vs := range h {
		if !strings.EqualFold(k, captureTagHeader) {
			continue
		}
		present = true
		for _, v := range vs {
			count++
			if count == 1 {
				tag = strings.TrimSpace(v)
			}
		}
		delete(h, k)
	}
	if count != 1 || len(tag) != 32 {
		return "", present
	}
	if _, err := hex.DecodeString(tag); err != nil {
		return "", present
	}
	return tag, present
}

// noteRequestTag reads and strips a capture tag from a flow's request and, when
// the tag is live, remembers it for this flow so the recording can resolve it.
func (s *sink) noteRequestTag(f *mproxy.Flow) {
	tag, present := takeCaptureTag(f.Request.Header)
	if !present {
		return
	}
	if tag == "" || !s.t.captureTagLive(tag) {
		return
	}
	s.tags.Store(keyOf(f), tag)
}

// resolveFlowTag binds the exchange id just recorded for f to its capture tag,
// if this flow carried one.
func (s *sink) resolveFlowTag(f *mproxy.Flow, exchangeID string) {
	v, ok := s.tags.LoadAndDelete(keyOf(f))
	if !ok {
		return
	}
	tag, _ := v.(string)
	if tag == "" {
		return
	}
	s.t.resolveCaptureTag(tag, exchangeID)
}

// dropFlowTag forgets a flow's capture tag without binding it (a request that
// errored produces no exchange).
func (s *sink) dropFlowTag(f *mproxy.Flow) {
	s.tags.Delete(keyOf(f))
}
