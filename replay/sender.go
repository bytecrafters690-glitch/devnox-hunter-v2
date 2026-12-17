// Package replay implements the Step-15 eval harness: cost-free replay of
// recorded request/response fixtures through the same deterministic probe and
// verification code paths used live. A fixture Sender implements
// verification.Sender, so probe.Checks run unmodified against canned
// responses — no network, no target gate needed (fixtures are inert data).
package replay

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/Autumn-27/artex/verification"
)

// key normalises a request to METHOD + path (query stripped) so param-injected
// variants of the same endpoint hit the same playback queue.
func key(method, rawurl string) string {
	u, err := url.Parse(rawurl)
	if err != nil {
		return strings.ToUpper(method) + " " + rawurl
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	return strings.ToUpper(method) + " " + path
}

// Sender replays canned responses. Select, when non-nil, is consulted first
// and may classify the request (e.g. respond differently to injected payloads).
// Otherwise queues[key] is popped in order; an exhausted queue repeats its
// last response so re-reads stay consistent.
type Sender struct {
	Select func(verification.Request) (verification.Response, bool)
	Queues map[string][]verification.Response
	seen   map[string]int
}

// NewSender builds a Sender from method+path keyed response queues.
func NewSender(queues map[string][]verification.Response) *Sender {
	return &Sender{Queues: queues, seen: map[string]int{}}
}

// Do implements verification.Sender.
func (s *Sender) Do(_ context.Context, req verification.Request) (verification.Response, error) {
	if s.Select != nil {
		if resp, ok := s.Select(req); ok {
			return resp, nil
		}
	}
	k := key(req.Method, req.URL)
	q := s.Queues[k]
	if len(q) == 0 {
		return verification.Response{}, fmt.Errorf("replay: no fixture for %s", k)
	}
	i := s.seen[k]
	if i >= len(q) {
		i = len(q) - 1 // repeat last
	} else {
		s.seen[k] = i + 1
	}
	return q[i], nil
}

// Resp is a small helper to build a canned verification.Response.
func Resp(status int, body string) verification.Response {
	return verification.Response{
		Status: status,
		Header: http.Header{"Content-Type": []string{"text/html"}},
		Body:   []byte(body),
	}
}

// RespJSON builds a JSON canned response.
func RespJSON(status int, body string) verification.Response {
	return verification.Response{
		Status: status,
		Header: http.Header{"Content-Type": []string{"application/json"}},
		Body:   []byte(body),
	}
}
