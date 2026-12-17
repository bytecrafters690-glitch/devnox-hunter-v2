package probe

import (
	"context"
	"net"
)

// netLookupCNAME resolves the CNAME chain target for host. This is a resolver
// call, not an HTTP request — the target gate cannot intercept it, so callers
// must only pass hosts the task already owns (the tool enforces scope on the
// spec URL before running this class).
func netLookupCNAME(ctx context.Context, host string) (string, error) {
	return net.DefaultResolver.LookupCNAME(ctx, host)
}
