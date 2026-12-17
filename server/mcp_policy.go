package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// MCPStdioAllowlistEnv lists the executable base names an agent-created stdio
// MCP server may use (comma-separated, e.g. "npx,uvx,node"). Empty denies every
// agent-created stdio server; the operator's own settings are not restricted.
const MCPStdioAllowlistEnv = "ARTEX_MCP_STDIO_ALLOWLIST"

// mcpMetadataAddrs are instance-metadata endpoints outside the link-local
// ranges, which would otherwise pass as private or public unicast.
var mcpMetadataAddrs = []netip.Addr{
	netip.MustParseAddr("fd00:ec2::254"),
	netip.MustParseAddr("100.100.100.200"),
}

// parseMCPEndpoint validates an MCP HTTP/SSE endpoint URL: absolute http(s),
// a host, a valid port, no userinfo (credentials belong in the env headers) and
// no fragment.
func parseMCPEndpoint(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Opaque != "" {
		return nil, fmt.Errorf("MCP url is not a valid absolute http(s) URL")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("MCP url must use http or https")
	}
	if u.Hostname() == "" {
		return nil, fmt.Errorf("MCP url needs a host")
	}
	if u.User != nil {
		return nil, fmt.Errorf("MCP url must not carry userinfo; put credentials in the env headers")
	}
	if u.Fragment != "" {
		return nil, fmt.Errorf("MCP url must not carry a fragment")
	}
	if _, ok := urlEffectivePort(u); !ok {
		return nil, fmt.Errorf("MCP url has an invalid port")
	}
	return u, nil
}

// validateMCPShape checks the transport and its required fields. It does not
// resolve the host; see validateMCPForOperator / validateMCPForAgent.
func validateMCPShape(m *db.MCPServer) error {
	if strings.TrimSpace(m.Name) == "" {
		return fmt.Errorf("MCP name is required")
	}
	if m.TimeoutSeconds < 0 || m.TimeoutSeconds > 3600 {
		return fmt.Errorf("timeout_seconds must be between 0 and 3600")
	}
	if len(m.Env) > 0 && string(m.Env) != "null" {
		var env map[string]any
		if err := json.Unmarshal(m.Env, &env); err != nil {
			return fmt.Errorf("MCP env must be a JSON object")
		}
	}
	switch m.Transport {
	case "stdio":
		if strings.TrimSpace(m.Command) == "" {
			return fmt.Errorf("stdio transport needs a command")
		}
		if strings.TrimSpace(m.URL) != "" {
			return fmt.Errorf("stdio transport does not use a url")
		}
	case "http", "sse":
		u, err := parseMCPEndpoint(m.URL)
		if err != nil {
			return err
		}
		if m.Insecure && strings.ToLower(u.Scheme) != "https" {
			return fmt.Errorf("insecure TLS only applies to an https endpoint")
		}
	case "":
		return fmt.Errorf("transport is required: stdio, http or sse")
	default:
		return fmt.Errorf("unknown transport %q", m.Transport)
	}
	return nil
}

// mcpAddrBlocked reports whether an MCP endpoint may not use addr. link-local,
// unspecified, multicast and instance-metadata addresses are never allowed;
// loopback and private addresses (RFC1918, fc00::/7) only when allowPrivate.
func mcpAddrBlocked(a netip.Addr, allowPrivate bool) bool {
	a = a.Unmap().WithZone("")
	if !a.IsValid() || a.IsUnspecified() || a.IsLinkLocalUnicast() || a.IsMulticast() {
		return true
	}
	for _, m := range mcpMetadataAddrs {
		if a == m {
			return true
		}
	}
	if a.IsLoopback() || a.IsPrivate() {
		return !allowPrivate
	}
	return false
}

func lookupMCPIPs(ctx context.Context, host string) ([]netip.Addr, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{a}, nil
	}
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

func (s *Server) lookupMCPIPs(ctx context.Context, host string) ([]netip.Addr, error) {
	if s != nil && s.modelLookupIP != nil {
		return s.modelLookupIP(ctx, host)
	}
	return lookupMCPIPs(ctx, host)
}

// validateMCPDestination resolves the endpoint host and applies the address
// policy. Errors never include the resolved addresses.
func (s *Server) validateMCPDestination(ctx context.Context, raw string, allowPrivate bool) error {
	u, err := parseMCPEndpoint(raw)
	if err != nil {
		return err
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if !allowPrivate && (host == "localhost" || strings.HasSuffix(host, ".localhost")) {
		return fmt.Errorf("MCP endpoint host is not allowed for an agent-created server")
	}
	addrs, err := s.lookupMCPIPs(ctx, host)
	if err != nil || len(addrs) == 0 {
		return fmt.Errorf("cannot resolve the MCP endpoint host")
	}
	for _, a := range addrs {
		if mcpAddrBlocked(a, allowPrivate) {
			if allowPrivate {
				return fmt.Errorf("MCP endpoint host resolves to a link-local, metadata, unspecified or multicast address, which is never allowed")
			}
			return fmt.Errorf("MCP endpoint host must resolve to a public address; agent-created servers may not use loopback or private addresses")
		}
	}
	return nil
}

// validateMCPForOperator validates a server configured through the settings API
// or the operator UI. The operator is trusted to name loopback or private MCP
// endpoints (a local analysis server); link-local, unspecified, multicast and
// metadata addresses are still refused.
func (s *Server) validateMCPForOperator(ctx context.Context, m *db.MCPServer) error {
	if err := validateMCPShape(m); err != nil {
		return err
	}
	if m.Transport == "stdio" {
		return nil
	}
	return s.validateMCPDestination(ctx, m.URL, true)
}

// validateMCPForAgent validates a server an agent wants to create or update
// through its tools. The model is not trusted with internal reachability or
// arbitrary executables: only public HTTP(S) destinations, never insecure TLS,
// and stdio commands must be allowlisted by the operator.
func (s *Server) validateMCPForAgent(ctx context.Context, m *db.MCPServer) error {
	if err := validateMCPShape(m); err != nil {
		return err
	}
	m.Insecure = false
	if m.Transport == "stdio" {
		if !mcpStdioAllowlisted(m.Command) {
			return fmt.Errorf("agent-created stdio MCP servers need a command listed in %s", MCPStdioAllowlistEnv)
		}
		return nil
	}
	return s.validateMCPDestination(ctx, m.URL, false)
}

func mcpStdioAllowlisted(command string) bool {
	raw := strings.TrimSpace(os.Getenv(MCPStdioAllowlistEnv))
	if raw == "" {
		return false
	}
	base := strings.ToLower(filepath.Base(strings.TrimSpace(command)))
	for _, e := range strings.Split(raw, ",") {
		e = strings.TrimSpace(e)
		if e != "" && strings.ToLower(filepath.Base(e)) == base {
			return true
		}
	}
	return false
}

// mcpDialContext is the dial guard for every remote MCP connection. It resolves
// the host itself, refuses addresses the MCP policy forbids, and dials the
// checked IP: a DNS answer that changes between validation and connect cannot
// rebind the socket to a link-local or metadata address. Loopback and private
// destinations stay usable for operator-configured servers.
func mcpDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("mcp: invalid dial address")
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return nil, fmt.Errorf("mcp: invalid dial port")
	}
	addrs, err := lookupMCPIPs(ctx, host)
	if err != nil || len(addrs) == 0 {
		return nil, fmt.Errorf("mcp: cannot resolve the endpoint host")
	}
	d := &net.Dialer{Timeout: 30 * time.Second}
	var lastErr error
	allowed := false
	for _, a := range addrs {
		if mcpAddrBlocked(a, true) {
			continue
		}
		allowed = true
		conn, err := d.DialContext(ctx, network, net.JoinHostPort(a.Unmap().WithZone("").String(), port))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	if !allowed {
		return nil, fmt.Errorf("mcp: endpoint address is not allowed")
	}
	return nil, lastErr
}
