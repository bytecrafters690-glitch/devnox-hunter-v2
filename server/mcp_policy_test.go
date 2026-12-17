package server

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestValidateMCPShape(t *testing.T) {
	cases := []struct {
		name string
		m    *db.MCPServer
		ok   bool
	}{
		{"stdio", &db.MCPServer{Name: "s", Transport: "stdio", Command: "npx"}, true},
		{"stdio without command", &db.MCPServer{Name: "s", Transport: "stdio"}, false},
		{"stdio with url", &db.MCPServer{Name: "s", Transport: "stdio", Command: "npx", URL: "https://x"}, false},
		{"http", &db.MCPServer{Name: "s", Transport: "http", URL: "https://mcp.example.com/mcp"}, true},
		{"http no url", &db.MCPServer{Name: "s", Transport: "http"}, false},
		{"http userinfo", &db.MCPServer{Name: "s", Transport: "http", URL: "https://user:pass@mcp.example.com"}, false},
		{"http fragment", &db.MCPServer{Name: "s", Transport: "http", URL: "https://mcp.example.com/#x"}, false},
		{"http bad port", &db.MCPServer{Name: "s", Transport: "http", URL: "https://mcp.example.com:0"}, false},
		{"sse", &db.MCPServer{Name: "s", Transport: "sse", URL: "https://mcp.example.com/sse"}, true},
		{"non-http scheme", &db.MCPServer{Name: "s", Transport: "http", URL: "file:///etc/passwd"}, false},
		{"unknown transport", &db.MCPServer{Name: "s", Transport: "ws"}, false},
		{"empty name", &db.MCPServer{Transport: "http", URL: "https://mcp.example.com"}, false},
		{"insecure on http", &db.MCPServer{Name: "s", Transport: "http", URL: "http://mcp.example.com", Insecure: true}, false},
		{"insecure on https", &db.MCPServer{Name: "s", Transport: "http", URL: "https://mcp.example.com", Insecure: true}, true},
		{"env not object", &db.MCPServer{Name: "s", Transport: "http", URL: "https://mcp.example.com", Env: json.RawMessage(`[1]`)}, false},
		{"bad timeout", &db.MCPServer{Name: "s", Transport: "http", URL: "https://mcp.example.com", TimeoutSeconds: 4000}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := validateMCPShape(c.m)
			if (err == nil) != c.ok {
				t.Fatalf("err=%v want ok=%v", err, c.ok)
			}
		})
	}
}

func mcpPolicyServer(t *testing.T, resolved ...string) *Server {
	t.Helper()
	addrs := make([]netip.Addr, 0, len(resolved))
	for _, raw := range resolved {
		addrs = append(addrs, netip.MustParseAddr(raw))
	}
	return &Server{modelLookupIP: func(context.Context, string) ([]netip.Addr, error) {
		return addrs, nil
	}}
}

func TestMCPDestinationPolicy(t *testing.T) {
	ctx := context.Background()
	row := func(url string) *db.MCPServer {
		return &db.MCPServer{Name: "m", Transport: "http", URL: url}
	}

	public := mcpPolicyServer(t, "93.184.216.34")
	if err := public.validateMCPForAgent(ctx, row("https://mcp.example.com/mcp")); err != nil {
		t.Fatalf("public destination refused for agent: %v", err)
	}

	private := mcpPolicyServer(t, "10.1.2.3")
	if err := private.validateMCPForAgent(ctx, row("https://mcp.example.com/mcp")); err == nil {
		t.Fatal("agent-created MCP reached a private address")
	}
	if err := private.validateMCPForOperator(ctx, row("https://mcp.example.com/mcp")); err != nil {
		t.Fatalf("operator private destination refused: %v", err)
	}

	loopback := mcpPolicyServer(t, "127.0.0.1")
	if err := loopback.validateMCPForAgent(ctx, row("http://127.0.0.1:3000/mcp")); err == nil {
		t.Fatal("agent-created MCP reached loopback")
	}
	if err := loopback.validateMCPForOperator(ctx, row("http://127.0.0.1:3000/mcp")); err != nil {
		t.Fatalf("operator loopback destination refused: %v", err)
	}
	if err := loopback.validateMCPForAgent(ctx, row("http://localhost:3000/mcp")); err == nil {
		t.Fatal("agent-created MCP used the localhost name")
	}

	for _, raw := range []string{"169.254.169.254", "fd00:ec2::254", "100.100.100.200", "fe80::1", "::", "224.0.0.1"} {
		s := mcpPolicyServer(t, raw)
		if err := s.validateMCPForOperator(ctx, row("https://mcp.example.com/mcp")); err == nil {
			t.Fatalf("operator reached forbidden address %s", raw)
		}
	}

	if err := public.validateMCPForAgent(ctx, &db.MCPServer{Name: "m", Transport: "http", URL: "https://mcp.example.com", Insecure: true}); err != nil {
		t.Fatalf("https insecure refused: %v", err)
	}
	agentRow := &db.MCPServer{Name: "m", Transport: "http", URL: "https://mcp.example.com", Insecure: true}
	if err := public.validateMCPForAgent(ctx, agentRow); err != nil {
		t.Fatalf("https insecure refused: %v", err)
	}
	if agentRow.Insecure {
		t.Fatal("agent-created MCP kept insecure TLS")
	}
}

func TestMCPStdioAllowlist(t *testing.T) {
	if mcpStdioAllowlisted("npx") {
		t.Fatal("empty allowlist must deny")
	}
	t.Setenv(MCPStdioAllowlistEnv, " npx , uvx")
	if !mcpStdioAllowlisted("npx") || !mcpStdioAllowlisted("/usr/local/bin/uvx") {
		t.Fatal("allowlisted commands denied")
	}
	if mcpStdioAllowlisted("sh") {
		t.Fatal("non-allowlisted command accepted")
	}
	s := mcpPolicyServer(t, "93.184.216.34")
	ctx := context.Background()
	if err := s.validateMCPForAgent(ctx, &db.MCPServer{Name: "m", Transport: "stdio", Command: "sh"}); err == nil {
		t.Fatal("agent created a non-allowlisted stdio server")
	}
	if err := s.validateMCPForAgent(ctx, &db.MCPServer{Name: "m", Transport: "stdio", Command: "npx"}); err != nil {
		t.Fatalf("agent allowlisted stdio refused: %v", err)
	}
}

func TestMCPDialGuardBlocksMetadata(t *testing.T) {
	ctx := context.Background()
	if _, err := mcpDialContext(ctx, "tcp", "169.254.169.254:80"); err == nil || !strings.Contains(err.Error(), "not allowed") {
		t.Fatalf("metadata dial: %v", err)
	}
	if _, err := mcpDialContext(ctx, "tcp", "[fd00:ec2::254]:80"); err == nil {
		t.Fatal("metadata IPv6 dial was allowed")
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("loopback listener unavailable: %v", err)
	}
	defer ln.Close()
	go func() {
		if c, err := ln.Accept(); err == nil {
			c.Close()
		}
	}()
	conn, err := mcpDialContext(ctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("operator loopback dial refused: %v", err)
	}
	conn.Close()
}
