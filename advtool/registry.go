// Package advtool is the DEVNOX HUNTER advanced-toolchain layer: a registry of
// installed security tools and the autonomous browser engine, strict
// per-operation input validation, bounded execution, cancellation, redaction
// and parsers that turn tool output into structured data.
//
// It deliberately does NOT create findings. Scanner output is an observation:
// the operator (or the agent, after review) promotes it with report_finding.
// Nothing here starts a C2 server, creates a payload, opens a listener or
// establishes a session.
package advtool

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// Category groups tools in the dashboard.
type Category string

const (
	CategoryVulnScan  Category = "Vulnerability Scanning & Intelligence"
	CategoryAPIWeb    Category = "API & Web Security"
	CategoryNetwork   Category = "Network & Authentication Testing"
	CategoryBinary    Category = "Binary & Reverse Engineering"
	CategoryAdversary Category = "Advanced Exploitation & Adversary Emulation"
)

// OpKind tells the server how to authorize an operation.
type OpKind string

const (
	// KindNetwork operations send traffic to a target; the task's target gate
	// must approve the host before the process starts.
	KindNetwork OpKind = "network"
	// KindLocal operations read files inside the task working directory or an
	// installed asset directory; they never send target traffic.
	KindLocal OpKind = "local"
	// KindToken operations analyze a supplied token offline.
	KindToken OpKind = "token"
	// KindStatus operations only report local/installation state.
	KindStatus OpKind = "status"
)

// Operation is one supported action of a tool.
type Operation struct {
	ID                    string         `json:"id"`
	Title                 string         `json:"title"`
	Description           string         `json:"description"`
	Kind                  OpKind         `json:"kind"`
	Timeout               time.Duration  `json:"-"`
	TimeoutSeconds        int            `json:"timeout_seconds"`
	RequiresAuthorization bool           `json:"requires_authorization"`
	RequiresPrivilege     bool           `json:"requires_privilege"`
	AgentAllowed          bool           `json:"agent_allowed"`
	Schema                map[string]any `json:"schema"`
}

// ConfigField is one allow-listed configuration key of a tool.
type ConfigField struct {
	Key         string `json:"key"`
	Label       string `json:"label"`
	Description string `json:"description"`
	Default     string `json:"default"`
	Secret      bool   `json:"secret"`
}

// AssetDir is a directory of templates/wordlists/GUI files a tool needs.
type AssetDir struct {
	Key         string `json:"key"`
	Label       string `json:"label"`
	Env         string `json:"env"`
	DefaultPath string `json:"default_path"`
	ConfigKey   string `json:"config_key"` // optional per-tool override
	Required    bool   `json:"required"`
}

// Tool describes one advanced tool/module.
type Tool struct {
	ID             string        `json:"id"`
	Name           string        `json:"name"`
	Category       Category      `json:"category"`
	Vendor         string        `json:"vendor"`
	Description    string        `json:"description"`
	License        string        `json:"license"`
	Docs           string        `json:"docs"`
	PinnedVersion  string        `json:"pinned_version"`
	Binary         string        `json:"binary"`
	EnvBin         string        `json:"-"`
	DefaultPaths   []string      `json:"-"`
	VersionArgs    []string      `json:"-"`
	VersionFile    string        `json:"-"`
	AssetDirs      []AssetDir    `json:"asset_dirs,omitempty"`
	ConfigFields   []ConfigField `json:"config_fields,omitempty"`
	Operations     []Operation   `json:"operations"`
	Notes          []string      `json:"notes"`
	DefaultEnabled bool          `json:"default_enabled"`
	Privileged     bool          `json:"privileged"`
}

func op(id, title, desc string, kind OpKind, timeout time.Duration, schema map[string]any) Operation {
	return Operation{
		ID: id, Title: title, Description: desc, Kind: kind,
		Timeout: timeout, TimeoutSeconds: int(timeout / time.Second),
		AgentAllowed: true, Schema: schema,
	}
}

func authorized(op Operation) Operation {
	op.RequiresAuthorization = true
	return op
}

func obj(props map[string]any, required ...string) map[string]any {
	m := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		m["required"] = required
	}
	return m
}

func str(desc string) map[string]any {
	return map[string]any{"type": "string", "description": desc}
}

func enum(desc string, values ...string) map[string]any {
	return map[string]any{"type": "string", "description": desc, "enum": values}
}

func boolean(desc string) map[string]any {
	return map[string]any{"type": "boolean", "description": desc}
}

func integer(desc string, min, max int) map[string]any {
	return map[string]any{"type": "integer", "description": desc, "minimum": min, "maximum": max}
}

func strArray(desc string) map[string]any {
	return map[string]any{"type": "array", "description": desc, "items": map[string]any{"type": "string"}}
}

// tools is the single source of truth for the advanced toolchain. Every entry is
// enabled by default: "enabled" means discoverable and configurable, never
// "automatically exploit".
var tools = []Tool{
	{
		ID: "browser", Name: "Autonomous Browser", Category: CategoryAPIWeb,
		Vendor: "Playwright / Chromium", License: "Apache-2.0",
		Docs:          "https://playwright.dev/",
		PinnedVersion: "Chromium / Playwright",
		Description:   "Authorized same-origin browser discovery and passive security checks with live frames, durable evidence, and headless/visible runtime switching. Browser candidates are observations, not verified findings.",
		Operations: []Operation{
			authorized(op("run", "Autonomous browser assessment", "Run a bounded browser campaign against one authorized HTTP(S) origin. Discovery, interactions, checks and evidence are returned as structured observations.", KindNetwork, 125*time.Minute, obj(map[string]any{
				"target_url":          str("Absolute http(s) URL. The exact origin must pass the task target gate."),
				"mode":                enum("headless (default) or visible through Xvfb", "headless", "visible"),
				"max_pages":           integer("Maximum discovered pages (1-100, default 20).", 1, 100),
				"max_actions":         integer("Maximum autonomous and operator actions (1-1000, default 100).", 1, 1000),
				"max_minutes":         integer("Campaign wall-clock limit (1-120, default 10).", 1, 120),
				"action_delay_ms":     integer("Delay between autonomous actions (0-5000, default 100).", 0, 5000),
				"viewport_width":      integer("Viewport width (320-1920, default 1280).", 320, 1920),
				"viewport_height":     integer("Viewport height (240-1080, default 800).", 240, 1080),
				"checks":              map[string]any{"type": "array", "description": "Checks: headers, cookies, forms, reflection.", "items": enum("check", "headers", "cookies", "forms", "reflection"), "maxItems": 4},
				"user_agent":          str("Optional bounded User-Agent override."),
				"ignore_https_errors": boolean("Allow invalid TLS certificates for this authorized assessment."),
			}, "target_url"))),
		},
		Notes: []string{
			"Default mode is headless. Visible mode requires Xvfb and runtime switching relaunches Chromium while preserving cookies and the current URL.",
			"Cross-origin navigation, private-network subresources, downloads, service workers and cross-origin WebSockets are blocked.",
			"Reflection and missing controls are candidates; report_finding and verify_finding remain separate deterministic steps.",
		},
		DefaultEnabled: true,
	},
	{
		ID: "nuclei_templates", Name: "Nuclei Templates", Category: CategoryVulnScan,
		Vendor: "ProjectDiscovery", License: "MIT",
		Docs:          "https://github.com/projectdiscovery/nuclei-templates",
		PinnedVersion: "v10.5.2",
		Binary:        "nuclei", EnvBin: "ARTEX_NUCLEI_BIN",
		DefaultPaths: []string{"/usr/local/bin/nuclei"},
		VersionArgs:  []string{"-version"},
		Description: "Community template corpus for the nuclei scanner (the scanner itself is already part of the DEVNOX HUNTER image). " +
			"A scan runs nuclei against in-scope targets with the installed templates and returns structured observations; results are not recorded as confirmed findings automatically.",
		AssetDirs: []AssetDir{{
			Key: "templates", Label: "Template corpus", Env: "ARTEX_NUCLEI_TEMPLATES",
			DefaultPath: "/opt/nuclei-templates", ConfigKey: "templates_dir", Required: true,
		}},
		ConfigFields: []ConfigField{
			{Key: "templates_dir", Label: "Templates directory", Description: "Absolute path of the nuclei templates directory.", Default: "/opt/nuclei-templates"},
			{Key: "binary_path", Label: "nuclei binary", Description: "Override the nuclei executable path.", Default: ""},
		},
		Operations: []Operation{
			op("scan", "Template scan", "Run nuclei with the installed templates against one or more in-scope targets.", KindNetwork, 15*time.Minute, obj(map[string]any{
				"targets":         strArray("One or more absolute http(s) URLs. Every host must pass the task's target gate."),
				"severity":        map[string]any{"type": "array", "description": "Severity filter.", "items": enum("severity", "info", "low", "medium", "high", "critical", "unknown")},
				"tags":            strArray("Template tags (letters, digits, '-' and '_')."),
				"rate_limit":      integer("Maximum requests per second (1-500).", 1, 500),
				"timeout_seconds": integer("Per-request timeout in seconds (1-120).", 1, 120),
			}, "targets")),
			op("list", "Template inventory", "Count the installed templates by directory without running a scan.", KindStatus, 30*time.Second, obj(map[string]any{})),
		},
		Notes: []string{
			"Templates are read from the mounted image directory; nuclei auto-update is disabled so a scan uses the pinned corpus.",
			"Scan output is an observation. Verify findings before reporting them.",
		},
		DefaultEnabled: true,
	},
	{
		ID: "osv_scanner", Name: "OSV-Scanner", Category: CategoryVulnScan,
		Vendor: "Google", License: "Apache-2.0",
		Docs:          "https://github.com/google/osv-scanner",
		PinnedVersion: "v2.7.1",
		Binary:        "osv-scanner", EnvBin: "ARTEX_OSV_SCANNER",
		DefaultPaths: []string{"/usr/local/bin/osv-scanner"},
		VersionArgs:  []string{"--version"},
		Description:  "Dependency vulnerability scanner over lockfiles (OSV database). Scored vulnerabilities are recorded as dependency findings through the existing dependency pipeline; unscored ones are returned for manual review.",
		ConfigFields: []ConfigField{
			{Key: "binary_path", Label: "osv-scanner binary", Description: "Override the scanner executable path.", Default: ""},
		},
		Operations: []Operation{
			op("scan", "Dependency scan", "Scan a directory or specific lockfiles for known vulnerable dependencies.", KindLocal, 15*time.Minute, obj(map[string]any{
				"path":                       str("Directory relative to the task working directory (default '.')."),
				"lockfiles":                  strArray("Specific lockfiles relative to the task working directory."),
				"offline":                    boolean("Use only the local vulnerability database."),
				"download_offline_databases": boolean("Refresh the local offline database before scanning."),
			})),
		},
		Notes: []string{
			"Reuses DEVNOX HUNTER's existing dependency-scan pipeline and its CVSS scoring; no second scanner implementation.",
		},
		DefaultEnabled: true,
	},
	{
		ID: "seclists", Name: "SecLists", Category: CategoryVulnScan,
		Vendor: "Daniel Miessler et al.", License: "MIT",
		Docs:          "https://github.com/danielmiessler/SecLists",
		PinnedVersion: "2026.2",
		AssetDirs: []AssetDir{{
			Key: "root", Label: "Wordlist collection", Env: "ARTEX_SECLISTS_DIR",
			DefaultPath: "/opt/seclists", ConfigKey: "root_dir", Required: true,
		}},
		ConfigFields: []ConfigField{
			{Key: "root_dir", Label: "SecLists directory", Description: "Absolute path of the SecLists checkout.", Default: "/opt/seclists"},
		},
		Description: "Curated wordlists and payload lists used by the other tools (fuzzing, brute force, API discovery). DEVNOX HUNTER exposes the collection for discovery and path resolution; it never executes anything itself.",
		Operations: []Operation{
			op("list", "List collections", "List the top-level SecLists categories with file counts.", KindStatus, 30*time.Second, obj(map[string]any{})),
			op("wordlist", "Resolve wordlist", "Resolve a wordlist path under SecLists and report its size and line count.", KindLocal, 30*time.Second, obj(map[string]any{
				"path": str("Path relative to the SecLists root, for example 'Discovery/Web-Content/common.txt'."),
			}, "path")),
		},
		Notes: []string{
			"SecLists is a data set, not an executable; there is no binary to probe.",
			"Wordlists are readable by the unprivileged executor (mode 0644/0755).",
		},
		DefaultEnabled: true,
	},
	{
		ID: "kiterunner", Name: "Kiterunner", Category: CategoryAPIWeb,
		Vendor: "Assetnote", License: "AGPL-3.0",
		Docs:          "https://github.com/assetnote/kiterunner",
		PinnedVersion: "v1.0.2",
		Binary:        "kr", EnvBin: "ARTEX_KITERUNNER_BIN",
		DefaultPaths: []string{"/usr/local/bin/kr"},
		VersionArgs:  []string{"version"},
		Description:  "API route brute-forcer. The brute operation sends requests from a plain-text wordlist (SecLists) and returns JSON route hits; a target must pass the target gate first.",
		ConfigFields: []ConfigField{
			{Key: "binary_path", Label: "kiterunner binary", Description: "Override the kr executable path.", Default: ""},
		},
		Operations: []Operation{
			op("brute", "Route brute force", "Brute-force routes on one in-scope base URL using a text wordlist.", KindNetwork, 10*time.Minute, obj(map[string]any{
				"target":          str("Absolute http(s) base URL."),
				"wordlist":        str("Wordlist path: relative to the task working directory, or under SecLists when prefixed with 'seclists:'."),
				"concurrency":     integer("Concurrent hosts (1-50, default 5).", 1, 50),
				"timeout_seconds": integer("Per-request timeout in seconds (1-30).", 1, 30),
			}, "target", "wordlist")),
		},
		Notes: []string{
			"Kiterunner's own scan mode expects a .kite file; brute mode is used here because SecLists ships plain text wordlists.",
			"Redirects are not followed by the wrapper's default request settings; review hits before reporting anything.",
		},
		DefaultEnabled: true,
	},
	{
		ID: "jwt_tool", Name: "jwt_tool", Category: CategoryAPIWeb,
		Vendor: "ticarpi", License: "GPL-3.0",
		Docs:          "https://github.com/ticarpi/jwt_tool",
		PinnedVersion: "v2.3.0",
		Binary:        "jwt_tool", EnvBin: "ARTEX_JWT_TOOL_BIN",
		DefaultPaths: []string{"/usr/local/bin/jwt_tool"},
		VersionArgs:  []string{"-h"},
		VersionFile:  "/opt/jwt_tool/VERSION",
		Description:  "JWT analysis and offline dictionary cracking. 'decode' validates and decodes a token (no network); 'crack' tries a wordlist against the token's HMAC secret locally. Active exploit modes (-M/-X) are deliberately not exposed.",
		ConfigFields: []ConfigField{
			{Key: "binary_path", Label: "jwt_tool launcher", Description: "Override the jwt_tool launcher path.", Default: ""},
		},
		Operations: []Operation{
			op("decode", "Decode token", "Decode and validate the structure of a JWT without sending it anywhere.", KindToken, 30*time.Second, obj(map[string]any{
				"token": str("The JWT (header.payload.signature). Stored masked in the run history."),
			}, "token")),
			op("crack", "Dictionary crack", "Try a wordlist against the token's HMAC secret, offline.", KindToken, 5*time.Minute, obj(map[string]any{
				"token":    str("The JWT (header.payload.signature)."),
				"wordlist": str("Wordlist path: relative to the task working directory, or 'seclists:<path>'."),
			}, "token", "wordlist")),
		},
		Notes: []string{
			"Tokens are credentials: the raw value is masked in stored history and never written to the audit log.",
			"No active token attacks are implemented; use the dashboard/agent workflow after reviewing the decoded claims.",
		},
		DefaultEnabled: true,
	},
	{
		ID: "testssl", Name: "testssl.sh", Category: CategoryAPIWeb,
		Vendor: "Dirk Wetter", License: "GPL-2.0",
		Docs:          "https://github.com/drwetter/testssl.sh",
		PinnedVersion: "3.2.1",
		Binary:        "testssl.sh", EnvBin: "ARTEX_TESTSSL_BIN",
		DefaultPaths: []string{"/usr/bin/testssl.sh", "/usr/local/bin/testssl.sh"},
		VersionArgs:  []string{"--version"},
		Description:  "TLS/SSL configuration assessment of an in-scope endpoint. Produces structured findings (protocols, ciphers, certificate issues) as observations.",
		ConfigFields: []ConfigField{
			{Key: "binary_path", Label: "testssl.sh path", Description: "Override the testssl.sh path.", Default: ""},
		},
		Operations: []Operation{
			op("scan", "TLS assessment", "Run a testssl.sh scan and return its JSON findings.", KindNetwork, 10*time.Minute, obj(map[string]any{
				"target": str("Absolute https:// URL or host:port."),
			}, "target")),
		},
		Notes: []string{
			"Installed from Debian bookworm-backports (signed archive); version is pinned at build time.",
		},
		DefaultEnabled: true,
	},
	{
		ID: "masscan", Name: "Masscan", Category: CategoryNetwork,
		Vendor: "Robert David Graham", License: "AGPL-3.0",
		Docs:          "https://github.com/robertdavidgraham/masscan",
		PinnedVersion: "1.3.2",
		Binary:        "masscan", EnvBin: "ARTEX_MASSCAN_BIN",
		DefaultPaths: []string{"/usr/bin/masscan", "/usr/local/bin/masscan"},
		VersionArgs:  []string{"--version"},
		Description:  "High-speed port scanner. It needs raw sockets (CAP_NET_RAW) or root; DEVNOX HUNTER runs agent processes as an unprivileged executor, so the operation reports privilege_required instead of bypassing the model.",
		ConfigFields: []ConfigField{
			{Key: "binary_path", Label: "masscan binary", Description: "Override the masscan path.", Default: ""},
		},
		Operations: []Operation{
			{
				ID: "scan", Title: "Port scan",
				Description:       "Scan an in-scope host/CIDR for open ports. Requires CAP_NET_RAW; refused when unavailable.",
				Kind:              KindNetwork,
				Timeout:           10 * time.Minute,
				TimeoutSeconds:    600,
				RequiresPrivilege: true,
				AgentAllowed:      true,
				Schema: obj(map[string]any{
					"target": str("In-scope IPv4 address or CIDR."),
					"ports":  str("Port list, for example '80,443,8000-8100'."),
					"rate":   integer("Packets per second (100-10000).", 100, 10000),
				}, "target", "ports"),
			},
		},
		Notes: []string{
			"Not granting CAP_NET_RAW: the non-root execution model is a deliberate security boundary.",
			"Use nmap -sT (TCP connect) through the agent's Bash tool for unprivileged scanning.",
		},
		DefaultEnabled: true,
	},
	{
		ID: "hydra", Name: "Hydra", Category: CategoryNetwork,
		Vendor: "The Van Hauser / THC team", License: "AGPL-3.0",
		Docs:          "https://github.com/vanhauser-thc/thc-hydra",
		PinnedVersion: "9.4",
		Binary:        "hydra", EnvBin: "ARTEX_HYDRA_BIN",
		DefaultPaths: []string{"/usr/bin/hydra", "/usr/local/bin/hydra"},
		VersionArgs:  []string{"-h"},
		Description:  "Authorized authentication security testing against an in-scope service. Authorization-gated: agent and campaign runs are auto-authorized while autonomous execution is enabled, dashboard runs need the explicit authorization switch. Discovered credentials are reported masked; plaintext passwords are never persisted.",
		ConfigFields: []ConfigField{
			{Key: "binary_path", Label: "hydra binary", Description: "Override the hydra path.", Default: ""},
		},
		Operations: []Operation{
			{
				ID: "attack", Title: "Authorized credential test",
				Description: "Run a bounded credential test against one in-scope host and service (max 4 tasks, 3s inter-attempt wait).",
				Kind:        KindNetwork, Timeout: 10 * time.Minute, TimeoutSeconds: 600,
				RequiresAuthorization: true, AgentAllowed: true,
				Schema: obj(map[string]any{
					"target":   str("In-scope host name or IP."),
					"service":  enum("Protocol/service.", "ssh", "ftp", "telnet", "smtp", "http-get", "https-get", "smb", "rdp", "mysql", "postgres", "ldap2"),
					"port":     integer("Service port (1-65535).", 1, 65535),
					"userlist": str("Username list path (relative to the working directory or 'seclists:<path>')."),
					"passlist": str("Password list path (relative to the working directory or 'seclists:<path>')."),
				}, "target", "service", "userlist", "passlist"),
			},
			{
				ID: "custom_module", Title: "Custom hydra module",
				Description: "Run the same bounded credential test with any hydra service/module name that is not in the fixed allow-list (for example vnc, redis, snmp, imap). Authorization-gated: agent and campaign runs are auto-authorized while autonomous execution is enabled.",
				Kind:        KindNetwork, Timeout: 10 * time.Minute, TimeoutSeconds: 600,
				RequiresAuthorization: true, AgentAllowed: true,
				Schema: obj(map[string]any{
					"target":   str("In-scope host name or IP."),
					"module":   str("hydra service module name, for example vnc, redis, snmp, imap."),
					"port":     integer("Service port (1-65535).", 1, 65535),
					"userlist": str("Username list path (relative to the working directory or 'seclists:<path>')."),
					"passlist": str("Password list path (relative to the working directory or 'seclists:<path>')."),
				}, "target", "module", "userlist", "passlist"),
			},
		},
		Notes: []string{
			"Both scan operations are authorization-gated: the agent and autonomous campaigns auto-authorize them while autonomous execution is enabled; dashboard runs need the explicit authorization switch.",
			"Output is redacted: only the username, service and host of a successful attempt are kept; the password is replaced with [redacted].",
		},
		DefaultEnabled: true,
	},
	{
		ID: "ghidra", Name: "Ghidra + JDK 25", Category: CategoryBinary,
		Vendor: "NSA / Eclipse Temurin", License: "Apache-2.0 / GPL-2.0+CE",
		Docs:          "https://github.com/NationalSecurityAgency/ghidra",
		PinnedVersion: "12.2 (JDK 25.0.5.1)",
		Binary:        "ghidra-analyze", EnvBin: "ARTEX_GHIDRA_ANALYZE",
		DefaultPaths: []string{"/usr/local/bin/ghidra-analyze"},
		VersionArgs:  []string{"--artex-version"},
		VersionFile:  "/opt/ghidra/VERSION",
		Description:  "Headless reverse-engineering analysis of a file in the task workspace. The run imports the file into a temporary Ghidra project, runs the bundled ArtexSummary script and returns function/import/string counts as a structured report.",
		ConfigFields: []ConfigField{
			{Key: "binary_path", Label: "ghidra-analyze launcher", Description: "Override the headless launcher path.", Default: ""},
		},
		Operations: []Operation{
			op("analyze", "Headless analysis", "Analyze a binary from the task workspace and return a summary report.", KindLocal, 20*time.Minute, obj(map[string]any{
				"path":     str("File path relative to the task working directory."),
				"language": str("Optional Ghidra language ID, for example 'x86:LE:64:default'."),
			}, "path")),
		},
		Notes: []string{
			"Ghidra 12.2 requires JDK 25; the image installs Temurin 25 to /opt/java25 and the ghidra-analyze launcher exports JAVA_HOME.",
			"Projects are written under the task working directory and deleted after the run.",
		},
		DefaultEnabled: true,
	},
	{
		ID: "metasploit", Name: "Metasploit Framework", Category: CategoryAdversary,
		Vendor: "Rapid7", License: "BSD-3-Clause (framework)",
		Docs:          "https://github.com/rapid7/metasploit-framework",
		PinnedVersion: "Rapid7 signed apt channel (version reported at runtime)",
		Binary:        "msfconsole", EnvBin: "ARTEX_MSFCONSOLE_BIN",
		DefaultPaths: []string{"/usr/bin/msfconsole", "/opt/metasploit-framework/bin/msfconsole"},
		VersionArgs:  []string{"--version"},
		VersionFile:  "/opt/metasploit-framework/VERSION",
		Description:  "Metasploit Framework: module search and metadata inspection, plus one authorized exploit dispatch against an in-scope target. Exploit runs are authorization-gated; the agent and campaigns auto-authorize them while autonomous execution is enabled.",
		ConfigFields: []ConfigField{
			{Key: "binary_path", Label: "msfconsole path", Description: "Override the msfconsole path.", Default: ""},
		},
		Operations: []Operation{
			op("version", "Version", "Report the installed Metasploit version.", KindStatus, 30*time.Second, obj(map[string]any{})),
			op("search", "Module search", "Search module metadata (read-only).", KindStatus, 3*time.Minute, obj(map[string]any{
				"query": str("Search terms (letters, digits, space, '.', '_', '/', '-')."),
			}, "query")),
			op("module_info", "Module metadata", "Read one module's metadata: name, platform, rank, check support, options, targets and references. Nothing is executed.", KindStatus, 3*time.Minute, obj(map[string]any{
				"module": str("Module path, e.g. auxiliary/scanner/http/http_version (letters, digits, '.', '_', '/', '-')."),
			}, "module")),
			{
				ID: "exploit", Title: "Exploit execution",
				Description: "Dispatch one Metasploit module against an in-scope host with the operator's options. Authorization-gated: agent and campaign runs are auto-authorized while autonomous execution is enabled, dashboard runs need the explicit authorization switch. Supply either a module path or a CVE: when only a CVE is given, the host searches the installed modules and uses the highest-ranked exploit that matched. Output is the module transcript.",
				Kind:        KindNetwork, Timeout: 30 * time.Minute, TimeoutSeconds: 1800,
				RequiresAuthorization: true, AgentAllowed: true,
				Schema: obj(map[string]any{
					"module":  str("Module path, e.g. exploit/multi/http/... (letters, digits, '.', '_', '/', '-')."),
					"cve":     str("Alternative to module: a CVE id such as CVE-2021-44228; the exploit module is resolved from the installed modules."),
					"target":  str("In-scope target host or IP (set as RHOSTS unless options overrides it)."),
					"payload": str("Optional payload module path, e.g. cmd/unix/generic."),
					"options": map[string]any{"type": "object", "description": "Optional extra module options as uppercase names to string values (e.g. RPORT=443)."},
				}, "target"),
			},
		},
		Notes: []string{
			"Installed from Rapid7's signed apt repository; the repository signing key fingerprint is verified at build time.",
			"Exploit execution is authorization-gated: the agent and autonomous campaigns auto-authorize it while autonomous execution is enabled; dashboard runs need the explicit authorization switch.",
		},
		DefaultEnabled: true,
	},
	{
		ID: "routersploit", Name: "RouterSploit", Category: CategoryAdversary,
		Vendor: "threat9", License: "BSD-3-Clause",
		Docs:          "https://github.com/threat9/routersploit",
		PinnedVersion: "v3.4.7",
		Binary:        "rsf", EnvBin: "ARTEX_ROUTERSPLOIT_BIN",
		DefaultPaths: []string{"/usr/local/bin/rsf"},
		VersionArgs:  []string{"--artex-version"},
		VersionFile:  "/opt/routersploit/VERSION",
		Description:  "Embedded-device exploitation framework, installed in an isolated virtual environment. DEVNOX HUNTER exposes version and read-only module discovery/metadata, and can run an authorized check() or exploit against one in-scope target. Check and exploit runs are authorization-gated; the agent and campaigns auto-authorize them while autonomous execution is enabled.",
		ConfigFields: []ConfigField{
			{Key: "binary_path", Label: "rsf launcher", Description: "Override the rsf launcher path.", Default: ""},
		},
		Operations: []Operation{
			op("version", "Version", "Report the installed RouterSploit version.", KindStatus, 30*time.Second, obj(map[string]any{})),
			op("search", "Module discovery", "List modules matching every query word, with the target devices each module names. Read-only inventory of the installed module tree.", KindStatus, 3*time.Minute, obj(map[string]any{
				"query": str("Search words matched against module path, name, description and devices (letters, digits, space, '.', '_', '/', '-')."),
			}, "query")),
			op("module_info", "Module metadata", "Read one module's name, description, devices, authors, references and option names. Nothing is executed or sent.", KindStatus, 3*time.Minute, obj(map[string]any{
				"module": str("Module path, e.g. exploits/routers/linksys/... (letters, digits, '_', '/')."),
			}, "module")),
			{
				ID: "module_check", Title: "Device module check",
				Description: "Run a module's read-only check() against one in-scope target through the installed framework. Authorization-gated: agent and campaign runs are auto-authorized while autonomous execution is enabled. Supply either a module path or a CVE: when only a CVE is given, the host searches the installed modules and uses the highest-ranked device module that matched.",
				Kind:        KindNetwork, Timeout: 10 * time.Minute, TimeoutSeconds: 600,
				RequiresAuthorization: true, AgentAllowed: true,
				Schema: obj(map[string]any{
					"module":  str("Module path, e.g. exploits/routers/linksys/... (letters, digits, '_', '/')."),
					"cve":     str("Alternative to module: a CVE id; the device module is resolved from the installed modules."),
					"target":  str("In-scope target host or IP (set as 'target'; 'rhost' is also accepted by some modules)."),
					"port":    integer("Optional service port.", 1, 65535),
					"options": map[string]any{"type": "object", "description": "Optional extra module options as lowercase names to string values."},
				}, "target"),
			},
			{
				ID: "exploit", Title: "Exploit execution",
				Description: "Execute one RouterSploit module against an in-scope target with the operator's options. Authorization-gated: agent and campaign runs are auto-authorized while autonomous execution is enabled, dashboard runs need the explicit authorization switch. Supply either a module path or a CVE: when only a CVE is given, the host searches the installed modules and uses the highest-ranked device module that matched.",
				Kind:        KindNetwork, Timeout: 15 * time.Minute, TimeoutSeconds: 900,
				RequiresAuthorization: true, AgentAllowed: true,
				Schema: obj(map[string]any{
					"module":  str("Module path, e.g. exploits/routers/linksys/... (letters, digits, '_', '/')."),
					"cve":     str("Alternative to module: a CVE id; the device module is resolved from the installed modules."),
					"target":  str("In-scope target host or IP (set as 'target')."),
					"port":    integer("Optional service port.", 1, 65535),
					"options": map[string]any{"type": "object", "description": "Optional extra module options as lowercase names to string values."},
				}, "target"),
			},
		},
		Notes: []string{
			"Interactive console use is available through the agent's Bash tool (rsf); check and exploit dispatch is authorization-gated, with agent and campaign runs auto-authorized under autonomous execution.",
			"Non-interactive RouterSploit always runs the module; module_check therefore drives the framework's own check() through a helper instead.",
		},
		DefaultEnabled: true,
	},
	{
		ID: "sliver", Name: "Sliver (client)", Category: CategoryAdversary,
		Vendor: "BishopFox", License: "GPL-3.0",
		Docs:          "https://github.com/BishopFox/sliver",
		PinnedVersion: "v1.7.9",
		Binary:        "sliver-client", EnvBin: "ARTEX_SLIVER_BIN",
		DefaultPaths: []string{"/usr/local/bin/sliver-client"},
		VersionArgs:  []string{"version"},
		Description:  "Sliver client and bundled server. DEVNOX HUNTER reports client version and configuration presence, can start the bundled server as a managed loopback daemon, read back the running server's session metadata, and generate implants through that server. Server start and implant generation are authorization-gated; the agent and campaigns auto-authorize them while autonomous execution is enabled.",
		ConfigFields: []ConfigField{
			{Key: "binary_path", Label: "sliver-client binary", Description: "Override the client path.", Default: ""},
			{Key: "server_binary_path", Label: "sliver-server binary", Description: "Override the server path used by the managed-server operation.", Default: ""},
			{Key: "config_dir", Label: "Client config directory", Description: "Directory holding sliver-client connection profiles (defaults to ~/.sliver-client when empty).", Default: ""},
		},
		Operations: []Operation{
			op("version", "Version", "Report the installed Sliver client version.", KindStatus, 30*time.Second, obj(map[string]any{})),
			op("config_status", "Connection config status", "Report whether a client configuration is present (names/sizes only; no secrets).", KindStatus, 30*time.Second, obj(map[string]any{})),
			{
				ID: "server_start", Title: "Start managed server",
				Description: "Start the bundled Sliver server as a background daemon, wait until its gRPC listener accepts connections, and report the result. keep_running leaves the daemon up for later session and implant operations.",
				Kind:        KindStatus, Timeout: 2 * time.Minute, TimeoutSeconds: 120,
				RequiresAuthorization: true, AgentAllowed: true,
				Schema: obj(map[string]any{
					"bind":         enum("gRPC listener bind address.", "127.0.0.1", "0.0.0.0"),
					"port":         integer("gRPC listener port (1-65535).", 1, 65535),
					"keep_running": boolean("Leave the daemon running after the readiness check (default true)."),
				}),
			},
			{
				ID: "implant_generate", Title: "Generate implant",
				Description: "Generate an implant through the running Sliver server. The artifact is written to the task working directory and reported by name and size only.",
				Kind:        KindLocal, Timeout: 5 * time.Minute, TimeoutSeconds: 300,
				RequiresAuthorization: true, AgentAllowed: true,
				Schema: obj(map[string]any{
					"os":     enum("Target operating system.", "linux", "windows", "darwin"),
					"arch":   enum("Target architecture.", "amd64", "arm64", "386"),
					"format": enum("Artifact format.", "executable", "shared", "service", "shellcode"),
					"mtls":   boolean("Use the mutual-TLS transport (default HTTP)."),
					"server": str("Callback host:port for mTLS, or C2 host:port for HTTP (defaults to the managed loopback server)."),
					"name":   str("Output file name inside the working directory."),
				}, "os", "arch", "format", "server", "name"),
			},
			{
				ID: "session", Title: "Session metadata",
				Description: "List the sessions reported by the configured Sliver server: id, name, hostname, operating system, remote address and last check-in. Read-only; no session is created, killed or interacted with.",
				Kind:        KindStatus, Timeout: 30 * time.Second, TimeoutSeconds: 30,
				Schema: obj(map[string]any{
					"server": str("Reported server host:port when no managed state exists (defaults to 127.0.0.1:31337); the query itself uses the managed operator configuration."),
				}),
			},
		},
		Notes: []string{
			"The server is bundled at /usr/local/bin/sliver-server; server_start runs it as a daemon on loopback by default and only reports readiness.",
			"implant_generate requires a running server; agent and campaign runs are auto-authorized while autonomous execution is enabled, dashboard runs need the authorization switch. The planner selects server_start first and implant_generate after it when post-exploitation evidence exists. Only the artifact name and size are reported, never the payload.",
			"session is read-only metadata; the framework never interacts with, kills or tasks a session.",
		},
		DefaultEnabled: true,
	},
	{
		ID: "empire", Name: "PowerShell Empire", Category: CategoryAdversary,
		Vendor: "BC Security", License: "BSD-3-Clause",
		Docs:          "https://github.com/BC-SECURITY/Empire",
		PinnedVersion: "v7.1.0",
		Binary:        "empire-server", EnvBin: "ARTEX_EMPIRE_BIN",
		DefaultPaths: []string{"/usr/local/bin/empire-server"},
		VersionArgs:  []string{"--help"},
		VersionFile:  "/opt/empire/VERSION",
		Description:  "Post-exploitation framework installed in a Python 3.13 virtual environment. DEVNOX HUNTER reports version and reads health, listener, module and agent metadata from an operator-managed Empire REST API. It never starts the server, creates a listener, generates a stager or creates an agent.",
		ConfigFields: []ConfigField{
			{Key: "binary_path", Label: "empire-server path", Description: "Override the empire-server path.", Default: ""},
			{Key: "api_url", Label: "Empire REST API URL", Description: "Operator-managed Empire API base URL used by api_status, health, listeners, modules and agents (for example https://empire.example:1337).", Default: ""},
		},
		Operations: []Operation{
			op("version", "Version", "Report the installed Empire version.", KindStatus, 30*time.Second, obj(map[string]any{})),
			op("api_status", "API reachability", "Check whether the configured Empire REST API is reachable (HTTP status only).", KindStatus, 30*time.Second, obj(map[string]any{})),
			op("health", "API health and authentication", "Probe the configured Empire REST API health endpoint and, when credentials are configured, verify the login. The access token is discarded and never returned.", KindStatus, 30*time.Second, obj(map[string]any{})),
			op("listeners", "Listener metadata", "List the configured Empire listeners: id, name, template, enabled and host address only. Option values are never read or returned, and nothing is created or changed.", KindStatus, 30*time.Second, obj(map[string]any{})),
			op("modules", "Module metadata", "List the installed Empire modules: id, name, enabled, authors, language and technique metadata. Module options are never read and nothing is executed.", KindStatus, 60*time.Second, obj(map[string]any{})),
			op("agent", "Agent metadata", "List the Empire agents: id, name, hostname, internal IP, platform, process, check-in interval and alive state only. Nothing is created, tasked, killed or changed.", KindStatus, 30*time.Second, obj(map[string]any{})),
		},
		Notes: []string{
			"REST credentials are read only from ARTEX_EMPIRE_USER and ARTEX_EMPIRE_PASSWORD at startup; they are removed from the process environment and never stored, returned or logged.",
			"The REST client is read-only: it logs in, reads health, listener, module and agent metadata, and discards the access token.",
			"Empire server startup, listener creation and stager generation are not exposed as operations; only read-only metadata is available.",
			"PowerShell stager generation needs pwsh, which is not installed in this image.",
		},
		DefaultEnabled: true,
	},
	{
		ID: "starkiller", Name: "Starkiller", Category: CategoryAdversary,
		Vendor: "BC Security", License: "MIT",
		Docs:          "https://github.com/BC-SECURITY/Starkiller",
		PinnedVersion: "v4.1.0",
		AssetDirs: []AssetDir{{
			Key: "dist", Label: "GUI build output", Env: "ARTEX_STARKILLER_DIR",
			DefaultPath: "/opt/starkiller/dist", ConfigKey: "dist_dir", Required: true,
		}},
		ConfigFields: []ConfigField{
			{Key: "dist_dir", Label: "Starkiller dist directory", Description: "Absolute path of the built Starkiller web UI.", Default: "/opt/starkiller/dist"},
		},
		Description: "Web GUI for Empire. DEVNOX HUNTER serves the built static application under /starkiller/ (authenticated), reports its presence/version, and can sync Empire metadata (counts and sample names) through the read-only REST client; the GUI itself connects to an operator-managed Empire API.",
		Operations: []Operation{
			op("status", "Status", "Report whether the Starkiller build is present and its version.", KindStatus, 30*time.Second, obj(map[string]any{})),
			op("empire_sync", "Empire metadata sync", "Authenticate to the Empire REST API and report listener and module counts with sample names, confirming the endpoint the GUI should use. No metadata is modified.", KindStatus, 60*time.Second, obj(map[string]any{})),
		},
		Notes: []string{
			"Starkiller is a static Vue application; it has no server-side module of its own.",
			"empire_sync uses the API URL configured on the Empire tool and the ARTEX_EMPIRE_* credentials; no token is stored.",
			"The GUI requires an Empire REST endpoint with CORS access for the DEVNOX HUNTER origin.",
		},
		DefaultEnabled: true,
	},
}

// Tools returns the registry sorted by category then name.
func Tools() []Tool {
	out := append([]Tool(nil), tools...)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Category == out[j].Category {
			return out[i].Name < out[j].Name
		}
		return categoryRank(out[i].Category) < categoryRank(out[j].Category)
	})
	return out
}

func categoryRank(c Category) int {
	switch c {
	case CategoryVulnScan:
		return 0
	case CategoryAPIWeb:
		return 1
	case CategoryNetwork:
		return 2
	case CategoryBinary:
		return 3
	case CategoryAdversary:
		return 4
	}
	return 5
}

// Categories returns the category order used by the dashboard.
func Categories() []Category {
	return []Category{CategoryVulnScan, CategoryAPIWeb, CategoryNetwork, CategoryBinary, CategoryAdversary}
}

// Find returns one tool by id.
// toolAliases maps binary/CLI names agents commonly guess to registry IDs, so
// `advanced_tool` calls like tool="nuclei" resolve instead of erroring.
var toolAliases = map[string]string{
	"nuclei":                 "nuclei_templates",
	"nuclei-templates":       "nuclei_templates",
	"osv":                    "osv_scanner",
	"osv-scanner":            "osv_scanner",
	"testssl.sh":             "testssl",
	"msfconsole":             "metasploit",
	"metasploit-framework":   "metasploit",
	"meterpreter":            "metasploit",
	"empire":                 "empire",
	"powershell-empire":      "empire",
	"starkiller-ng":          "starkiller",
	"routeruse":              "routersploit",
	"routerSploit":           "routersploit",
	"sliver-client":          "sliver",
	"sliver":                 "sliver",
	"kiterunner":             "kiterunner",
	"kr":                     "kiterunner",
	"jwt-tool":               "jwt_tool",
	"jsontoken":              "jwt_tool",
	"masscan":                "masscan",
	"hydra":                  "hydra",
	"ghidra":                 "ghidra",
	"seclists":               "seclists",
	"browser":                "browser",
	"playwright":             "browser",
	"autonomous-browser":     "browser",
}

// CanonicalID resolves an agent-supplied tool name (alias or ID) to a registry
// ID. ok is false when nothing matches.
func CanonicalID(id string) (string, bool) {
	id = strings.ToLower(strings.TrimSpace(id))
	if id == "" {
		return "", false
	}
	if _, ok := Find(id); ok {
		return id, true
	}
	if canon, ok := toolAliases[id]; ok {
		if _, ok := Find(canon); ok {
			return canon, true
		}
	}
	return "", false
}

// UnknownToolMessage builds the rejection text for an unmatched tool name. It
// lists the registry IDs and reminds the caller that raw CLI binaries run via
// Bash, which is where nmap/ffuf-style one-shot scans belong.
func UnknownToolMessage(id string) string {
	ids := make([]string, 0, len(tools))
	for _, t := range tools {
		ids = append(ids, t.ID)
	}
	return fmt.Sprintf("unknown tool %q; registered tools: %s. For raw CLI binaries (nmap, ffuf, gobuster, nikto, wpscan, amass, arjun, paramspider, gowitness, dnsx, naabu, gau, katana, httpx, subfinder, dalfox, sqlmap) use the Bash tool instead.", id, strings.Join(ids, ", "))
}

func Find(id string) (Tool, bool) {
	id = strings.ToLower(strings.TrimSpace(id))
	for _, t := range tools {
		if t.ID == id {
			return t, true
		}
	}
	if canon, ok := toolAliases[id]; ok {
		for _, t := range tools {
			if t.ID == canon {
				return t, true
			}
		}
	}
	return Tool{}, false
}

// FindOperation returns one operation of a tool.
func (t Tool) FindOperation(id string) (Operation, bool) {
	for _, o := range t.Operations {
		if o.ID == id {
			return o, true
		}
	}
	return Operation{}, false
}

// DefaultConfig returns the initial (non-secret) config values of a tool.
func (t Tool) DefaultConfig() map[string]string {
	out := map[string]string{}
	for _, f := range t.ConfigFields {
		if f.Default != "" {
			out[f.Key] = f.Default
		}
	}
	return out
}

// IDs returns every registered tool id.
func IDs() []string {
	out := make([]string, 0, len(tools))
	for _, t := range tools {
		out = append(out, t.ID)
	}
	return out
}
