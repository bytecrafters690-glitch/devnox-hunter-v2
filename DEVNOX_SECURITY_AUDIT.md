# DEVNOX HUNTER — Security Audit

**Audit date:** 2026-11-30  
**Audited source root:** `/home/asad/CascadeProjects/DEVNOX-HUNTER`  
**Running deployment:** isolated `devnox-hunter-*` Docker stack  
**Overall security status:** **PARTIALLY IMPLEMENTED**

## 1. Scope, method and limits

This report reviews authentication, authorization, tenant isolation, offensive-operation gates, process isolation, secrets, API security, outbound requests, SSRF/DNS-rebinding defenses, traffic handling, auditability, dependency risk, container boundaries, reliability controls and backup exposure.

Evidence used:

- Source and test inspection across `server`, `guard`, `intercept`, `egress`, `agent`, `advtool`, `db`, `traffic`, `notify`, `mcphttp` and `config`.
- Running-container identity, capabilities, mounts, ports, health and resource settings.
- PostgreSQL route, migration and row-level-control inspection.
- Unauthenticated API checks and read-only runtime queries.
- Go build/vet and explicit-package test results documented in [DEVNOX_TESTING_AND_RUNTIME_REPORT.md](DEVNOX_TESTING_AND_RUNTIME_REPORT.md).
- Frontend dependency audit documented in the same report.

No live exploit, credential attack, destructive test, external target scan, container escape, penetration test of the host, or real cloud/SIEM tenant test was performed. A missing PostgreSQL row-level-security policy is a defense-in-depth finding, not proof that every application query bypasses ownership filters.

No password, API key, database password, JWT, private key or other credential is reproduced in this report. The pre-existing `artex-*` stack was not modified.

## 2. Executive security verdict

DEVNOX HUNTER has substantial security engineering: bcrypt passwords, JWT sessions, per-request member checks, route authorization, CORS/CSRF handling, request-size caps, target-admission hooks, executor UID/GID dropping, confined agent file tools, sealed database secrets, SSRF-aware outbound clients, tool redaction, audit records and no-new-privileges container settings.

It is **not safe to expose as a general multi-user Internet service in its current default configuration**:

1. Global administrative route families are missing `adminOnly`, allowing an authenticated member to reach management operations that the UI presents as administrator-only.
2. The server runs as root; child privilege dropping reduces impact but does not remove documented root path/symlink races.
3. Autonomous execution and intrusive verification default on, while the target/goal guard defaults permissive.
4. The application intercepts only some network paths; raw shell/scanner traffic can bypass proxy-based capture and pacing.
5. Traffic and evidence can contain plaintext-sensitive material; TLS upstream verification is disabled in the MITM proxy.
6. The frontend dependency audit contains one critical and 12 high findings.
7. No database RLS, MFA/SSO, complete sandboxing, verified backup/restore process or full runtime attestation was established.

The highest-priority correction is consistent server-side authorization for global management routes, followed by fail-closed target/egress defaults and stronger process/container isolation.

## 3. Security-control status ledger

| Control | Status | Evidence | Qualification |
|---|---|---|---|
| Password hashing and session authentication | IMPLEMENTED & VERIFIED | `server/auth.go:190-257`, `server/auth.go:735-865`; auth tests; unauthenticated requests returned 401 | Bcrypt and seven-day JWT verified statically and by tests; no independent cryptographic review |
| Login throttling | IMPLEMENTED & VERIFIED | `server/auth.go:744-754`; login-limit tests | Per-client-IP throttling exists; there is no per-account lockout |
| Token revocation after password/role/disable changes | IMPLEMENTED & VERIFIED | `server/auth.go:229-292`; epoch/role tests | Member tokens are checked against the users table on requests |
| CORS allowlist | IMPLEMENTED & VERIFIED | `server/cors.go:19-55`, `server/cors.go:91-122`; tests | Cross-origin wildcard access is not used |
| Cookie-mutation CSRF check | IMPLEMENTED & VERIFIED | `server/cors.go:124-148`; `server/auth.go:404-418`; tests | Applies to cookie-authenticated mutations; bearer requests rely on preflight |
| Member task/conversation/finding isolation | IMPLEMENTED BUT NOT FULLY VERIFIED | `server/identity.go:57-155`, `server/identity.go:222-273`; isolation tests | Strong for recognized task/conversation/finding routes; global and non-path resources need review |
| Administrator authorization for management routes | PARTIALLY IMPLEMENTED | `server/server.go:908-915`, `1058-1075`, `1184-1196`, `1259-1263`; missing wrappers elsewhere | Several global route families are reachable by any authenticated member |
| Task-scoped authorization-gated operations | IMPLEMENTED & VERIFIED | `server/execution.go:101` and explicit `authorize=true` check; execution tests | Code/test-backed; live campaigns were not exercised |
| Target admission and declared-target extraction | PARTIALLY IMPLEMENTED | `guard/guard.go`, `intercept/target_gate.go`, `server/target_gate_wiring_test.go` | Implemented and tested, but current defaults disable the intended default gate |
| Egress proxy/redirect validation | IMPLEMENTED BUT NOT FULLY VERIFIED | `intercept`, `egress`, `traffic`; target dial and redirect tests | Proxy-mediated clients are protected; raw sockets/commands are not proven contained |
| Agent executor privilege drop | IMPLEMENTED BUT NOT FULLY VERIFIED | `server/execpriv.go:24-65`, `server/execpriv_unix.go:38-55`; container runtime identity | Default UID/GID 10001 confirmed; default drop can degrade if it cannot be applied |
| Confined agent file tools | IMPLEMENTED & VERIFIED | `agent/filetools.go:167`; confinement tests | `os.Root` boundaries are source/test-backed for those file tools |
| Full agent sandbox | MISSING | `SECURITY.md:52-54` | Privilege drop is containment, not a sandbox |
| Secret encryption/sealing at rest | IMPLEMENTED BUT NOT FULLY VERIFIED | `db/secrets.go`, `db/secrets_test.go`, evidence/LLM-record sealing tests | Sealed fields and wrong-key failures are tested; key custody was not independently audited |
| Secret redaction in tool output | IMPLEMENTED BUT NOT FULLY VERIFIED | `advtool/util.go:71-87`, `advtool/run.go:317-318`; redaction tests | Pattern-based; cannot guarantee detection of every secret format |
| LLM model-list SSRF controls | IMPLEMENTED & VERIFIED | `server/server_mgmt.go:2506-2865`, `server/llm_models_ssrf_test.go` | Redirect and dial-time checks cover rebinding; private endpoints require explicit configuration |
| MCP/notification SSRF controls | IMPLEMENTED & VERIFIED | `mcphttp/client.go`, `server/mcp_policy.go`, `notify/http.go`, `notify/email.go`; SSRF tests | Notification local-target bypass is explicit configuration; metadata/link-local defaults are blocked |
| API request-size limits | IMPLEMENTED & VERIFIED | `server/server_mgmt.go:89-168`; route-specific caps and tests | Non-multipart default 32 MiB; multipart and selected routes have their own limits |
| HTTP header/read/idle timeouts | IMPLEMENTED & VERIFIED | `cmd/artex/main.go:226-234` | Write timeout intentionally absent to avoid cutting streams |
| Advanced-tool and run audit | IMPLEMENTED BUT NOT FULLY VERIFIED | `server/advanced_tools.go`, `advtool/run.go`, runtime `advanced_tool_runs` | Persisted history exists; completeness across every bypass path was not proven |
| Database row-level security | MISSING | PostgreSQL `pg_policies` inspection; no SQL RLS policies found | Ownership enforcement currently depends on application queries |
| MFA/SSO/OIDC | MISSING | `server/server.go:897-906`, `web/src/lib/auth.ts` | Local password/JWT only |
| Container capability restriction | IMPLEMENTED & VERIFIED | `docker-compose.yml:31-34`; live container inspection | No added capabilities; `no-new-privileges:true` |
| CPU/memory/PID limits | MISSING | Compose and live container inspection | No explicit limits were configured |
| Read-only root filesystem | MISSING | Compose and live container inspection | Root filesystem remains writable |
| TLS verification for MITM upstreams | BROKEN | `traffic/traffic.go:275-276` | `SslInsecure: true` disables upstream certificate verification |
| Dependency security gate | BROKEN | `npm audit` evidence | One critical, 12 high, eight moderate findings |
| Backup/restore verification | MISSING | Operational/test review | No successful restore drill or migration rollback proof |

## 4. Confirmed findings

Severity is an audit judgement, not a formal CVSS calculation.

### SEC-01 — Global management routes lack consistent administrator authorization

**Severity:** High  
**Status:** CONFIRMED  
**Evidence:**

`server/server.go` wraps account management, workspace, settings, notifications, logs, raw LLM records, detection connector writes and ScopeSentry management with `s.adminOnly(...)`. However, the following global route families are registered without that wrapper:

- Task categories and templates: `server/server.go:927-935`.
- Advanced-tool configuration, health and system runs: `server/server.go:988-1001`.
- Most company/asset management: `server/server.go:1101-1112`.
- Agent CRUD, prompts, wrapups, triggers and visibility: `server/server.go:1222-1242`.
- Built-in/custom tools and custom-tool test execution: `server/server.go:1244-1251`.
- MCP CRUD, discovery and refresh: `server/server.go:1253-1257`.
- Most skill creation/upload/edit/delete and visibility changes: `server/server.go:1265-1283`.
- LLM profile CRUD and activation: `server/server.go:1285-1288`.
- Resource visibility toggles: `server/server.go:1279-1283`.

`memberScope` only enforces ownership for recognized `/api/tasks/{id}`, `/api/conversations/{id}`, finding and selected query-parameter paths (`server/identity.go:57-155`). It does not impose administrator authorization on those global resources.

**Impact:** A valid non-admin account may be able to alter global agent behavior, enable or bind tools/skills, create or test custom executable tools, change global prompt/configuration data, or invoke system-scoped advanced-tool operations. Exact effect varies by handler-specific validation and executor privilege, but the route-level role boundary is missing.

**Required fix:** Apply explicit administrator middleware to global management mutations and sensitive reads. Separate legitimate member-owned resources, such as member LLM profiles, from global profiles using explicit ownership checks rather than removing authorization. Add negative authorization tests for every global route family.

### SEC-02 — Default target/goal authorization behavior is permissive

**Severity:** High  
**Status:** CONFIRMED  
**Evidence:**

- Default runtime enables autonomous planning, autonomous execution, intrusive verification, isolated proof and remediation retest (`config/runtime.go:57-77`).
- Current deployment settings have the target gate and LLM target guard disabled.
- Target-admission and declared-target extraction code exists in `guard` and `intercept`, with extensive tests, but an optional gate does not become mandatory merely because its implementation is present.
- `config/runtime.go:120-130` states target ownership/scope approval is mandatory, which conflicts with the observed disabled effective gate.

**Impact:** In the current configuration, model-generated commands and autonomous work have a weaker default authorization boundary than the mandatory-control description implies. This increases accidental out-of-scope activity and the effect of prompt injection.

**Required fix:** Choose one truthful security model. For a safe multi-user deployment, default to explicit scope approval and fail closed for unknown/declared targets. If a permissive mode remains, require an administrator-owned, audited, time-bounded override and stop describing the gate as always enforced.

### SEC-03 — Raw command/scanner network paths bypass proxy-only egress guarantees

**Severity:** High  
**Status:** CONFIRMED DESIGN GAP  
**Evidence:**

- Bash receives proxy environment variables and CA configuration (`agent/chat.go:198`, `agent/planner.go:566`).
- The pacing documentation explicitly states that raw scanners and commands that bypass the proxy are not paced (`agent/noise_profile.go:67`).
- Advanced binaries are started directly (`advtool/run.go:306`, `advtool/resolve.go:177`).
- Compose provides ordinary container networking but no transparent network firewall, namespace proxy or per-task network policy (`docker-compose.yml:17-91`).
- `SECURITY.md:54` acknowledges that the executor can reach loopback/API/database services when networking permits.

**Impact:** Proxy-enforced capture, pacing, redirect checks and destination admission are not a complete egress boundary. A command can ignore proxy variables or use a raw socket/scanner and reach destinations outside the application-mediated path.

**Required fix:** Enforce egress at the container/network layer, or run each task in a restricted network namespace with an explicit allowlist. Treat application checks as defense in depth, not the sole network control. Add negative tests proving direct-socket bypass is impossible in the deployed topology.

### SEC-04 — Root server and documented residual filesystem races

**Severity:** High  
**Status:** CONFIRMED RESIDUAL RISK  
**Evidence:**

- Server process runs as root; agent children default to UID/GID 10001 (`server/execpriv.go:24-65`).
- Child credentials and confined file tools are meaningful controls (`server/execpriv_unix.go:38-55`, `agent/filetools.go:167`).
- `SECURITY.md:52-54` explicitly documents remaining root path-based operations and check/open races for scan ingestion, chat uploads, archive packaging, background output and `ask_operator` image staging.
- Default privilege-drop failure degrades to same-UID execution with a log line (`server/execpriv.go:68-75`).

**Impact:** A compromised or prompt-injected executor may exploit residual root read/write races or gain server-equivalent filesystem/network access. The audit did not attempt exploitation; the risk is supported by the project's own threat model.

**Required fix:** Run the server unprivileged where feasible. Replace check-then-open path operations with descriptor-relative, no-follow operations; eliminate root-side handling of executor-controlled paths; isolate tasks into separate containers or a real sandbox; fail closed when the configured isolation cannot be applied.

### SEC-05 — MITM upstream certificate verification is disabled

**Severity:** High  
**Status:** CONFIRMED  
**Evidence:** `traffic/traffic.go:275-276` constructs the proxy with `SslInsecure: true`.

**Impact:** The recording proxy does not authenticate upstream TLS certificates. An on-path attacker can impersonate HTTPS targets, alter testing traffic and invalidate evidence integrity.

**Required fix:** Enable upstream certificate verification. Support an explicit operator-managed CA bundle for authorized lab targets instead of globally disabling verification. Add tests proving invalid upstream certificates fail closed.

### SEC-06 — Interception can fail open and leave traffic unrecorded

**Severity:** Medium  
**Status:** CONFIRMED  
**Evidence:** `traffic/traffic.go:218-222` defines the fail-open passthrough set; `traffic/traffic.go:496-524` marks a host for transparent tunneling after MITM failure and logs that it is not recorded.

**Impact:** Traffic can reach the target without evidence capture, weakening auditability and potentially bypassing rewrite/admission behavior on subsequent requests during the passthrough window.

**Required fix:** Make fail-open an explicit, administrator-controlled mode. For evidence-sensitive campaigns, fail closed or emit a durable high-severity audit event and block claims of complete capture.

### SEC-07 — Sensitive session token stored in JavaScript-readable storage and cookie

**Severity:** Medium  
**Status:** CONFIRMED  
**Evidence:** `web/src/lib/auth.ts` stores the JWT in `localStorage` under `artex_token` and also sets a JavaScript cookie with `SameSite=Lax`.

**Impact:** Any successful same-origin script injection can read and exfiltrate the session token. The dual storage increases exposure and complicates cookie hardening.

**Required fix:** Prefer a server-issued `HttpOnly`, `Secure`, `SameSite` session cookie with CSRF protection. Remove `localStorage` token storage. If bearer tokens remain for CLI/SSE, separate those flows from browser sessions.

### SEC-08 — No MFA, SSO/OIDC or email ownership verification

**Severity:** Medium  
**Status:** CONFIRMED  
**Evidence:** Authentication routes and claims are local username/password/JWT only (`server/server.go:897-906`, `server/auth.go:181-243`). Registration/reset supports email fields but no external identity provider or verified-email challenge was established.

**Impact:** Password compromise is sufficient for account access; there is no strong second factor or centralized enterprise identity lifecycle.

**Required fix:** Add MFA for administrators, optional/enforced MFA for members, OIDC/SAML support, verified email ownership and auditable identity linking.

### SEC-09 — Database isolation depends on application enforcement; RLS absent

**Severity:** Medium  
**Status:** CONFIRMED DEFENSE-IN-DEPTH GAP  
**Evidence:** Application ownership filters exist in `server/identity.go` and scoped database methods. PostgreSQL migration inspection found no row-level-security policies.

**Impact:** A future query, reporting path, administrative tool or SQL defect can bypass tenant boundaries. Compromise of the application DB role would expose all rows.

**Required fix:** Add RLS policies for tenant-owned tables with a request-scoped identity, separate migration/owner roles, and automated cross-tenant negative tests. Review global/shared tables explicitly rather than applying a blanket policy.

### SEC-10 — Container resource and filesystem isolation are incomplete

**Severity:** Medium  
**Status:** CONFIRMED  
**Evidence:** Compose sets `no-new-privileges` and publishes ports on loopback, but provides no CPU, memory or PID limits and no read-only root filesystem (`docker-compose.yml:17-91`). Live container inspection matched this configuration.

**Impact:** A runaway scan, fork bomb, decompression path, large upload or compromised agent can exhaust host/container resources or persist changes in the container filesystem.

**Required fix:** Add CPU/memory/PID limits, a read-only root filesystem with narrowly scoped writable mounts, appropriate `tmpfs`, log/storage quotas and restart/backoff policy. Test behavior at the limits.

### SEC-11 — Frontend dependencies include critical/high findings

**Severity:** High  
**Status:** CONFIRMED  
**Evidence:** `npm audit` reported one critical, 12 high and eight moderate findings. Direct flagged packages include `shadcn` and `zod`; a critical transitive issue affects `proxy-addr` trust handling for IPv4-mapped IPv6 addresses.

**Impact:** Depending on reachability, vulnerable dependencies can undermine request handling or introduce exploitable library flaws. The audit did not turn the dependency result into a live exploit.

**Required fix:** Update affected direct/transitive packages, regenerate lockfiles, run regression/security tests and enforce `npm audit --audit-level=high` in CI. Review whether `proxy-addr` is reachable in the built server or tooling.

### SEC-12 — Source/runtime provenance is not reproducible from the audited checkout

**Severity:** Medium  
**Status:** CONFIRMED LIMITATION  
**Evidence:** The source tree contains extensive pre-existing modifications. The running image is `devnox-hunter:local`; the full source-to-image rebuild was interrupted. Runtime Go version is 1.26.11 while source `go.mod` requests the 1.26.10 toolchain line.

**Impact:** Security conclusions about the checkout cannot automatically be attributed to the exact running binary. A patched source tree and deployed image may diverge.

**Required fix:** Produce a clean, tagged build from a reviewed commit, record image digest and SBOM, sign/attest artifacts, and deploy the exact audited artifact before final production acceptance.

### SEC-13 — Traffic and evidence retention increase breach impact

**Severity:** Medium  
**Status:** CONFIRMED  
**Evidence:** Traffic capture, blobs, LLM bodies, finding evidence, task archives and transcripts are persisted. Some sensitive columns are sealed; the traffic proxy itself records request/response content and uses plaintext storage paths. Current data includes substantial activity and LLM usage rows.

**Impact:** A data-directory or database compromise can expose target credentials, session material, source code, personal data and exploit evidence even when individual application responses are authorized.

**Required fix:** Define retention and deletion policy, encrypt volumes/backups, restrict host directory permissions, minimize recorded secrets, provide audited purge workflows and test restoration from encrypted backups.

### SEC-14 — Login throttling lacks per-account lockout and MFA

**Severity:** Low  
**Status:** CONFIRMED LIMITATION  
**Evidence:** `server/auth.go:744-754` implements per-IP throttling and `server/auth.go:746-747` explicitly states there is no per-account lockout.

**Impact:** Distributed attempts can evade a single-IP bucket; shared NAT users can affect each other. This is not evidence of an immediate bypass, but it weakens brute-force resistance.

**Required fix:** Combine per-IP, per-account and global risk controls with progressive delays, alerting and MFA. Avoid permanent lockouts that enable denial of service.

### SEC-15 — Setup bootstrap token is printed to server logs

**Severity:** Low  
**Status:** CONFIRMED DESIGN RISK  
**Evidence:** `server/auth.go:439-475` logs the one-time setup token when no administrator password exists.

**Impact:** Anyone with access to startup logs during initial setup can initialize the administrator account. The token is one-time, limiting duration, but log access may be broader than intended.

**Required fix:** Support a one-time local file, console-only interaction or operator-provided secret with a short expiry; redact it from centralized logs after use.

## 5. Controls that are genuinely present

These controls should not be lost while addressing the findings:

- **Authentication:** bcrypt password hashes, generic login failures, password/token versioning, disabled/pending account handling and per-IP login throttling.
- **Authorization:** explicit `adminOnly` on account management, logs, workspace, settings, notifications, raw LLM records, detection connector credentials and ScopeSentry management.
- **Tenant scoping:** middleware for task, conversation and finding ownership plus handler/database scoped queries.
- **Browser security:** explicit CORS origin allowlist, no wildcard credentialed CORS, origin-aware cookie mutation checks and `nosniff`.
- **Request limits:** default 32 MiB non-multipart cap plus smaller route-specific limits, upload caps, archive extraction limits and bounded external response reads.
- **Process containment:** unprivileged child UID/GID, no added capabilities, `no-new-privileges`, isolated run directories, root-owned custom-tool scripts and protected spill directories.
- **File-tool confinement:** `os.Root` and symlink escape rejection for agent Read/Write/Edit-style tools.
- **Secrets:** sealed columns for API keys, proxy credentials, custom-tool executable specs, LLM bodies, HTTP sequence specs, credentials, evidence heads and other sensitive records; wrong-key startup/read failures.
- **SSRF:** model-list, MCP and notification clients block private/link-local/metadata destinations by default, validate redirects and pin/check dial addresses. Explicit private-endpoint exceptions are configuration-controlled.
- **Audit:** advanced-tool lifecycle, authorization decisions, target-gate events and run history are persisted in multiple paths.
- **Operational HTTP settings:** header/read/idle timeouts are configured; write timeout is deliberately omitted for streaming.

## 6. Target, command and tool authorization review

### 6.1 Campaign start

`server/execution.go:101` requires explicit `authorize=true` before starting an execution campaign. Execution tests cover this behavior. This is a real gate, not only UI text.

### 6.2 Approval state

Pending execution approvals and operator hints are held in memory. Restart loses that state. This is a reliability and authorization-audience problem: an approval is not a durable, replayable authorization record.

### 6.3 Tool dispatch

Advanced tools use explicit argv construction, bounded output, cancellation, timeouts, privilege checks and redaction (`advtool/run.go`). This avoids shell interpolation in the advanced-tool runner. Bash and custom tools remain arbitrary command surfaces by design and require stronger containment.

### 6.4 Skills and MCP

All eight agents can access all 260 filesystem skills. The corpus includes persistence, C2, evasion and webshell material. Both configured MCP servers are disabled. Skill availability is therefore not equivalent to a least-privilege agent policy.

### 6.5 External binaries

The runtime contains many security tools. Missing cloud/Kubernetes/AD binaries were confirmed; see [DEVNOX_TOOLS_AND_SKILLS_AUDIT.md](DEVNOX_TOOLS_AND_SKILLS_AUDIT.md). Availability of a binary does not prove authorization, successful execution or safe integration.

## 7. Secrets review

Implemented:

- Secret key file/environment support (`ARTEX_SECRET_KEY`, `secret.key`).
- Column-specific sealing and wrong-key detection.
- Key material kept outside the data file manager.
- Server environment sealing/scrubbing on Linux (`cmd/artex/main.go:87`, `server/envseal_linux.go`).
- Tool-output redaction for selected credential patterns.
- Redacted advanced-tool summaries and URLs.

Not established:

- Independent review of the cryptographic construction, nonce handling and key rotation.
- External KMS/HSM integration and separation of duties.
- Guaranteed redaction of arbitrary credentials in logs/traffic/LLM prompts.
- Encrypted host volumes or verified encrypted backups.
- Secret scanning across all archived/imported data formats.

## 8. SSRF, redirects and DNS rebinding review

The model-listing path is comparatively strong:

- Accepts only HTTP(S).
- Blocks loopback, RFC1918, unique-local, link-local, metadata, unspecified and multicast addresses by default.
- Validates redirects.
- Revalidates at dial time to prevent DNS rebinding.
- Allows exact private endpoints only through explicit configuration while retaining metadata/link-local restrictions.

MCP and notification paths have similar dial-time protections and tests. These are verified at unit/integration level.

The broader agent shell is not equivalent: proxy variables are advisory to arbitrary programs. Network-level egress enforcement remains necessary.

## 9. Traffic confidentiality and integrity

Confirmed risks:

1. Plaintext capture/storage of request and response bodies.
2. Upstream TLS certificate verification disabled (`SslInsecure: true`).
3. Fail-open transparent tunneling after interception failures.
4. Capture completeness depends on clients using the proxy.
5. Raw LLM/traffic/evidence views contain operationally sensitive data.
6. Retention, purge and encrypted backup behavior are not fully verified.

Traffic data should be treated as a high-value secret store, not as harmless diagnostic logs.

## 10. Dependency and supply-chain review

- Frontend audit: one critical, 12 high, eight moderate.
- `shadcn` and `zod` are directly flagged; `proxy-addr` is a critical transitive concern.
- Biome and i18n quality gates also fail, but those are quality issues rather than direct vulnerabilities.
- The runtime image was not rebuilt from a clean source during this audit.
- No SBOM, image signature, provenance attestation or reproducible-build verification was available.

A production release should block on unresolved high/critical dependencies and publish an SBOM plus image digest.

## 11. Reliability controls with security impact

- Server HTTP header/read/idle timeouts are configured.
- Advanced tools have hard timeouts and bounded output.
- Many external response reads are capped.
- Request bodies and uploads have size limits.
- Database availability errors generally fail closed for authorization-sensitive reads.
- Login and password-change throttling exist.
- Pending approvals/hints are memory-only and lost on restart.
- No CPU/memory/PID limits are configured.
- No load/chaos test, backup restore drill or migration rollback test was completed.
- No comprehensive race result was obtained.

## 12. Prioritized remediation

### P0 — before any broader exposure

1. Add administrator authorization to global management route families and negative tests.
2. Make target/scope approval fail closed by default; reconcile documentation with behavior.
3. Enable upstream TLS verification in the traffic proxy.
4. Enforce network egress outside advisory proxy variables.
5. Rebuild and deploy a clean, reviewed image; record digest/SBOM.
6. Remediate critical/high frontend dependencies.

### P1 — before production multi-user use

1. Move browser sessions to `HttpOnly`/`Secure` cookies; remove token localStorage storage.
2. Add MFA and enterprise SSO/OIDC.
3. Run server unprivileged and remove residual root path races.
4. Add read-only root filesystem, CPU/memory/PID limits and narrow writable mounts.
5. Add database RLS and cross-tenant negative tests.
6. Persist approvals, authorization decisions and campaign intent durably.
7. Define traffic/evidence retention, encryption and purge policy.

### P2 — hardening and assurance

1. Add KMS/HSM key management and rotation runbooks.
2. Add complete audit coverage tests for bypass paths.
3. Add image signing, provenance and dependency policy enforcement.
4. Complete race, load, chaos, restore and migration-rollback testing.
5. Reduce all-agent/all-skill access using explicit least-privilege bundles.
6. Add security regression tests for CORS, CSRF, SSRF, rebinding, path traversal, archive extraction and cross-tenant access.

## 13. Final security conclusion

DEVNOX HUNTER is not a security-empty prototype: it has real authentication, scoped authorization, gated campaign starts, secret sealing, SSRF-aware clients, child privilege dropping and audit persistence. However, the global management authorization gap, permissive target defaults, root containment limits, proxy-only egress model, disabled upstream TLS verification and dependency findings prevent a production-security approval.

**Recommended release gate:** do not expose the current default deployment beyond a trusted lab/administrator boundary until P0 items are fixed and independently verified.
