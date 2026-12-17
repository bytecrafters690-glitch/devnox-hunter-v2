# DEVNOX HUNTER — Real Tool Verification Report

Date: 2026-11-22. This report states exactly what was executed against real
binaries or services, what was executed against fixtures/stubs, and what could
not be executed on this host. No fixture test is presented as a real-tool
test.

Host: Windows 11, Git Bash, Go 1.26.10, PostgreSQL reachable over
`ARTEX_PG_DSN`. **No Docker daemon. No hydra, masscan, msfconsole,
sliver-client, empire-server, rsf, kr, nuclei, testssl.sh or ghidra binary is
installed.** No Empire server, SIEM tenant or external service is reachable.

Consequence: every real-tool verification below is
**NOT TESTED — DEPENDENCY UNAVAILABLE**. This is a host limitation, not a
passing result.

---

## 1. What was executed

### 1.1 Unit and fixture tests (executed — PASS)

`go test ./advtool/ ./strategy/ ./config/ ./verification/` run on
2026-11-22:

- `advtool` — PASS (9.6 s). Includes registry defaults, capability catalog and
  states, configured-binary-path execution, planner input rejection, every
  parser (Nuclei JSONL, Masscan XML, Hydra redaction, testssl artifact,
  Kiterunner log lines, Metasploit search table and module metadata, RouterSploit
  search and module info, Ghidra marker, JWT decode), runner refusals,
  retry allow-list, run-gate concurrency/interval, JWT native decode, and the
  Empire REST client tests against `httptest` fixtures (login, health,
  listeners, modules, bad credentials, redirect refusal, credentials captured
  before scrub, capability readiness).
- `strategy` — PASS (2.8 s). Plan generation/validation, decisions,
  eligibility, limits, transitions, reassessment.
- `config` — PASS (0.9 s). Runtime parsing, precedence, issue reporting,
  unknown-variable detection, tool overrides, verification level.
- `verification` — PASS (cached).
- `evidence` — PASS standalone on the final run (5/5 tests, 0.7 s). Inside the
  server suite, 12 tests that bind traffic blobs still fail with
  `sync …\evidence\blobs\e3: Access is denied` — the known F3 Windows
  directory-fsync limitation in `evidence/store.go:116`. That forbidden site
  was not modified; the isolated package result and the server-suite failures
  are both reported in `DEVNOX_TEST_REPORT.md`.

### 1.2 Server (PG-backed) tests

Executed with `ARTEX_PG_DSN`: 581 top-level tests, 545 PASS, 19 FAIL (all
host-only), 17 SKIP, 1001 s. Results and every failure's host-related cause
are recorded in `DEVNOX_TEST_REPORT.md`. Tool-related tests in that suite
(`TestAdvancedTools*`, `TestEmpire*`, `TestStarkillerLaunchTicketAndSession`,
`TestConfiguredBinaryPathIsExecuted`, `TestCapability*`) run against real
server routes and a real database, with process execution stubbed or refused —
they do not prove that a real binary works.

### 1.3 Frontend gates

`tsc --noEmit`, i18n checker, Biome error-level check and production build —
all executed, results in the test report.

## 2. What was NOT executed and why

| Tool | Required real verification | Blocker |
| --- | --- | --- |
| Hydra | Authorized credential test against a controlled SSH/FTP lab service; confirm redaction and no password persistence | No hydra binary; no lab service; no Docker |
| Masscan | Port scan with CAP_NET_RAW against a loopback lab; confirm observation normalization | No masscan; no raw sockets; no Docker |
| Metasploit | `version`, `search`, `module_info` against a real install; confirm `check_supported` metadata | No msfconsole; no Docker |
| Sliver | `version` and config-profile detection against a real client | No sliver-client; no server |
| Empire | Login, health, listeners, modules against a real Empire REST API | No empire-server; no API endpoint |
| Starkiller | Served GUI + `empire_sync` against a real Empire API | No built bundle served in this environment; no Empire API |
| RouterSploit | `version`, `search`, `module_info` against a real install | No rsf; no Docker |
| Nuclei / testssl / Kiterunner / jwt_tool / Ghidra | Real scan/analysis runs | Binaries absent |
| Detection connectors | Live SIEM query | No tenant/credentials |

The Docker image is the intended environment: `Dockerfile` pins and
checksum-verifies nuclei, kiterunner, sliver-client, nuclei-templates,
SecLists, jwt_tool, RouterSploit, Ghidra (JDK 25), Starkiller, and installs
the remaining tools from pinned/signed channels. A host with Docker and the
built image is required to run these rows.

## 3. What IS verified without real binaries

These behaviours are structural and are covered by executed tests; they do not
depend on a real binary being present:

1. **Configured binary path is executed.** `TestConfiguredBinaryPathIsExecuted`
   proves `Runner.Run` rewrites `argv[0]` to the resolved executable
   (`advtool/run.go:204-210`), so `binary_path` / `ARTEX_*_BIN` is not merely a
   health hint.
2. **Capability truth.** `TestCapabilityCatalog`, `TestCapabilityStates`,
   `TestCapabilitySummary`, `TestAdvancedCapabilitiesReport` prove the state
   vocabulary, adapter kinds, unsupported reporting and per-tool summaries.
3. **Refusal paths.** `TestRunRefusals`, `TestAdvancedToolRunPolicyRefusals`,
   `TestToolExecutionDisabledRefusesAdmission`, `TestOperatorOnlyNeverSelected`,
   `TestAdvancedAgentInterfaceRefusesOperatorOnly` prove disabled-tool,
   no-authorization, raw-socket, dashboard-only, and
   `DEVNOX_TOOL_EXECUTION=false` refusals happen before any process starts.
4. **Parsers and normalization.** Every parser has a test over captured
   representative output (fixtures), including Hydra password redaction and
   Metasploit `check_supported`.
5. **Empire REST protocol.** Redirect refusal, credential failure typing,
   token non-exposure and metadata mapping are tested against a local
   `httptest` server speaking the Empire endpoints. This verifies the client
   protocol, not Empire itself.
6. **Starkiller serving and session.** `TestStarkillerLaunchTicketAndSession`
   exercises ticket minting, single-use consumption and session gating against
   the real routed server.
7. **Empire credential capture/scrub.** `TestEmpireCredentialsCapturedBeforeScrub`
   proves credentials are in memory before `ScrubSecretEnv` removes them from
   the process environment.
8. **Run gate.** `TestRunGateConcurrencyAndInterval` proves concurrency and
   rate limiting.
9. **Runtime configuration gates.** `TestVerificationAllowedGates`,
   `TestEffectiveRuntimeEndpoint`, `TestBareServerUsesRuntimeDefaults` prove
   the `DEVNOX_*` switches take effect and are reported with provenance.

## 4. How to run the real-tool verification

On a host with Docker and the built image:

```bash
docker build -t devnox-hunter .
docker run --rm -it --cap-add=NET_RAW --network host \
  -e ARTEX_PG_DSN=... -e ARTEX_EMPIRE_USER=... -e ARTEX_EMPIRE_PASSWORD=... \
  devnox-hunter
```

Then, through the API/UI:

1. Start a task with a lab target in scope (loopback or an authorized range).
2. `GET /api/advanced-tools/capabilities` — confirm the expected tools move
   from `requires_configuration` to `ready` and Masscan reports its privilege
   state truthfully.
3. Run `metasploit version|search|module_info`, `routersploit
   version|search|module_info`, `sliver version|config_status` and
   `empire health|listeners|modules|api_status`; confirm summaries and
   observations.
4. Run `hydra attack` with `authorize=true` against a lab credential and
   confirm the stored run contains `[redacted]` and no password.
5. Run a Masscan scan in a container granted `NET_RAW`; without it, confirm
   the refusal message.
6. Launch Starkiller from the UI and confirm the served GUI reaches the
   configured Empire API.
7. Inspect `tool_runs` for each run: masked command, bounded/redacted output,
   terminal status.

Until those steps are executed on such a host, the honest status is
**NOT TESTED — DEPENDENCY UNAVAILABLE** for every real-tool row.

## 5. Summary table

| Item | Executed here | Result |
| --- | --- | --- |
| advtool unit/fixture suite | yes | PASS |
| strategy unit suite | yes | PASS |
| config runtime suite | yes | PASS |
| server PG-backed suite | yes | see test report (host-only failures recorded) |
| Frontend gates | yes | PASS |
| Real Hydra run | no | NOT TESTED — DEPENDENCY UNAVAILABLE |
| Real Masscan run | no | NOT TESTED — DEPENDENCY UNAVAILABLE |
| Real Metasploit run | no | NOT TESTED — DEPENDENCY UNAVAILABLE |
| Real Sliver run | no | NOT TESTED — DEPENDENCY UNAVAILABLE |
| Real Empire run | no | NOT TESTED — DEPENDENCY UNAVAILABLE |
| Real Starkiller GUI + Empire sync | no | NOT TESTED — DEPENDENCY UNAVAILABLE |
| Real RouterSploit run | no | NOT TESTED — DEPENDENCY UNAVAILABLE |
| Live SIEM detection query | no | NOT TESTED — DEPENDENCY UNAVAILABLE |
| Browser E2E on running stack | no | NOT TESTED — NOT EXECUTED |
