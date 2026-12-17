# Phase 0 — Security hardening (implemented)

Scope: the seven Phase 0 items of the upgrade brief. Each section lists what was
changed, where, the threat it closes, and the compatibility contract. Nothing here
replaces the existing architecture: all changes are inside the existing server,
db and agent packages, and existing rows, keys, APIs and campaigns are untouched.

## 0.1 JWT query-token acceptance restricted to SSE endpoints

**Before:** `?token=` was accepted on every authenticated route, so a token could
leak through Referer headers, proxy logs, browser history and shoulder-surfing of
shared links.

**Now:** `extractTokenSource` reads only `Authorization: Bearer` or the `artex_token`
cookie (`server/auth.go:304`). A query token is accepted only on the three
EventSource endpoints, recognized by path (`isSSEPath`, `server/auth.go:300`;
`extractRequestTokenSource`, `server/auth.go:317`): `/api/logs/stream`,
`/api/exploration/activity/stream`, and `/api/side-questions/{id}/events`. The
Approver, health and password-change handlers stay on the strict extractor.

Compatibility: header and cookie auth are unchanged; the UI's SSE client already
appends the query token, and only to those paths. Tests:
`server/auth_query_token_test.go` proves ordinary routes reject query tokens, the
three SSE paths accept them, and header auth wins.

## 0.2 CORS allowlist and CSRF guard

**Before:** package-level `Access-Control-Allow-Origin: *` with credentials on the
cookie path — any website could issue authenticated requests through the victim's
browser.

**Now:** `server/cors.go` implements an explicit allowlist (`ARTEX_CORS_ORIGINS`,
parsed strictly: absolute `http(s)`, no `*`, userinfo, path, query or fragment) plus
a same-origin allowance computed from the request (`scheme://Host`, honoring
`X-Forwarded-Proto` only from `ARTEX_TRUSTED_PROXIES`). Unset = the dev
split-origin defaults `http://localhost:5173` / `http://127.0.0.1:5173`; explicit
empty = no cross-origin access. Disallowed cross-origin requests get 403, including
preflight.

Cookie-authenticated mutating requests are additionally checked in
`cookieMutationAllowed` (`server/cors.go:127`): a present `Origin` must be
allowlisted/same-origin; without `Origin`, `Sec-Fetch-Site` must be empty,
`same-origin` or `none`. Bearer-token requests are exempt (no ambient authority).
`X-Content-Type-Options: nosniff` is set on every API response.

Compatibility: single-origin deployments (UI served by DEVNOX HUNTER) are unaffected; the
Vite dev server keeps working via the defaults. Tests: `server/cors_test.go`.

## 0.3 Target gate is opt-in for new campaigns

**Decision:** the operator chose opt-in: `target_gate` stays **off** for a new
campaign unless the request explicitly sends `true`.

**Now:** `targetGateDefault` (`server/server.go`) passes the requested value
through, so omitted/null = off, explicit `true` = on, explicit `false` = off.
Child tasks created by the `create_task` agent tool inherit the caller's gate
state and its block rules (`server/orchestration.go`). The store layer
(`db.TaskCreateOptions`) keeps its literal semantics — nil stays off — and
existing campaigns are untouched (the column keeps its stored value).

This does not disable security enforcement: the target scope and egress governor
still bound every request, and the interception rules still apply. The gate adds
the per-request human approval step on top, and the operator can enable it per
task with `target_gate: true` or through the task metadata API.

Tests: `server/target_gate_default_test.go` (pure unit) and
`server/target_gate_flag_test.go` (PostgreSQL-gated creation path, omitted =
off).

## 0.4 MCP destination and executable policy

**Before:** agents could create MCP servers with arbitrary URLs (SSRF to cloud
metadata/loopback) or arbitrary stdio commands (`sh -c ...`).

**Now:** `server/mcp_policy.go` adds two trust levels:

- Operator (Settings UI / HTTP API, `validateMCPForOperator`): loopback and private
  addresses allowed — the operator may legitimately run a local MCP sidecar —
  metadata/link-local/unspecified/multicast always refused.
- Agent (`create_mcp` / `update_mcp` tools, `validateMCPForAgent`): http/sse must
  resolve to public addresses; `insecure` is forced off; a stdio command is only
  accepted when its executable base name is in `ARTEX_MCP_STDIO_ALLOWLIST`
  (empty = no agent-created stdio servers).

HTTP/SSE connections dial through `mcpDialContext` (`server/mcp_policy.go:208`),
which re-resolves the host and dials the checked IP (DNS-rebinding pinning) and
refuses blocked addresses. TLS verification is on unless the operator explicitly
sets `insecure: true` on an `https` URL. Shape validation rejects userinfo,
fragments, non-http(s) schemes and bad ports (`validateMCPShape`). Error messages
never echo resolved IPs.

Compatibility: existing operator-configured MCP rows (including loopback ones in
tests such as `server/secrets_api_test.go`) keep working; the seeded Playwright MCP
is operator-created. Tests: `server/mcp_policy_test.go`.

## 0.5 LLM record bodies encrypted at rest

**Before:** `llm_records` stored full provider request/response bodies and the raw
wire bytes in plaintext — they routinely contain task credentials, cookies, bearer
tokens and target response content. Task-credential passwords are intentionally
shown to the agent (it must authenticate), which means they also reach these
records.

**Now:** the four body columns are registered as secret columns
(`colLLMReqBody`…`colLLMRawResp`, `db/secrets.go:96`) with the existing AES-256-GCM
scheme (per-value nonce, AAD `llm_records.<column>`, `enc:v1:` prefix).
`InsertLLMRecord` seals them (`sealLLMBody`, `db/commands.go:170`);
`GetLLMRecord` decrypts (`db/commands.go:316`); the startup key check and legacy
backfill pick the new columns up automatically. The backfill now sweeps each
column in keyset batches of 50 (`db/secrets.go:380`), so a large `llm_records`
table no longer has to fit in memory at startup. Values written before a key was
initialized (unit tests that use the DB without `InitSecrets`) still store as-is,
and `openSecret` passes legacy plaintext through, so no read path breaks.

Not changed: the key derivation, the AAD scheme and every previously sealed column.
List queries never selected bodies, so list performance is unaffected.

Known limitation: task archives copy `llm_records` rows as stored, i.e. as
ciphertext. Restoring an archive on an instance with a different `secret.key` leaves
those bodies undecryptable (other tables restore normally). Documented in
`docs/OPS.md`.

Tests: `db/llm_records_secrets_test.go` (seal at rest, clear read-back, legacy
backfill; requires PostgreSQL), the archive round-trip test updated to compare
through `openSecret`, and the existing server raw-body round-trip test
(`server/llmrec_raw_test.go`) now exercises sealed write → decrypted read.

Credential exposure: the per-round graph overview no longer carries passwords
(`credentialOverviewEntries`, `agent/tools_creds.go`) — it reports `has_password`
and the agent calls `list_task_credentials` only when it is about to authenticate,
so a password is not re-sent in every request body. When it is fetched, it does
transit to the configured LLM provider; that is inherent to agentic login. The
remaining mitigations are the at-rest encryption above, the operator-facing HTTP
API masking (`server/task_credentials.go:18`) and the absence of body logging (the
recorder logs only insert errors). Tests: `agent/credential_overview_test.go`.

## 0.6 Container and installer hardening

- `Dockerfile:214` — `HEALTHCHECK` against the public `GET /api/ready` probe (200
  only when Postgres answers).
- `install.sh` — no longer pipes `https://get.docker.com` into a root shell and no
  longer runs `usermod -aG docker`; both are privileged changes the operator must
  make deliberately (docs link printed instead). The local-Postgres helper binds
  `127.0.0.1:5432` instead of all interfaces. `umask 077` makes `.env` /
  `config.json` owner-only.
- `.env.example` — `POSTGRES_PASSWORD` is empty and documented as required; compose
  already fails closed on `${POSTGRES_PASSWORD:?...}`, which a shipped
  `change-me-please` default used to defeat.
- `docs/OPS.md §6` — what the shipped setup does (no-new-privileges, stripped
  setuid bits, loopback binds, healthcheck) and an optional, explicitly
  "verify before applying" capability-drop recipe (recon tools need `NET_RAW`; the
  executor's credential drop needs `SETUID`/`SETGID`).

Not done, on purpose: dropping capabilities in the shipped compose file. It cannot
be validated in this environment and a wrong set silently breaks nmap/ping/browser
tools. The recipe is documented instead of guessed.

## 0.7 Idempotent finding admission

**Before:** the same confirmed issue reported twice (retry, second worker, repeated
dependency scan) produced two rows, inflating counts and reports.

**Now:** migration `0009_finding_dedup.sql` adds `findings.dedup_key` and a partial
unique index `WHERE dedup_key IS NOT NULL`. The key is computed deterministically
in Go (`FindingDedupKey`, `db/finding_traffic.go:403`) from the task, normalized
vuln class and name, and the sorted affected asset ids — never from free-form LLM
text. `RecordFindingTx` returns the existing finding (with the submitted traffic
evidence bound to it) when the key matches, handles the concurrent-writer race via
`ON CONFLICT (dedup_key) WHERE dedup_key IS NOT NULL DO NOTHING`
(`db/finding_traffic.go:504`), and reports `deduplicated: true`.

Opt-in by design: only the agent's `report_finding` tool and `dependency_scan` set
`Dedup: true`. API/manual writes and existing rows keep NULL keys, so no existing
data changes and no backfill runs.

Tests: `db/finding_dedup_test.go` — key normalization/distinctness (runs without
PostgreSQL) and the admission behaviour (requires PostgreSQL).

## Phase 3 dependency scanner hardening

**Before:** the OSV-Scanner adapter executed whatever binary was at the
configured path after only a version-string check, and a scan that found no
manifest could still be reported as `no_vulnerabilities`.

**Now:**

- `ARTEX_OSV_SCANNER_SHA256` pins the binary digest. `Check` hashes the file
  before any execution; a mismatch or a malformed pin returns
  `scanner_unavailable` and the process is never started. The option is
  opt-in so existing installs keep working, but the recommended deployment
  sets it.
- Major versions other than 1.x/2.x are refused instead of being called with
  guessed flags.
- Manifest discovery (`depscan/manifests.go`) runs before the scan, is local
  and cannot execute the scanner. It skips VCS metadata, `node_modules`,
  `vendor`, virtualenvs, build caches and package caches, bounds the walk at
  200,000 entries and 5,000 results, and reports truncation. It never fails
  the scan.
- A directory scan with zero packages and zero recognized manifests is
  `unsupported`, not clean. A mixed run (some targets completed, some failed)
  is `incomplete` with `partial: true`; the most severe failure still wins
  when nothing completed. Findings are recorded only for the two completed
  statuses.
- CVSS v4 scoring uses the published FIRST tables; the scorer was verified
  against the official reference implementation on every base vector, so no
  score is estimated. Attribution: `depscan/licenses/CVSS-v4-BSD-2-Clause.txt`.

## Phase 4 attack-graph hardening

The attack graph is deliberately constrained so it cannot become a second,
model-driven source of truth:

- **Read-only.** `attack_graph` has no write path: it does not record findings,
  change verification state, edit assets or send traffic. Its only effect is
  the returned analysis.
- **Secret-free.** the loader selects credential id, domain, username and source
  only; `password`/secret columns are never read, so no credential material can
  reach the model or the result.
- **Grounded.** every edge comes from a recorded fact (containment, DNS/IP
  binding, credential domain, finding asset binding); free-form finding text is
  never parsed into topology and a finding with no live linked asset is
  excluded.
- **Verified means verified.** only `verification_status = verified` or a
  completed retest verdict `reproduced` marks a path compromised. Unverified
  findings are hypotheses (confidence 0.35) and reachability alone is never a
  compromise. The model cannot promote a hypothesis.
- **Disposition respected.** false positives, duplicates, ignored findings,
  verified false positives and retest-`fixed` findings are excluded with a
  reason and create no nodes or edges.
- **Bounded.** every input, node, edge, hop, path and finding list has a hard
  cap; hitting one sets `truncated: true` and a note rather than silently
  reporting a partial graph as complete.
- **No new authority.** no schema change, no new table, no graph database; the
  existing asset and exploration graphs remain authoritative.

Tests pin the grounding, exclusion, verification and determinism properties —
`attackgraph/attackgraph_test.go`, `agent/attack_graph_tool_test.go` — and the
DB loader test is PostgreSQL-gated.

## Phase 5 fix-planner hardening

- **No invented remediation.** Guidance comes from a fixed class table with
  generic, non-destructive steps. There are no exploit payloads, no guessed
  vendor versions and no CVE invented for an unclassified finding.
- **No model authority over fix state.** `verified_fixed` requires a completed
  retest verdict `fixed` on every finding behind the action. A confirmed
  vulnerability (`verification_status = verified`) is not a verified fix; free
  text, diffs and model claims cannot change the status. `regressed` is set by
  a retest verdict of `reproduced`.
- **No action on disposed findings.** False positives, duplicates and ignored
  findings are skipped with a reason and produce no fix action.
- **Read-only and secret-free.** `fix_plan` writes nothing, sends no traffic,
  loads the same secret-free fact set as `attack_graph`, and is in the
  interception no-target whitelist (its only input is an id).
- **Bounded and deterministic.** Item count is capped, truncation is reported,
  and the ordering is a pure function of the recorded facts and weights.

## Phase 6 stateful-HTTP hardening

- **The internal capture header is stripped unconditionally.** The recording
  sink removes every `X-ARTEX-Capture-Tag` line from a request in the proxy's
  request hook, before the request is forwarded and before it is recorded. The
  target cannot see it, and it cannot be confused with an application header or
  used to smuggle a value. Only one well-formed 32-hex value, registered live,
  is accepted; anything else is dropped and ignored.
- **Tags are random, single-use and short-lived.** 128-bit from `crypto/rand`;
  `sync.Once` makes the first recorded exchange win, so a reused tag neither
  panics nor rebinds; the client releases the tag after a five-second wait.
- **No unrecorded evidence.** With traffic capture off, `http_sequence` refuses
  to run. A multi-step result can only claim `traffic_id` for steps the real
  proxy recorded; a request that bypassed the proxy resolves to nothing and the
  tool reports `recorded:false`.
- **No credentials in the model context.** The result carries status, timing,
  headers' names only (`Content-Type`, `Location`), cookie *names*, extracted
  variable *names*, and a redacted preview. Every known value of ≥4 bytes —
  initial variables and values extracted by any step — is replaced with
  `[redacted]` before truncation, so a token echoed by a later page is masked
  too. Header and cookie values never appear.
- **Deterministic boundaries.** Validation happens before the first request;
  a missing variable stops the run before dispatch; an extraction miss or a
  transport/platform refusal stops the sequence at that step. Redirects are not
  followed (`ErrUseLastResponse`), so each recorded exchange is exactly one
  request the model wrote.
- **Same egress controls as `verify_finding`.** Every rendered URL passes
  `intercept.GateRenderedURL` immediately before the send; the transport is the
  recording proxy, or a pinned dialer when the gate is on, or a plain
  egress-governed transport when the gate is off. The rendered URL is gated on
  top of the early hook scan.
- **Bounded.** 20 steps, 2 MiB bodies, 512-rune previews, 64 variables, 32
  extractions per step, 512-byte patterns, 8 KiB values, 200 headers, 15 s per
  request (60 s cap), all enforced in code.
- **No new persistence.** No schema change, no second session store, no second
  proxy; evidence binding reuses `finding_traffic_bindings` and
  `evidence.Store` from Phase 1.

## Regression surface

- No schema drops; migration 0009 is additive and idempotent (also mirrored in
  `schema.sql` for fresh installs, every statement `IF NOT EXISTS`).
- No existing secret column, key or AAD changed. No encryption key is touched.
- All new API behaviour is additive: CORS default preserves the dev split-origin,
  operator MCP loopback configs still validate, findings API signatures unchanged.

## Phase 7 curated CVE knowledge hardening

- **No knowledge downloads.** The corpus is compiled into the binary with
  `//go:embed`. There is no fetch, update endpoint, or auto-refresh — a
  compromised upstream feed cannot inject entries at runtime.
- **No exploit code.** An entry is declarative data (product, ranges, request
  fields, proof marker); nothing is interpreted as a script and no PoC is
  bundled or executed. The only network action a match can cause is a
  `verify_finding` call the model or operator must make, and that path re-gates
  every URL, applies the egress governor and the approval rules.
- **Strict corpus validation.** `Load` rejects unknown fields, malformed CVE
  ids, duplicate entries, empty/inverted ranges, non-https references, a check
  without an expected outcome, and an `oob` probe missing its flag — a bad entry
  fails the build's tests instead of shipping silently.
- **Deterministic verdicts.** Version comparison and range evaluation are code.
  The model receives `affected|review|not_affected` with `confidence` and a
  `reason`; it cannot compute or override them.
- **Findings outrank fingerprints, visibly.** When a deterministic scanner
  names a CVE but the asset fingerprint is out of range, the match is surfaced
  as affected/medium with the disagreement stated, rather than hiding either
  signal.
- **Approval is never pre-granted.** Intrusive and OOB templates set
  `requires_approval` but never set `approve_intrusive`/`approve_oob`;
  `verify_finding` still refuses until a human approves.
- **No sensitive reads.** `CVEMatchInput` reads assets' type/domain/url/name/
  title/technologies and findings' id/name/vulnclass/asset_ids. No credential,
  evidence, secret or request body is read or returned.
- **Bounded and read-only.** 5,000 assets and 2,000 findings per task, 50
  matches per call; the tool writes nothing, sends nothing, changes no
  verification state.
- **No schema change, no migration.** The layer reads existing tables only.

## Phase 8 AI engine safeguards hardening

- **Finding admission is deterministic.** `db.NormalizeFindingInput` runs at
  the top of `RecordFindingTx`, the single write path behind `report_finding`.
  The model cannot store a blank summary, an invented severity, an unbounded
  payload or text containing NUL bytes; severity is a closed set
  (`critical|high|medium|low`) enforced in code, not by prompt. A refused
  finding is rejected before any row, node or event exists.
- **Tool arguments are validated against the advertised contract.** The SDK's
  required/enum reader only understands `[]any`, while DEVNOX HUNTER schemas store
  `[]string`, so those constraints were previously unenforced. `guardedTool`
  now checks required presence (both forms), top-level string enums, object
  shape and a 4 MiB cap before any handler runs, and turns every violation into
  a tool error inside the existing panic guard. Unknown properties are still
  tolerated, so this is validation without silently rejecting valid calls.
- **Hard campaign spend cap at the transport boundary.** `WithTaskBudget`
  refuses a provider call with `ErrTaskBudgetExhausted` when the task ledger
  has no tokens or turns left and clamps a set output cap to the remaining
  tokens. This covers calls the round-level checks cannot see (harness
  retries, compaction, already-running workers). The wrap-up reserve is not
  deducted in this check, so the forced wrap-up still runs; only zero is a
  hard stop.
- **Retries cannot bypass the cap.** The worker retry classifier excludes the
  sentinel exactly like `ErrNoaBudget`: the refusal is deterministic and never
  reached the provider.
- **Default behavior is untouched.** No `ARTEX_*_BUDGET_*` configured (or an
  unlimited task level) returns the provider unchanged; the finding and tool
  checks accept every input the existing callers produce (verified by the full
  suite).
- **No sensitive data added.** Validation reads only the model-supplied
  finding fields and tool arguments; no credential, evidence blob, key or
  session is read. No schema change, no migration, no new dependency, no new
  network path.
