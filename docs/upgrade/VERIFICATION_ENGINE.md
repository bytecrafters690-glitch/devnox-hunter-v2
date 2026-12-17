# Phase 1 — Active vulnerability verification engine

Status: implemented. Package `verification/`, table `finding_verifications`,
tool `verify_finding`. Additive only: no existing table, column, API or tool was
removed or renamed.

## 1. Why

Before this phase the platform's finding states (`verification_status`,
`poe_level`) were set from agent narrative and human retests. The model could
claim a finding reproduced (or disappeared) without a request that proves it.
Phase 1 makes the observation and the verdict deterministic:

- the caller supplies inputs (a baseline request, a parameter/payload, approvals);
- the engine sends the requests, times them, stores bounded evidence and applies
  fixed comparison rules;
- the engine maps the observation to one of seven states and updates the finding
  with rules that cannot be talked around by text;
- the model never supplies the verdict, the POE, the evidence hashes or the
  finding state transition.

## 2. States

| State | Meaning | Moves the finding? |
| --- | --- | --- |
| `confirmed` | the check observed what it is designed to see (unescaped marker, injected DB error, external Location, callback, protected marker only in the test response) | yes |
| `likely` | strong signal that does not prove the specific exploit (5xx change, redirect to an unexpected external host, timing gap below the bound) | yes, as `unverified` |
| `suspected` | weak, non-actionable signal | metadata only |
| `rejected` | the pair is comparable and the expected evidence is absent or pre-exists in the baseline | yes, as `false_positive` |
| `inconclusive` | the requests ran but cannot decide (e.g. an OOB callback that never arrived) | no |
| `not_tested` | nothing was sent: no approval, no baseline, no callback endpoint, scope refusal, cancellation | no |
| `verification_failed` | a request could not complete (timeout, connection error) | no |

A timeout, a gate refusal or a cancellation is never `rejected`. This is
enforced in the engine and covered by tests.

## 3. Probes

| Probe | Observation | Intrusive | Max POE |
| --- | --- | --- | --- |
| `reflection` | marker present unescaped in the test body and absent from the baseline | no | 2 |
| `open_redirect` | `Location` (or meta refresh) reaches the injected host | no | 2 |
| `error_differential` | database-error signature only in the test response (or a new 5xx) | yes | 1 |
| `timing` | median of 3 alternating samples exceeds the `min_delay` bound | yes | 1 |
| `differential` | a `proof_contains` value appears only in the test response (or 401/403/404 → 2xx) | no | 3 |
| `oob` | the token reaches the deployment's callback collection endpoint | yes | 3 |

`PolicyFor(class)` selects a probe from the vulnerability class when the caller
does not name one. Unknown classes default to `differential`: it is the only
probe that can confirm data extraction without an intrusive payload.

Intrusive probes (error, timing, OOB) require `approve_intrusive=true`; OOB also
requires `approve_oob=true` and a configured callback. Without them the engine
sends nothing and records `not_tested`. The approval only authorizes a bounded,
non-destructive probe (a quote, a delay or a token); it does not bypass the
target gate or the pin approval.

## 4. Verdict → finding mapping (deterministic)

`db.RecordFindingVerification` locks the finding row and applies:

| Run state | New `verification_status` | `poe_level` | Allowed from |
| --- | --- | --- | --- |
| `confirmed`, POE ≥ 3 | `verified` | `GREATEST(old, poe)` | unverified, not_assessed, blocked, false_positive |
| `confirmed`, POE < 3 | `unverified` | `GREATEST(old, poe)` | unverified, not_assessed, blocked, false_positive |
| `likely`, `suspected` | `unverified` | `GREATEST(old, poe)` | unverified, not_assessed, blocked |
| `rejected` | `false_positive` | `0` | unverified, not_assessed, blocked |
| `inconclusive`, `not_tested`, `verification_failed` | unchanged | unchanged | — |

Rules that hold in code, not in prompt text:

- a machine `verified` state is never downgraded by a later run;
- `rejected` never overrides `verified` (a positive observation beats a later
  negative one);
- `confirmed` may supersede an earlier `false_positive`;
- the human disposition (`findings.status`) and the report state are untouched;
- a finding that does not belong to the caller's task is rejected.

Every run is stored, including the ones that do not move the finding, with the
state, probe, POE, comparison record, reasoning, limitations, bounded evidence,
error and request count.

## 5. Evidence

Each exchange is stored as request (method, URL, headers, body, SHA-256) and
response (status, headers, body, duration, final URL, SHA-256). Credential
headers (`Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`,
`X-Api-Key`, `Api-Key`, `X-Auth-Token`) are stored as `[redacted]`; the request
hash is computed before redaction, so it still identifies the exact bytes the
sender produced. Bodies are truncated at 64 KiB per side in the stored record;
the comparison itself uses up to 1 MiB. The database layer independently caps a
run at 64 KiB reasoning/comparison, 32 KiB limitations and 2 MiB evidence.

The run table is deliberately separate from `evidence.Store`, whose garbage
collection is traffic-specific. Evidence here is bounded, redacted and
content-hashed in `finding_verifications.evidence` (JSONB).

## 6. Egress path

`agent.verificationSender` is the only sender used by the tool. For each request
it:

1. runs `intercept.GateRenderedURL` on the final URL (target gate, URL block
   rules, approval request when no pin covers the target);
2. sets the redirect policy (`intercept.RedirectCheck`, or `ErrUseLastResponse`
   when the probe must inspect the `Location` header);
3. selects a connection path: the recording proxy with its CA when configured
   (as the http custom tool does), else a direct transport with `Proxy=nil`,
   `intercept.PinnedDialer` and no keep-alives while the gate is on;
4. wraps the transport with `egress.Current().Transport` so noise profiles apply;
5. maps a platform refusal (`intercept.ControlError`) to `RefusedError` →
   `not_tested`, never `verification_failed` or `rejected`.

## 7. Agent tool

`verify_finding` (worker, planner, main-agent tool sets; default-bound to `auto`
and `pentest`) takes:

- `finding_id` (required) and optional `vuln_class` / `probe`;
- `baseline` (required) and optional `test`;
- `parameter`, `parameter_in` (`query`/`body`/`header`), `header`, `payload`,
  `marker`, `error_signatures`, `redirect_host`, `proof_contains`,
  `min_delay_ms`;
- `approve_intrusive`, `approve_oob`, `timeout_ms`, `max_requests`,
  `include_bodies`.

It returns the stored run id, state, probe, POE, reasoning, comparison,
limitations, a per-exchange summary (hashes by default; bodies only with
`include_bodies`) and the finding's resulting `verification_status`,
`poe_level` and `status`. Without a task context or with a finding from another
task it refuses. It requires an exploration store (`writeExpTool`), so the
server-level registry copy cannot run it outside a task.

## 8. Migrations

`db/migrations/0010_finding_verifications.sql` creates the table and two
indexes with `IF NOT EXISTS`; `db/schema.sql` mirrors the same statements for
fresh databases. Nothing is altered or dropped, so existing migration checksums
are unchanged and no backfill is needed.

## 9. Test coverage

`verification/verification_test.go` (no database, fake sender):

- policy mapping per class; reflection confirmed / escaped / absent;
- error signature confirmed and pre-existing; open-redirect confirmed;
- timing confirmed over 3 alternating samples; differential POE 3;
- proof present in the baseline → rejected;
- intrusive probe without approval → not_tested and **nothing sent**;
- OOB confirmed with token substitution; OOB without approval → not_tested;
- timeout → `verification_failed` (never rejected/confirmed); cancellation →
  not_tested; refused target → not_tested; missing baseline → not_tested;
- credential header redaction; >64 KiB body truncation.

`agent/verification_tool_test.go`:

- registration in worker/planner/mainagent and default bindings for auto/pentest;
- refusal without a task context;
- sender: direct exchange, no-redirect (302 kept and Location read), redirect
  following when allowed, 1 MiB body cap, invalid URL → `RefusedError`;
- schema requires `baseline`.

`db/finding_verification_runs_test.go` (PostgreSQL required; SKIPPED on this
host): confirmed POE 3 → verified; confirmed POE 2 → unverified; rejected →
false_positive; rejected does not downgrade verified; confirmed supersedes
false_positive; `verification_failed` is not a negative; wrong-task rejection;
newest-first listing; invalid state refused.

## 10. Limitations (honest)

- **No OOB collection endpoint is configured by default.** `SetVerificationCallback`
  is nil unless a deployment wires one; OOB probes then return `not_tested`
  with that reason. No interactsh-style service was added.
- **No intrusive-by-default.** Error/timing/OOB probes require an explicit
  per-call approval; the platform has no task-level "active exploitation" switch.
- **A verdict is not remediation proof.** `confirmed` proves the defect in this
  run; a fix still needs an evidence-based retest (existing retest flow).
- **Timing is noisy.** The bound is configurable; a low bound can produce
  `likely`/`suspected` under load.
- **Open redirect to the engine's default host** (`artex-vrfy.invalid`) is a
  structural observation; it cannot prove an attacker-controlled destination
  when the caller supplies no `redirect_host`.
- The engine stores bounded bodies only; full capture remains the traffic
  recorder's job.
