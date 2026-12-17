# DEVNOX HUNTER — UI Integration Report

Date: 2026-11-22. Frontend: Next.js 16.4.6 (Turbopack), React 19, TypeScript,
i18n with English source strings and a Turkish dictionary (`tr.json`). All
routes below are the existing application routes; none was replaced and no
second navigation was introduced.

Verification gates executed for this report (see `DEVNOX_TEST_REPORT.md` for
timings and results):

- `npx tsc --noEmit` — clean.
- `node scripts/check-i18n.mjs` — every literal `t("...")` key resolves in
  `tr.json` with matching placeholders (3469 literal keys vs 3545 entries).
- Biome error-level check on every modified file — clean.
- `npm run build` — exit 0.

Not executed: a browser E2E session against a running full stack with real
tools. Every UI statement below is code-verified; interactive behaviour was not
click-tested in a browser in this session.

---

## 1. Page and component inventory (upgrade surfaces)

| Surface | File | Backend wiring | Notes |
| --- | --- | --- | --- |
| Dashboard | `src/app/(main)/dashboard/page.tsx` | `/api/stats`, `/api/tasks`, `/api/findings`, `/api/traffic`, `/api/settings` | Confirmed-vs-unverified findings, real traffic totals and live capture state, load-error banner |
| Advanced Tools | `src/app/(main)/system/advanced-tools/page.tsx` | `/api/advanced-tools`, `/api/advanced-tools/{tool}`, `/api/advanced-tools/capabilities`, `/api/advanced-tools/{tool}/health`, `PUT /api/advanced-tools/{tool}`, run/cancel, Starkiller launch, `/api/config/effective` | Catalog, capability states, config form, run dialog, run history/detail, effective-config panel |
| Strategy | `src/app/(main)/function/strategy/page.tsx` | `/api/tasks/{id}/strategy`, `/generate`, `/refresh`, `/decisions`, `/intelligence`, `/control` | Generate/refresh/pause/resume/cancel/complete, validation block, intelligence notes |
| Validation | `src/app/(main)/function/validation/page.tsx` | tasks, `/api/verification/adapters`, `/api/detection/connectors` (+ credentials/health), `/api/tasks/{id}/detections*`, `/api/tasks/{id}/retests`, `/api/exploration/findings/{id}/verifications` | Connector management, detection coverage, retest jobs, verification history; setup-error banner |
| Execution panel | `src/components/execution-campaign-panel.tsx` | `/api/tasks/{id}/execution` (+start/pause/resume/cancel/approve/limits), `/api/config/effective` | Server modes, strategy state, campaign state, approval, limits, autonomy-off notice |
| Attack graph | `src/app/(main)/function/attack-graph/page.tsx`, `src/components/typed-graph-explorer.tsx`, `src/components/attack-graph-view.tsx` | `/api/tasks/{id}/graph`, `/attack-graph`, `/attack-paths`, `/graph/export` | Typed graph, evidence-backed paths, export |
| Verification history | `src/components/verification-history-panel.tsx`, `src/components/verification-badge.tsx` | `/api/tasks/{id}/findings/{finding_id}/verifications` | Evidence list and verdict badge |
| Finding retest | `src/components/finding-retest-dialog.tsx`, `finding-retest-panel.tsx` | finding retest endpoints | Schedule/run/observe retests |
| Task detail tabs | `src/app/(main)/function/tasks/detail/_tabs/*` | existing task APIs; `retests-tab.tsx` lists the task's findings via `findingsPage` and renders `FindingRetestPanel` against `api.findingRetests` (D.1 retest endpoints) | Overview includes execution panel; report tab exports the final report |

Every control maps to an API call with error surfaced through a toast or
inline banner. No decorative control or hardcoded statistic was added.

## 2. Changes made by this programme (P1–P7)

### 2.1 Advanced Tools — capability honesty

- Each capability row now renders the backend `detail` string for any
  non-ready state (missing binary, missing asset, needs authorization,
  needs raw sockets, disabled, unsupported), not just a tooltip.
- Added badges for **executed** (a terminal run exists) and **verified** (a
  completed run produced parsed observations), driven by the backend `runs`
  statistics — status probes and queued runs never count.
- The run dialog resolves the selected operation's capability and:
  shows the state badge when not `ready`;
  blocks the submit button for deterministically-unrunnable operations;
  shows an amber panel with the backend reason;
  keeps the explicit authorization checkbox for authorization-gated
  operations and requires it before submit.
- The tool card shows `implemented/total · ready · unsupported` from the
  backend summary.
- Effective runtime configuration panel: feature switches, budgets,
  verification level and throttle settings from `/api/config/effective`, with
  the mandatory-controls list rendered as text so the non-configurable
  boundary is visible.

### 2.2 Dashboard — no conflated numbers

- "Confirmed findings" now counts only `verification_status === "verified"`
  and states the unverified remainder.
- Severity counts on the dashboard are computed from confirmed findings only.
- Traffic card shows the real total from the traffic payload and
  distinguishes "Recording" from "Configured, not capturing" and "Capture is
  off" from settings.
- A load-error banner lists which sources (Tasks / Findings / System) failed,
  instead of silently showing zeros.

### 2.3 Execution panel — server truth

- Mode selector renders the server-accepted `modes` and reconciles the client
  selection when no campaign is active.
- Header shows the persisted `strategy_status` (Active / Paused / Cancelled /
  Completed) as a badge.
- When `/api/config/effective` reports `autonomous_execution: false`, the
  panel shows the destructive notice and disables Start, matching the
  server's start guardrail.

### 2.4 Strategy page — complete action

- Added a "Complete strategy" action for active/paused strategies mapped to
  `strategy.Transition("complete")`; the page now exposes every transition the
  backend supports (pause, resume, cancel, complete).

### 2.5 Validation page — labels match data

- Replaced separate mount effects with one `Promise.all` that collects
  failures from tasks, verification adapters and detection connectors into a
  single setup-error banner.
- Detection query history errors are shown above the table.
- Snapshot header no longer claims `validated`/`hypothesized`; it reports
  whether the snapshot still matches live evidence.
- Connector save clears the credential name field after a successful save.
- Durable retest jobs are loaded from `/api/tasks/{id}/retests` and rendered
  with their state, so the schedule/run/cancel lifecycle is reachable.

### 2.6 Cleanups

- Removed a dead effect in `verification-history-panel.tsx` that reset an
  already-null job state.
- Turkish dictionary: nine new keys added for the strings above; all keys
  match the English source with identical placeholders.

## 3. Status semantics visible to the operator

| UI element | Distinguishes |
| --- | --- |
| Capability state badge | installed/config needed vs needs authorization vs needs privilege vs disabled vs unsupported |
| `executed` badge | a terminal run happened |
| `verified` badge | a completed run produced parsed observations |
| Health probe | binary/asset resolution, not capability |
| Execution header | strategy state and campaign state separately |
| Run detail | summary, observations, redacted stdout/stderr, exit code, duration, error, note |

This satisfies the "never show fully integrated for a status check" rule: the
catalog, the badges and the run statistics are separate fields and the UI
renders them separately.

## 4. i18n

All new user-facing strings are literal `t("...")` calls present in
`web/src/i18n/locales/tr.json`. The checker enforces both key presence and
placeholder equality; it reports zero missing keys for the modified files.

## 5. Known limitations

1. **No browser E2E in this session.** The pages were verified by type check,
   i18n check, Biome and a production build. Golden-path and edge-case
   interaction testing against a running backend (including error banners and
   the autonomy-off Start guard) was not performed here.
2. **No dedicated Metasploit/RouterSploit module browser page.** Module
   discovery and metadata are runnable through the Advanced Tools operation
   dialog and the structured result is rendered in run detail; there is no
   separate tree-style browser.
3. **Retests tab scope.** The task-detail Retests tab lists finding-level
   retest state through the legacy findings endpoint; the durable retest jobs
   are surfaced on the Validation page. Both are real data; consolidating them
   is a UI improvement, not a missing feature.
4. **Effective-config panel is read-only.** It shows the resolved values and
   sources; editing stays with environment/config file by design so a UI
   toggle cannot widen a policy boundary.
