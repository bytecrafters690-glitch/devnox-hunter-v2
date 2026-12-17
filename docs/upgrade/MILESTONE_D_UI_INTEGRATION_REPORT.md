# Milestone D — UI Integration Report

Date: 2026-11-22
Frontend: `web/` (Next.js App Router, shadcn-style components, lucide icons,
sonner toasts, English-keyed `t()` i18n, biome formatter/linter).

## 1. What was added

### 1.1 New page — Continuous Validation

Path: `/function/validation`
File: `web/src/app/(main)/function/validation/page.tsx`
Navigation: `web/src/navigation/sidebar/sidebar-items.ts` (Intelligence group,
"Continuous Validation", `Filter` icon).

The page has a task selector, a persistent safety callout, and five tabs:

| Tab | Content | Mutations |
| --- | --- | --- |
| Intelligence | Class counts, live digest, stored snapshot card (same-as-live / changed), evolution since the last snapshot, "changes that alter a decision", expandable recorded items | "Record snapshot" → `POST /intelligence/refresh` |
| Attack Paths | Summary badges, one card per route (entry→target, state badge, risk/confidence, "why", findings/verified, stored id/first_seen, score factors, missing evidence, prerequisites), state history table | "Recompute and store" → `POST /attack-paths/refresh` |
| Verification | Adapter catalogue table (method, risk, authorization, fixture, agent-allowed, timeout, confidence) and the explicit-outcome note | None (display only) |
| Remediation | Finding overview with context-appropriate action buttons, detail panel (state, applied/resolved, comparisons, lifecycle log) | Transition action → `POST .../remediation`; "Verify" → `POST .../remediation/verify` |
| Detection | Connector form + table, coverage cards (runs, detected, rate, basis, latency), technique table, missing telemetry, repeated failures, telemetry import form, evaluated result badge, runs table | "Save connector" → `PUT /detection/connectors/{name}`; "Evaluate" → `POST /detections/evaluate` |

Design notes:

* Every mutation button is disabled while a request is in flight, and the page
  re-loads server state after each action (no optimistic state invention).
* Error text comes from `ApiError.message`; success toasts are explicit
  ("A new intelligence snapshot was stored.", "State updated.", …).
* The remediation buttons are derived from the record's current state
  (`TRANSITION_ACTIONS`), so illegal transitions are not offered.
* The detection import textarea accepts a JSON array; invalid JSON is rejected
  client-side before the request.
* Layout uses existing Card/Tabs/Table/Badge components and responsive grid
  classes; long values break with `break-all`/`font-mono`.

### 1.2 Strategy page — "Why this step" (D5)

File: `web/src/app/(main)/function/strategy/page.tsx`

A new card inside the next-decision section renders:

* action, tool/operation, risk badge;
* `Context {digest}`;
* why, evidence list, prerequisites, expected result;
* alternatives with `rejected_because`;
* change triggers;
* a separate "Context reordering" note box when `context_notes` is non-empty.

When `explanation` is absent the card renders nothing; existing strategy UI is
unchanged.

### 1.3 Types and API client

* `web/src/lib/types.ts` — Milestone D block: intelligence, attack paths,
  adapters, remediation, detection, `StrategyAlternative`, `StrategyExplanation`;
  `StrategyPayload` gained `explanation`, `context_digest`, `context_notes`.
* `web/src/lib/api.ts` — 17 new methods (intelligence, attack paths, events,
  adapters, remediation overview/detail/timeline/transition/verify, connectors,
  detections, coverage, evaluate).

### 1.4 Internationalization

109 new keys were added to `web/src/i18n/locales/tr.json` with Turkish values and
identical `{placeholder}` sets. The checker confirms all literal `t()` calls
have entries.

## 2. Verification performed

| Check | Command | Result |
| --- | --- | --- |
| Type check | `npx tsc --noEmit` | Passed (exit 0) after fixing two `detections` nullability errors |
| i18n | `npm run test:i18n` | `i18n: 3311 literal keys checked against 3384 tr.json entries` |
| Lint/format (changed files) | `npx biome check <changed files>` | 0 errors; warnings are pre-existing style advisories (nested ternary, `any`) |
| Production build | `npx next build` | `✓ Compiled successfully in 118s`; routes `/function/validation` and `/function/strategy` prerendered |

## 3. Not verified

* **No browser E2E session was performed.** The UI was validated by the
  production build, TypeScript and i18n checks, not by clicking through with a
  running backend in this report. Manual verification against a running instance
  is recommended before deployment.
* No screenshot or visual regression baseline was produced.
* No accessibility audit (axe/keyboard walkthrough) was run.

## 4. Known UI limitations

* The Detection tab's coverage displays `detection_rate` with a `%` suffix; the
  backend sends a percentage number (`100`), not a fraction.
* Remediation recommendations are rendered as free text lists; no inline diff or
  markdown rendering is applied.
* The verification tab is intentionally read-only; starting a verification run
  still happens through the existing finding verification flow.
* The page polls nothing automatically; operators refresh explicitly.
