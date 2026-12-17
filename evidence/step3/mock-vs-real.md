# Step 3 integration honesty ledger

## REAL integrations (verified end-to-end)
- playwright-mcp (official @playwright/mcp 0.0.83 + Chromium): initialize + tools/call browser_navigate returned live page snapshot.
- notification pipeline: finding status change -> notification_events -> fan-out -> notification_deliveries(state=sent) -> HTTP POST received by listener.
- retester agent: finding_retests id=3 completed verdict=reproduced via real agent conversation 177.
- nuclei scan dispatched by execution campaign (real binary, real target; hit 15min timeout -> operation_failed, campaign cancelled cleanly).
- intercept rules: real Postgres-backed rule matching (intercept_rules_fire_test.go PASS).
- rsi_lessons: extraction + shadow-mode usage logging (rsi_lesson_usage=4).
- detection query path: real HTTP POST to configured SIEM endpoint.

## MOCK / self-hosted receivers (mechanism real, endpoint synthetic)
- notification webhook channel "step3-webhook-echo": receiver was a local echo listener on host 172.18.0.1:8090 (python http.server) — proves delivery path, NOT a third-party service.
- detection connector "step3-siem": pointed at mock Splunk-compatible container 172.18.0.4:8000 — proves query construction + transport + credential sealing, NOT Splunk itself.

## PARTIALLY VERIFIED
- remediation_retests ids 1,2: state=scheduled with schedule_kind=manual — rows + plan real, auto-execution intentionally not triggered.
- attack_paths: generated from real findings (service->has_finding->finding edges) but no chained multi-hop path yet (only 3 entities on task 52).
