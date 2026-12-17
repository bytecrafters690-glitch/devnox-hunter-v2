# Documentation index

This directory holds the operational, architectural and acceptance documentation for DEVNOX
HUNTER. The root [README.md](../README.md) is the project overview; start there for installation,
configuration and the API summary.

Documents that describe the upgrade programme use the status vocabulary **MET**, **PARTIAL**,
**NOT IMPLEMENTED**, **NOT TESTED**, **BLOCKED BY DEPENDENCY** and **FAILED**. They are dated
reports: read them as evidence for the date they state, not as a current test result.

## Core documentation

| Document | Contents |
| --- | --- |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Code-level architecture, execution flow, trust boundaries, design decisions |
| [OPS.md](OPS.md) | Startup, configuration precedence, backups, key rotation, operations |
| [dependency-scanning.md](dependency-scanning.md) | OSV-Scanner/SARIF ingestion and CVSS behavior |
| [browser-pentesting.md](browser-pentesting.md) | Authorized Playwright/Chromium campaigns, Live Browser, scope, API, evidence and tests |
| [local-systemd-deployment.md](local-systemd-deployment.md) | systemd deployment for a local build (unit example in [examples/artex.service](examples/artex.service)) |
| [traffic-har.md](traffic-har.md) | Traffic HAR export/import behavior |
| [traffic-rewrite-rules.md](traffic-rewrite-rules.md) | Capture-proxy rewrite rules |
| [vulnerability-traffic-evidence.md](vulnerability-traffic-evidence.md) | Binding captured traffic to findings |
| [ai-pr-review-technology.md](ai-pr-review-technology.md) | AI PR review design notes |
| [rsi-lessons.md](rsi-lessons.md) | RSI lessons and guardrails |

Repository-level documents live one level up: [SECURITY.md](../SECURITY.md),
[CONTRIBUTING.md](../CONTRIBUTING.md), [CHANGELOG.md](../CHANGELOG.md) and
[LICENSE](../LICENSE).

## Upgrade programme — acceptance and summary

| Document | Contents |
| --- | --- |
| [upgrade/DEVNOX_FINAL_ACCEPTANCE_MATRIX.md](upgrade/DEVNOX_FINAL_ACCEPTANCE_MATRIX.md) | Requirement-to-status matrix and the programme verdict |
| [upgrade/DEVNOX_FULL_FRAMEWORK_AUDIT.md](upgrade/DEVNOX_FULL_FRAMEWORK_AUDIT.md) | Baseline audit, plan and post-implementation status |
| [upgrade/DEVNOX_TEST_REPORT.md](upgrade/DEVNOX_TEST_REPORT.md) | Every executed check, including the 19 disclosed server-test failures |
| [upgrade/DEVNOX_REAL_TOOL_VERIFICATION_REPORT.md](upgrade/DEVNOX_REAL_TOOL_VERIFICATION_REPORT.md) | Real-binary status and the evidence package |
| [upgrade/DEVNOX_AUTONOMOUS_ENGINE_REPORT.md](upgrade/DEVNOX_AUTONOMOUS_ENGINE_REPORT.md) | Autonomous lifecycle evidence and the campaign-stage gap |
| [upgrade/DEVNOX_UI_INTEGRATION_REPORT.md](upgrade/DEVNOX_UI_INTEGRATION_REPORT.md) | Dashboard integration and frontend gates |
| [upgrade/DEVNOX_SECURITY_POLICY_REPORT.md](upgrade/DEVNOX_SECURITY_POLICY_REPORT.md) | Security policy and preserved controls |

## Upgrade programme — configuration and API

| Document | Contents |
| --- | --- |
| [upgrade/DEVNOX_CONFIGURATION_REFERENCE.md](upgrade/DEVNOX_CONFIGURATION_REFERENCE.md) | `DEVNOX_*` and retained `ARTEX_*` settings, precedence, defaults, ranges |
| [upgrade/DEVNOX_API_REFERENCE.md](upgrade/DEVNOX_API_REFERENCE.md) | Endpoints introduced or changed by the upgrade programme |
| [upgrade/DEVNOX_HUNTER_STRATEGY_ENGINE_API_REFERENCE.md](upgrade/DEVNOX_HUNTER_STRATEGY_ENGINE_API_REFERENCE.md) | Strategy engine API |
| [upgrade/ARTEX_ADVANCED_TOOLS_API_REFERENCE.md](upgrade/ARTEX_ADVANCED_TOOLS_API_REFERENCE.md) | Advanced tools API (earlier naming, still valid) |
| [upgrade/MILESTONE_C_API_REFERENCE.md](upgrade/MILESTONE_C_API_REFERENCE.md) | Milestone C (autonomous execution) API |
| [upgrade/MILESTONE_D_API_REFERENCE.md](upgrade/MILESTONE_D_API_REFERENCE.md) | Milestone D API |
| [upgrade/MILESTONE_D1_API_REFERENCE.md](upgrade/MILESTONE_D1_API_REFERENCE.md) | Milestone D.1 API |

## Tools and engines

| Document | Contents |
| --- | --- |
| [upgrade/DEVNOX_TOOL_INTEGRATION_MATRIX.md](upgrade/DEVNOX_TOOL_INTEGRATION_MATRIX.md) | Per-tool operations, adapters, gates, tests and real-tool status |
| [upgrade/ARTEX_TOOL_INTEGRATION_MATRIX.md](upgrade/ARTEX_TOOL_INTEGRATION_MATRIX.md) | Earlier tool matrix (pre-`DEVNOX_*` configuration) |
| [upgrade/DEVNOX_HUNTER_AUTONOMOUS_TOOL_ARCHITECTURE.md](upgrade/DEVNOX_HUNTER_AUTONOMOUS_TOOL_ARCHITECTURE.md) | Deterministic chain planner and tool selection |
| [upgrade/DEVNOX_HUNTER_AUTONOMOUS_TOOL_AUDIT.md](upgrade/DEVNOX_HUNTER_AUTONOMOUS_TOOL_AUDIT.md) | Pre-implementation audit for autonomous tool selection |
| [upgrade/DEVNOX_HUNTER_AUTONOMOUS_TOOL_IMPLEMENTATION_REPORT.md](upgrade/DEVNOX_HUNTER_AUTONOMOUS_TOOL_IMPLEMENTATION_REPORT.md) | Implementation report |
| [upgrade/DEVNOX_HUNTER_AUTONOMOUS_TOOL_TEST_REPORT.md](upgrade/DEVNOX_HUNTER_AUTONOMOUS_TOOL_TEST_REPORT.md) | Test report for the autonomous tool engine |
| [upgrade/DEVNOX_HUNTER_STRATEGY_ENGINE_ARCHITECTURE.md](upgrade/DEVNOX_HUNTER_STRATEGY_ENGINE_ARCHITECTURE.md) | Strategy engine architecture |
| [upgrade/DEVNOX_HUNTER_STRATEGY_ENGINE_AUDIT.md](upgrade/DEVNOX_HUNTER_STRATEGY_ENGINE_AUDIT.md) | Strategy engine audit |
| [upgrade/DEVNOX_HUNTER_STRATEGY_ENGINE_IMPLEMENTATION_REPORT.md](upgrade/DEVNOX_HUNTER_STRATEGY_ENGINE_IMPLEMENTATION_REPORT.md) | Strategy engine implementation report |
| [upgrade/DEVNOX_HUNTER_STRATEGY_ENGINE_TEST_REPORT.md](upgrade/DEVNOX_HUNTER_STRATEGY_ENGINE_TEST_REPORT.md) | Strategy engine test report |
| [upgrade/ATTACK_GRAPH.md](upgrade/ATTACK_GRAPH.md) | Typed attack graph and evidence-backed paths |
| [upgrade/VERIFICATION_ENGINE.md](upgrade/VERIFICATION_ENGINE.md) | Verification adapters, POE levels and verdicts |
| [upgrade/SMART_FIX_PLANNER.md](upgrade/SMART_FIX_PLANNER.md) | Remediation planning and retest linkage |
| [upgrade/STATEFUL_HTTP.md](upgrade/STATEFUL_HTTP.md) | Multi-step HTTP sequences with evidence |
| [upgrade/CVE_KNOWLEDGE.md](upgrade/CVE_KNOWLEDGE.md) | Curated CVE knowledge chains |
| [upgrade/SECRET_INTELLIGENCE.md](upgrade/SECRET_INTELLIGENCE.md) | Secret scanning engine |
| [upgrade/DEPENDENCY_INTELLIGENCE.md](upgrade/DEPENDENCY_INTELLIGENCE.md) | Dependency scanning and CVSS handling |
| [upgrade/AI_SAFEGUARDS.md](upgrade/AI_SAFEGUARDS.md) | AI engine safeguards and budgets |
| [upgrade/SECURITY_HARDENING.md](upgrade/SECURITY_HARDENING.md) | Hardening changes and decisions |

## Milestones

| Document | Contents |
| --- | --- |
| [upgrade/MILESTONE_C_EXECUTION_ARCHITECTURE.md](upgrade/MILESTONE_C_EXECUTION_ARCHITECTURE.md) | Campaign runtime architecture |
| [upgrade/MILESTONE_C_DEEP_AUDIT_REPORT.md](upgrade/MILESTONE_C_DEEP_AUDIT_REPORT.md) | Deep audit of the execution engine |
| [upgrade/MILESTONE_C_HARDENING_REPORT.md](upgrade/MILESTONE_C_HARDENING_REPORT.md) | Hardening and defect fixes |
| [upgrade/MILESTONE_C_TEST_REPORT.md](upgrade/MILESTONE_C_TEST_REPORT.md), [MILESTONE_C_FINAL_TEST_REPORT.md](upgrade/MILESTONE_C_FINAL_TEST_REPORT.md) | Execution-engine test reports |
| [upgrade/MILESTONE_C_ACCEPTANCE_MATRIX.md](upgrade/MILESTONE_C_ACCEPTANCE_MATRIX.md) | Milestone C acceptance |
| [upgrade/MILESTONE_D_ARCHITECTURE.md](upgrade/MILESTONE_D_ARCHITECTURE.md) | Verification, remediation, detection and attack-path architecture |
| [upgrade/MILESTONE_D_TEST_REPORT.md](upgrade/MILESTONE_D_TEST_REPORT.md), [MILESTONE_D1_TEST_REPORT.md](upgrade/MILESTONE_D1_TEST_REPORT.md) | Milestone D and D.1 test reports |
| [upgrade/MILESTONE_D_ACCEPTANCE_MATRIX.md](upgrade/MILESTONE_D_ACCEPTANCE_MATRIX.md), [MILESTONE_D1_ACCEPTANCE_MATRIX.md](upgrade/MILESTONE_D1_ACCEPTANCE_MATRIX.md) | Milestone D and D.1 acceptance |
| [upgrade/MILESTONE_D1_E2E_DEMO_REPORT.md](upgrade/MILESTONE_D1_E2E_DEMO_REPORT.md) | End-to-end demo (the `TestMilestoneD1EndToEndDemo` evidence) |
| [upgrade/MILESTONE_D_DATABASE_MIGRATION_REPORT.md](upgrade/MILESTONE_D_DATABASE_MIGRATION_REPORT.md), [MILESTONE_D1_DATABASE_CHANGES.md](upgrade/MILESTONE_D1_DATABASE_CHANGES.md) | Additive database changes |

## Deployment, rebranding and Docker tooling

| Document | Contents |
| --- | --- |
| [upgrade/DEVNOX_HUNTER_DEPLOYMENT_MIGRATION_GUIDE.md](upgrade/DEVNOX_HUNTER_DEPLOYMENT_MIGRATION_GUIDE.md) | Deployment and migration guide |
| [upgrade/MILESTONE_C_DEPLOYMENT_MIGRATION_GUIDE.md](upgrade/MILESTONE_C_DEPLOYMENT_MIGRATION_GUIDE.md), [MILESTONE_D_DEPLOYMENT_GUIDE.md](upgrade/MILESTONE_D_DEPLOYMENT_GUIDE.md) | Earlier deployment guides |
| [upgrade/DEVNOX_HUNTER_REBRANDING_REPORT.md](upgrade/DEVNOX_HUNTER_REBRANDING_REPORT.md), [DEVNOX_HUNTER_REBRANDING_VALIDATION.md](upgrade/DEVNOX_HUNTER_REBRANDING_VALIDATION.md) | Rebranding impact and validation |
| [upgrade/ARTEX_DOCKER_TOOLING_AUDIT.md](upgrade/ARTEX_DOCKER_TOOLING_AUDIT.md), [ARTEX_DOCKER_TOOL_INVENTORY.md](upgrade/ARTEX_DOCKER_TOOL_INVENTORY.md) | Docker toolchain audit and inventory |
| [upgrade/ARTEX_ADVANCED_TOOLING_REPORT.md](upgrade/ARTEX_ADVANCED_TOOLING_REPORT.md) | Advanced tooling report |
| [upgrade/ARTEX_OPERATOR_TESTING_GUIDE.md](upgrade/ARTEX_OPERATOR_TESTING_GUIDE.md), [ARTEX_OPERATOR_TOOL_CONFIGURATION_GUIDE.md](upgrade/ARTEX_OPERATOR_TOOL_CONFIGURATION_GUIDE.md) | Operator guides |

## Historical programme records

The remaining files in [upgrade/](upgrade/) (baseline audits, implementation plans, phase reports,
handovers and the full acceptance matrices) are kept as history for the programme that built the
current framework. When they conflict with a newer report or the source code, the newer report and
the source code win.
