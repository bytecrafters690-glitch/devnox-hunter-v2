# DEVNOX HUNTER — Tools, Skills, MCP and Runtime Binary Audit

**Audit date:** 2026-11-29  
**Registered built-in tools:** 71  
**Filesystem skills:** 260  
**Advanced modules:** 14  
**Agents:** 8  
**MCP servers:** 2 registered, both disabled

## 1. Execution architecture

Tool execution is not merely a UI list. The platform has:

- A database-backed tool catalog in `tools`.
- Agent bindings stored in `tools.agents` and `agent_skill_visibility`.
- Tool assembly and domain-tool injection in `server/assembly.go`.
- Typed advanced-tool planning/validation in `advtool/input.go` and `advtool/plan.go`.
- Capability checks in `advtool/capability.go`.
- Cancellable execution and output parsing in `advtool/run.go` and `advtool/parse.go`.
- Usage metering in `db/tool_usage.go` and skill metering in `db/skill_usage.go`.
- UID/GID 10001 child-process isolation in `server/execpriv.go`.
- Untrusted-output decoration in `server/assembly.go`, including the instruction to treat target-controlled tool output as data rather than instructions.

All 71 built-in tools are enabled and bound to all eight agents. All 260 skills are enabled for all eight agents. This proves availability, not least privilege or successful execution of every operation.

## 2. Advanced tool modules

| Module | Runtime evidence | Version / asset | Status | Integration reality |
|---|---|---|---|---|
| Nuclei | `nuclei -version` exit 0 | v3.11.1 | IMPLEMENTED & VERIFIED | Typed scan planning, execution and JSONL parsing. |
| OSV Scanner | `osv-scanner --version` exit 0 | 2.7.1; Scalibr 0.5.3 | IMPLEMENTED & VERIFIED | Dependency scanning and ingestion. |
| SecLists / AboutSecurity | Read-only mount present | `/opt/seclists/aboutsecurity` | IMPLEMENTED & VERIFIED | Corpus/lookup integration; no standalone scanner binary required. |
| Kiterunner | `kr version` exit 0 | 1.0.2 | IMPLEMENTED & VERIFIED | API discovery and parsing. |
| JWT Tool | Executable present; `--version` unsupported | Pinned 2.3.0 in image | IMPLEMENTED BUT NOT FULLY VERIFIED | Decode/validation/typed operations exist; version probe inconclusive. |
| testssl.sh | `testssl.sh --version` exit 0 | 3.2.1 | IMPLEMENTED & VERIFIED | TLS/cipher analysis. |
| Masscan | `masscan --version` exit 0 | 1.3.2 | PARTIALLY IMPLEMENTED | Installed, but raw-socket privilege can prevent agent execution. |
| Hydra | Binary reports v9.4 | 9.4 | IMPLEMENTED BUT NOT FULLY VERIFIED | Custom modules and agent dispatch exist; no live credential test. |
| Ghidra | `ghidra-analyze` prints JDK 25 and headless usage | 12.2, Temurin 25.0.5.1 | IMPLEMENTED & VERIFIED | Use `ghidra-analyze`; raw `analyzeHeadless` without `JAVA_HOME` fails. |
| Metasploit | `msfconsole --version` exit 0 | 6.5.13-dev | IMPLEMENTED BUT NOT FULLY VERIFIED | Module/exploit planning and execution; no exploit run in audit. |
| RouterSploit | `rsf --help` works | 3.4.7 pinned | IMPLEMENTED BUT NOT FULLY VERIFIED | `pkg_resources` deprecation warning; module/exploit operations exist. |
| Sliver | `sliver-server version` exit 0 | 1.7.9 | PARTIALLY IMPLEMENTED | Server/implant generation implemented; sessions are metadata-only. |
| Empire | `empire-server --help` exit 0 | Installed runtime | PARTIALLY IMPLEMENTED | Health/listeners/modules/agents metadata; read-only integration. |
| Starkiller | `/opt/starkiller` exists | Built UI assets | IMPLEMENTED & VERIFIED | Backend synchronization/launch; no standalone CLI required. |

All 14 `tool_modules` rows are enabled and have empty `{}` configuration.

## 3. Built-in tool inventory by function

### Orchestration and task control

- `add_hint`, `add_intent`, `add_task_hint`, `add_task_scope`
- `ask_operator`, `goal_met`, `kill_work`, `pause_task`
- `prove_goal`, `set_constraints`, `set_goals`, `spawn_task`, `steer_work`
- `list_goals`, `list_tasks`

### Worker and graph introspection

- `get_task_graph`, `get_task_node_detail`, `get_task_worker_trace`
- `get_worker_output`, `get_worker_trace`, `graph_overview`, `node_detail`
- `list_task_worker_traces`, `search_all_worker_traces`, `search_task_worker_traces`

### Assets and companies

- `add_company_scope`, `delete_assets_by_host`, `insert_assets`
- `list_assets`, `list_companies`, `list_untested_assets`

### Findings, evidence, coverage and remediation advice

- `bind_finding_traffic`, `fix_plan`, `get_finding_retest_context`, `get_finding_traffic`
- `list_facts`, `list_findings`, `list_task_findings`
- `record_coverage`, `record_fact`, `record_finding_retest_result`
- `report_finding`, `update_finding_report`, `verify_finding`

### Scanning, intelligence and knowledge

- `advanced_tool`, `attack_graph`, `cve_lookup`, `dependency_scan`
- `ingest_bbot`, `ingest_sarif`, `ingest_scan_output`, `secret_scan`
- `payload_lookup`, `vuln_lookup`, `wordlist_lookup`

### Traffic and HTTP sequences

- `http_sequence`, `traffic_blob`, `traffic_get`, `traffic_messages`, `traffic_search`

### LLM and credentials

- `expand_digest`, `list_llm_profiles`
- `list_task_credentials`, `save_task_credential`

### Custom tools, skills and MCP

- `create_custom_tool`, `create_mcp`, `create_skill`, `mcp_status`
- `update_custom_tool`, `update_mcp`, `update_skill_file`

The complete 71-row catalog with database descriptions is appended below.

## 4. Skill system

### Registration and visibility

- Skills are directories under `skills/`, each with `SKILL.md` and optional resources.
- 260 skills were found.
- `agent_skill_visibility` contains 2,080 rows: every skill enabled for every agent.
- Skill usage is recorded in `skill_usage`; 15 calls are present.
- Skills can be listed, read, created, uploaded, renamed, edited and deleted through `/api/skills*`.
- ZIP upload and file operations use confinement checks in `server/skill_zip.go`.

### Skill categories present

- Web/API: XSS, SQLi, SSRF, SSTI, XXE, CSRF, CORS, GraphQL, WebSocket, file upload, IDOR and request smuggling.
- Recon/network: Nmap, Masscan, Naabu, DNSx, mapcidr, FFUF, HTTPx, Katana, Subfinder, BBOT and TLSx.
- Cloud: AWS, Azure, GCP, Alibaba, Tencent, Terraform, CDK, serverless and cloud metadata.
- Kubernetes/containers: K8s ingress, storage, webhook, network, sidecar, Istio, ArgoCD, Harbor and CDK escape.
- Identity/AD: Bloodhound, Impacket, Kerberos, LDAP, NTLM relay, ADCS, delegation, trust and lateral movement.
- Offensive tooling: SQLMap, Dalfox, Xray, Hydra, Metasploit, RouterSploit, Sliver, Empire, Mythic and Cobalt Strike.
- Post-exploitation: persistence, webshells, shellcode loaders, credential attacks and evasion.
- Governance: report generation, code audit, patch diff, judging, efficiency and local resources.

### Skill limitations and risks

1. A skill is procedural knowledge, not proof that its dependencies are installed.
2. No per-skill execution suite was run; only aggregate registration and a small usage ledger were verified.
3. All agents can access all skills, including persistence, C2, evasion and webshell skills.
4. The skill tree is globally mutable at route level; several mutation routes are not admin-only.
5. Imported skill content is a supply-chain and prompt-instruction risk. Tool-output untrusted-data notes help, but do not replace skill review.
6. Cloud/Kubernetes/AD skills cannot compensate for missing first-class connectors and binaries.

The complete 260-skill inventory with extracted purpose summaries is appended below.

## 5. MCP audit

| Server | Transport | Enabled | Runtime evidence | Status |
|---|---|---:|---|---|
| ScopeSentry | HTTP | No | No cached tools; no visibility rows; external sync not verified. | CONFIGURED BUT NOT FUNCTIONAL |
| browser | stdio | No | Playwright CLI installed, but default Chrome channel missing. | CONFIGURED BUT NOT FUNCTIONAL |

### Browser-specific finding

`playwright-cli -s=devnox-audit open about:blank` failed with:

```text
Chromium distribution 'chrome' is not found at /opt/google/chrome/chrome
```

The image does contain bundled Chromium at:

```text
/root/.cache/ms-playwright/chromium-1248/chrome-linux64/chrome
```

Direct Playwright Core using that executable worked. Therefore the defect is browser-channel configuration, not absence of Chromium. The MCP server remains disabled, so no agent MCP browser flow was verified.

## 6. External binary availability

| Binary | Runtime state | Relevant module |
|---|---|---|
| `nuclei` | Installed | Nuclei |
| `osv-scanner` | Installed | OSV |
| `kr` | Installed | Kiterunner |
| `jwt_tool` | Installed | JWT Tool |
| `testssl.sh` | Installed | testssl |
| `masscan` | Installed | Masscan |
| `hydra` | Installed | Hydra |
| `ghidra-analyze` | Installed | Ghidra |
| `msfconsole` | Installed | Metasploit |
| `rsf` | Installed | RouterSploit |
| `sliver-server` | Installed | Sliver |
| `empire-server` | Installed | Empire |
| `sqlmap` | Installed | Web/API testing |
| `dalfox` | Installed | XSS testing |
| `ffuf` | Installed | Content discovery |
| `httpx` | Installed | HTTP probing |
| `subfinder` | Installed | Subdomain discovery |
| `katana` | Installed | Crawling |
| `nmap` | Installed | Network discovery |
| `nc` | Installed | Network utility |
| `aws` | **MISSING** | AWS assessment |
| `az` | **MISSING** | Azure assessment |
| `gcloud` | **MISSING** | GCP assessment |
| `kubectl` | **MISSING** | Kubernetes assessment |
| `bloodhound-python` | **MISSING** | AD attack-path collection |
| `impacket-getNPUsers` | **MISSING** | AD/Kerberos assessment |
| `xray` | **MISSING** | Web/API scanning |

## 7. Input/output, errors and permissions

### Positive controls

- Advanced tools use typed plans rather than arbitrary shell strings.
- Host/port, URL, path and list inputs are validated.
- Runs are cancellable and bounded.
- Tool output is parsed into structured observations/findings.
- Usage and run history are persisted.
- Agent child processes run as UID/GID 10001 by default.
- `/app/keys/jwt.key` is not readable by the executor.
- AboutSecurity wordlists are readable but mounted read-only.
- Target/scope/authorization checks remain in the execution path.

### Limitations

- The server itself is root and the root filesystem is writable.
- Some tools need privileges the executor does not have, especially raw-socket operations.
- Empire and Sliver are not complete interactive operational consoles.
- No live exploit, credential, C2, cloud or cluster operation was performed during this audit.
- A successful `--help`/`--version` proves executable availability, not mission success.

## Appendix A — Complete 71-tool database catalog

The following rows are generated from the current `tools` table. Every row is enabled, non-deferred and bound to eight agents.

## Appendix B — Complete 260-skill inventory

The following rows are generated from `skills/*/SKILL.md` and cross-checked against `agent_skill_visibility`.

<!-- APPENDIX-GENERATED: tools -->

| # | Tool key | Kind | Enabled | Deferred | Agent bindings | Purpose excerpt |
|---:|---|---|---|---|---:|---|
| 1 | `add_company_scope` | builtin | true | false | 8 | Add domains/IPs/CIDRs/ICP registrations/company keywords to a company's [asset scope] — domains, networks, and ICPs automatically claim matching assets; keywords are only provided to the agent as scope hints |
| 2 | `add_hint` | builtin | true | false | 8 | Attach a strategic hint to the exploration graph; the planner reads it the next time it generates intents |
| 3 | `add_intent` | builtin | true | false | 8 | Generate [exploration directions] into the frontier and link them into the exploration graph |
| 4 | `add_task_hint` | builtin | true | false | 8 | Inject a strategic hint into the given task (that task's planner will read it when generating intents next round) |
| 5 | `add_task_scope` | builtin | true | false | 8 | Add test scope to [this task] — coverage scope, not enforced: it is the denominator of asset test coverage; nothing blocks a tool call outside it |
| 6 | `advanced_tool` | builtin | true | false | 8 | Run one of the platform's installed advanced security tools and get its structured result back |
| 7 | `ask_operator` | builtin | true | false | 8 | Ask the human operator for input you cannot obtain yourself (a captcha solution, an email/SMS OTP code, a 2FA answer, a decision, or an action only they can perform) |
| 8 | `attack_graph` | builtin | true | false | 8 | Explain which findings form the most important attack paths in a task |
| 9 | `bind_finding_traffic` | builtin | true | false | 8 | Bind verified real HTTP traffic to an already-registered finding |
| 10 | `create_custom_tool` | builtin | true | false | 8 | [Important] When installing tools the platform does not have, call this tool to put the installed tool into the platform so the platform can call it! Creates a custom tool (shell/command/script/http) |
| 11 | `create_mcp` | builtin | true | false | 8 | Create an MCP server (stdio/http/sse) |
| 12 | `create_skill` | builtin | true | false | 8 | Create a new skill (writes SKILL.md, agentskills.io spec) |
| 13 | `cve_lookup` | builtin | true | false | 8 | Look up curated, reviewed knowledge for known CVEs that may apply to this task's recorded assets and dependency findings |
| 14 | `delete_assets_by_host` | builtin | true | false | 8 | Delete assets by exact host: removes the host's domains/subdomains plus the services (service) and endpoints (endpoint) under them |
| 15 | `dependency_scan` | builtin | true | false | 8 | Scan a project's dependency lockfiles for known vulnerabilities with Google's OSV-Scanner, then record the scored results as DEVNOX HUNTER findings (vulnclass dependency) |
| 16 | `expand_digest` | builtin | true | false | 8 | Expand a cold digest: returns the compact list of its folded members (id/summary/state/confidence), same shape as the overview's recent_facts/recent_done_intents |
| 17 | `fix_plan` | builtin | true | false | 8 | Plan what to fix first for a task, using its recorded findings and attack paths |
| 18 | `get_finding_retest_context` | builtin | true | false | 8 | Read the vulnerability evidence snapshot, retest status, supplementary notes, and current task constraints associated with the current retest session |
| 19 | `get_finding_traffic` | builtin | true | false | 8 | Read the real traffic evidence already bound to a finding; does not depend on the capture switch |
| 20 | `get_task_graph` | builtin | true | false | 8 | Read the exploration-graph overview of the given task (same as graph_overview: asset counts / frontier / findings / coverage etc.), selecting the task via task_id. |
| 21 | `get_task_node_detail` | builtin | true | false | 8 | Read the full content of one exploration-graph node in the given task (finding/fact/intent/goal: summary + details/evidence/PoC) |
| 22 | `get_task_worker_trace` | builtin | true | false | 8 | View how one work (intent) in the given task ran: get_task_worker_trace(task_id, intent_id) shows step summaries; then pass step_ids=[...] to fetch the full content of those steps (at most 5 per call; passing more returns only the first 5). |
| 23 | `get_worker_output` | builtin | true | false | 8 | Fetch the final output conclusion of an intent (work) in this task or a directly related task |
| 24 | `get_worker_trace` | builtin | true | false | 8 | View an intent (work)'s [execution process] (unlike get_worker_output, which gives only the final conclusion) |
| 25 | `goal_met` | builtin | true | false | 8 | [End the entire task immediately] — call only when you are sure [all of the task's goals are truly met and it is complete overall] (note: the task as a [whole]; having met just one goal / one flag / one finding [does not count] — in that... |
| 26 | `graph_overview` | builtin | true | false | 8 | (Exploration graph) distilled situational summary: asset counts, sites without endpoints, frontier, findings, hints (strategic hints from the human/main agent — must be incorporated when generating intents) |
| 27 | `http_sequence` | builtin | true | false | 8 | Run an ordered, stateful HTTP sequence against one target: one client and one cookie jar, so a login (or any Set-Cookie response) carries into the next step |
| 28 | `ingest_bbot` | builtin | true | false | 8 | Ingest a bbot output file (JSONL, output.json) by path |
| 29 | `ingest_sarif` | builtin | true | false | 8 | Import a SARIF 2.x log (for example osv-scanner --format sarif output) by path and record its findings in DEVNOX HUNTER |
| 30 | `ingest_scan_output` | builtin | true | false | 8 | Ingest a scanner output file without reading the raw output |
| 31 | `insert_assets` | builtin | true | false | 8 | Register newly discovered assets in bulk; multiple types can be mixed in one call (see the type enum) |
| 32 | `kill_work` | builtin | true | false | 8 | Terminate a running intent (work) |
| 33 | `list_assets` | builtin | true | false | 8 | Query the asset library: search by DSL expression, or fetch directly by id/ids; supports pagination |
| 34 | `list_companies` | builtin | true | false | 8 | List the [companies] in the asset library with their asset scopes (scope) and attributed asset counts |
| 35 | `list_facts` | builtin | true | false | 8 | Page through the [exploration facts/conclusions] of this task and directly related tasks, newest first (compact: id+summary+state+origin+source; origin is the writer, source the declared source of the content; overlong summaries are trun... |
| 36 | `list_findings` | builtin | true | false | 8 | List the [confirmed findings] of this task and directly related tasks (compact: id+task_id+intent_id+vulnclass+severity+summary+state+status) |
| 37 | `list_goals` | builtin | true | false | 8 | List this task's goal nodes and their states (open/met), for judging whether they are met. |
| 38 | `list_llm_profiles` | builtin | true | false | 8 | List the available LLM profiles: id, name, model, format, and whether one is the currently active profile |
| 39 | `list_task_credentials` | builtin | true | false | 8 | List this task's test accounts: user-declared accounts (e.g |
| 40 | `list_task_findings` | builtin | true | false | 8 | Read the confirmed vulnerabilities of the given task (with flags/PoCs; each carries id/task_id/intent_id/vulnclass/severity/summary/status), selecting the task via task_id. |
| 41 | `list_task_worker_traces` | builtin | true | false | 8 | List which works (intents) have run in the given task + each one's step count, to find which works are worth reviewing (then use get_task_worker_trace). |
| 42 | `list_tasks` | builtin | true | false | 8 | List all tasks (id/description/goal/status/run duration/parent task/LLM profile) |
| 43 | `list_untested_assets` | builtin | true | false | 8 | Query the assets inside the scope of [this task and directly related tasks] that haven't been covered by fact anchors yet (related scopes are read-only; it informs your own judgment about supplementary testing — it doesn't decide for you) |
| 44 | `mcp_status` | builtin | true | false | 8 | Report the health of every configured MCP server: name, transport, enabled, cached tool count, and the outcome of the last connect attempt (time, ok/error) |
| 45 | `node_detail` | builtin | true | false | 8 | Fetch the full content of an [exploration graph node] by id from this task or a directly related task |
| 46 | `pause_task` | builtin | true | false | 8 | Pause the given task (stops its planner/worker loops). |
| 47 | `payload_lookup` | builtin | true | false | 8 | Search local AboutSecurity payload references autonomously |
| 48 | `prove_goal` | builtin | true | false | 8 | Call when you judge that a finding/fact proves a goal met: links the evidence node to the goal node and marks the goal met |
| 49 | `record_coverage` | builtin | true | false | 8 | Record what you examined on a surface for one risk class (use the goal's vulnclass as risk_area when it applies), including negative results, so an absent finding is never read as a clean target. |
| 50 | `record_fact` | builtin | true | false | 8 | Write an exploration [fact/conclusion] into the exploration graph, linked to the intent that produced it (intent_id) |
| 51 | `record_finding_retest_result` | builtin | true | false | 8 | Save the single conclusion for the current retest session; the original vulnerability evidence and report stay unchanged |
| 52 | `report_finding` | builtin | true | false | 8 | Record a confirmed finding, with evidence providing verifiable proof such as command output and logs |
| 53 | `save_task_credential` | builtin | true | false | 8 | Record (or update) a test account for this task's target |
| 54 | `search_all_worker_traces` | builtin | true | false | 8 | [Usually not recommended — the system already provides most of the information] Keyword-search (q) across [the execution processes of this task's other works] — to recover something a worker saw but never wrote into a fact (a path/token/... |
| 55 | `search_task_worker_traces` | builtin | true | false | 8 | Search the execution traces of all works in the given task by keyword (returns matching step summaries + intent_id). |
| 56 | `secret_scan` | builtin | true | false | 8 | Scan a checked-out project for hard-coded credentials with a vendored, reviewed rule corpus (AWS, GitHub, GitLab, Slack, Stripe, Google, OpenAI, Anthropic, SendGrid, npm, PyPI, Telegram, PostgreSQL, MySQL, Twilio, Mailgun, PEM private ke... |
| 57 | `set_constraints` | builtin | true | false | 8 | Add operation constraints to [this task] to bound exploration: type=allow (operations permitted) or deny (operations forbidden) |
| 58 | `set_goals` | builtin | true | false | 8 | Add exploration goals (goals) to [this task] |
| 59 | `spawn_task` | builtin | true | false | 8 | Create a subtask and start its exploration engine; returns task_id |
| 60 | `steer_work` | builtin | true | false | 8 | Inject a course-correction instruction into a running intent (work) in real time, without interrupting it or losing progress: the worker receives your instruction before its next action and adjusts accordingly |
| 61 | `traffic_blob` | builtin | true | false | 8 | Read oversized request/response bodies in segments |
| 62 | `traffic_get` | builtin | true | false | 8 | Fetch the raw request/response of one captured traffic record by id (truncated when too large) |
| 63 | `traffic_messages` | builtin | true | false | 8 | List the messages of one captured WebSocket or SSE (Server-Sent Events) record in order: direction (c2s client→server, s2c server→client), type (text/binary/event, or meta when the recorder dropped messages past its limits), size and a p... |
| 64 | `traffic_search` | builtin | true | false | 8 | Query the target traffic the recording proxy has captured (host is required; accepts a bare host, host:port, or full URL, optionally filtered further by URL substring or body keyword) |
| 65 | `update_custom_tool` | builtin | true | false | 8 | Update an existing custom tool (by key). |
| 66 | `update_finding_report` | builtin | true | false | 8 | Write/update the [detailed report] of a registered vulnerability (full Markdown text, replaces the old content wholesale) |
| 67 | `update_mcp` | builtin | true | false | 8 | Update an existing MCP server (by id) |
| 68 | `update_skill_file` | builtin | true | false | 8 | Write/overwrite one file inside a skill (SKILL.md by default) |
| 69 | `verify_finding` | builtin | true | false | 8 | Actively verify an existing finding with a deterministic check |
| 70 | `vuln_lookup` | builtin | true | false | 8 | Search local AboutSecurity vuln references autonomously |
| 71 | `wordlist_lookup` | builtin | true | false | 8 | Search local AboutSecurity wordlist references autonomously |

<!-- APPENDIX-GENERATED: skills -->

| # | Skill | Path | Lines | Agent bindings | Description/role excerpt |
|---:|---|---|---:|---:|---|
| 1 | `401-403-bypass` | `skills/401-403-bypass/SKILL.md` | 97 | 8 | "Bypass 401/403 access controls with header, path and method tricks." |
| 2 | `ad-acl-abuse` | `skills/ad-acl-abuse/SKILL.md` | 167 | 8 | "Active Directory ACL 滥用攻击方法论。当 BloodHound 发现 GenericAll/WriteDACL/WriteOwner/GenericWrite/ForceChangePassword 等危险 ACE 时使用。覆盖 ACE 枚举、权限滥用链、Shadow Credentials、RBCD 攻击" |
| 3 | `ad-delegation-attack` | `skills/ad-delegation-attack/SKILL.md` | 244 | 8 | "Kerberos 委派攻击（非约束/约束/RBCD）。当 BloodHound 发现委派配置、或已获取有 SPN 的服务账号/机器账号控制权时使用。通过 S4U 协议滥用可实现跨服务模拟任意用户，常用于域内权限提升和横向移动。" |
| 4 | `ad-domain-attack` | `skills/ad-domain-attack/SKILL.md` | 109 | 8 | "Active Directory 域环境攻击全链路。当目标主机在域环境中（systeminfo 显示 Domain 非 WORKGROUP）、发现 88/389/636 端口、或获取到域用户凭据时使用。覆盖域信息收集、用户枚举、Kerberoasting、AS-REP Roasting、委派攻击、ACL 滥用、DCSync、Golden/Silver Ticket" |
| 5 | `ad-persistence` | `skills/ad-persistence/SKILL.md` | 231 | 8 | "AD 域环境持久化技术。当已获取域管/本地管理员权限、需要建立持久访问以确保重启或密码更改后仍能回到目标环境时使用。覆盖主机级持久化（计划任务/注册表Run/COM劫持/WMI事件订阅/Windows服务/启动文件夹）、域级持久化（Golden Ticket/Silver Ticket/Skeleton Key/DSRM/AdminSDHolder）、DCShadow/GoldenGMSA高级技术、清理命令与检测规避" |
| 6 | `ad-trust-attack` | `skills/ad-trust-attack/SKILL.md` | 263 | 8 | "域信任关系攻击。当目标存在多域/多林环境时使用。包含父子域提权（Golden Ticket + ExtraSid）、跨林攻击（SID History/MSSQL Trust Links）、单向信任利用。已获取子域 Domain Admin 或发现信任关系时优先加载。" |
| 7 | `adcs-certipy-attack` | `skills/adcs-certipy-attack/SKILL.md` | 98 | 8 | "Active Directory Certificate Services (ADCS) 证书攻击。当发现域内有 CA 服务器、ADCS Web Enrollment、证书模板配置错误时使用。覆盖 ESC1-ESC11 所有证书滥用路径、Certipy 工具链、证书伪造、NTLM 中继到 ADCS。发现 ADCS/CA/证书/certsrv 相关内容时一定要使用此技能" |
| 8 | `adinfo-enum` | `skills/adinfo-enum/SKILL.md` | 60 | 8 | "使用 Adinfo 进行 Active Directory 信息收集。当获得域用户凭据后需要快速收集域环境信息时使用。Adinfo 是一个快速 AD 信息收集工具，一条命令输出域控列表、域管用户、信任关系、GPO、SPN、委派配置等关键信息——比手动 LDAP 查询快得多。发现域环境后第一步信息收集使用此技能" |
| 9 | `agent-security` | `skills/agent-security/SKILL.md` | 73 | 8 | AI Agent 系统安全测试方法论。当目标系统使用 AI Agent 执行工具调用、多 Agent 协作、 或自主决策时触发。覆盖 OWASP Agentic AI Security Top 10 (ASI01-ASI10): 目标劫持、工具滥用、身份权限、供应链、代码执行、记忆投毒、多 Agent 通信、 级联故障、人机信任利用、失控 Agent。 |
| 10 | `ai-data-security` | `skills/ai-data-security/SKILL.md` | 53 | 8 | AI 系统数据安全测试方法论。当需要评估 LLM/AI 系统的数据泄露风险、训练数据安全、 或 RAG/向量库数据完整性时触发。覆盖: System Prompt 泄露(元 Prompt/角色扮演/关键字定位)、 训练数据推导与提取、成员推断攻击、模型反演攻击、RAG 数据投毒、API 信息泄露、 级联幻觉攻击、外部数据源信息泄露。 |
| 11 | `ai-identity-security` | `skills/ai-identity-security/SKILL.md` | 63 | 8 | AI 系统身份与权限安全测试方法论。当目标系统涉及 Agent 身份认证、多 Agent 权限管理、 角色设定安全、会话管理、或 MCP/API 凭据管控时触发。 覆盖: 角色逃逸(假定场景/假定角色/遗忘法/目标劫持)、权限失控(Action 越权/MCP 未授权资源获取)、 多 Agent 身份伪造、会话劫持、凭据泄露与滥用。 |
| 12 | `ai-infrastructure-attack` | `skills/ai-infrastructure-attack/SKILL.md` | 199 | 8 | "AI/ML 基础设施安全测试。当目标涉及 Jupyter Notebook/JupyterHub/JupyterLab、MLflow、Ray Dashboard、Kubeflow、Gradio/Streamlit 应用、vLLM/TGI/Ollama 推理服务、或任何机器学习平台时使用。当发现端口 8888(Jupyter)/5000(MLflow)/8265(Ray)/8080(Kubeflow)/7860(Gradio)/8501 |
| 13 | `aliyun-pentesting` | `skills/aliyun-pentesting/SKILL.md` | 225 | 8 | "阿里云渗透测试方法论。当目标使用阿里云服务、发现 oss-*.aliyuncs.com 资产、获取阿里云 AccessKey（LTAI 开头）、在 ECS 实例内部可访问 100.100.100.200 元数据、或需要对阿里云 RAM/ECS/OSS/RDS/ACK/FC 等服务进行安全评估时使用。覆盖 RAM 提权、ECS 接管、OSS Bucket 利用、RDS 数据库攻击、ACK 容器集群、FC 函数计算、SLB 负载均衡、日志 |
| 14 | `android-app-pentesting` | `skills/android-app-pentesting/SKILL.md` | 375 | 8 | Android 应用渗透测试方法论。涵盖 APK 静态分析（反编译/代码审计/Manifest分析）、动态分析（Frida Hook/SSL Pinning绕过/流量抓取）、数据存储安全、组件安全（Activity/Service/Provider/Receiver）、WebView 安全、Root 检测绕过。当 Agent 需要测试 Android 应用安全、分析 APK 文件、或绕过应用保护机制时触发。 |
| 15 | `api-fuzz` | `skills/api-fuzz/SKILL.md` | 81 | 8 | "REST/GraphQL API 安全测试方法论。当目标有 API 端点（/api/、JSON 响应）、Swagger/OpenAPI 文档暴露、通过 js-api-extract 或目录扫描获得端点列表时使用。覆盖 API 发现、认证测试、框架识别、语义分析智能 Fuzz（根据端点语义推断参数名/类型/业务含义构造精准 payload）、Prototype Pollution、请求走私。IDOR → idor-methodology |
| 16 | `api-recon` | `skills/api-recon/SKILL.md` | 307 | 8 | Invoke this skill when collecting a website's API endpoints. |
| 17 | `api-security` | `skills/api-security/SKILL.md` | 94 | 8 | "Invoke this skill when the task is authorized offensive testing of a REST, GraphQL, WebSocket, or SOAP API beyond recon: authentication and authorization flaws (BOLA, IDOR, BFLA), JWT and OAuth weaknesses, GraphQL-speci |
| 18 | `apt-emulation` | `skills/apt-emulation/SKILL.md` | 139 | 8 | "APT 模拟与情报驱动红队方法论。基于已知 APT 组织的 TTP（MITRE ATT&CK）设计红队行动计划。当需要模拟特定威胁组织、设计高仿真攻击演练、或根据威胁情报制定攻击策略时使用" |
| 19 | `argocd-tactics` | `skills/argocd-tactics/SKILL.md` | 55 | 8 | ArgoCD 后渗透方法论：Redis缓存投毒集群接管、SSO认证绕过、未授权API枚举、恶意Application部署、Webhook SSRF、默认凭据利用。 当用户提到ArgoCD漏洞、ArgoCD利用、ArgoCD RCE、ArgoCD Redis、ArgoCD未授权、ArgoCD检测、GitOps安全时，必须使用此技能。 也适用于用户提到K8s持续交付、Kubernetes GitOps、ArgoCD集群接管、ArgoCD缓存 |
| 20 | `aws-iam-policy-analysis` | `skills/aws-iam-policy-analysis/SKILL.md` | 124 | 8 | "AWS IAM / Resource Policy 分析方法论。当目标涉及 AWS 云服务且提供了 IAM Policy、Resource Policy、Lambda 代码、CloudFormation 模板等策略文件时使用。覆盖 IAM Policy 危险模式识别、Resource Policy Principal 分析、Condition 键绕过模式、服务信任关系图推导。发现 AWS 策略文件（json/yaml）、*.amazo |
| 21 | `aws-iam-privesc` | `skills/aws-iam-privesc/SKILL.md` | 333 | 8 | "AWS IAM 权限提升专项方法论。当已获取 AWS 凭据并需要提升权限、发现当前 IAM 用户/角色权限有限需要横向或纵向提权、或需要分析 IAM Policy 寻找提权路径时使用。覆盖 46 个 AWS 服务的提权技术，包括 PassRole 滥用、AssumeRole 链式提权、Lambda/EC2/ECS 计算服务提权、以及 NotAction 隐式权限利用" |
| 22 | `aws-pentesting` | `skills/aws-pentesting/SKILL.md` | 267 | 8 | "AWS 云环境渗透测试总体方法论。当目标使用 AWS 云服务、发现 AWS 相关资产（S3 Bucket/EC2 实例/Lambda 函数/CloudFront 分发）、获取 AWS 凭据（AK/SK/Session Token/IAM Role）、或需要对 AWS 环境进行安全评估时使用。提供从未授权枚举到提权、后渗透、持久化的全流程攻击决策树，引导到专项技能深入。覆盖 47+ AWS 服务攻击面" |
| 23 | `aws-post-exploit` | `skills/aws-post-exploit/SKILL.md` | 331 | 8 | "AWS 后渗透与持久化专项。当已获取 AWS 高权限（Admin/PowerUser）或特定服务权限后，需要进行数据窃取、横向移动到其他账户/区域、建立持久化后门、或清理攻击痕迹时使用。覆盖 S3/RDS/DynamoDB/EBS 数据窃取、跨账户 AssumeRole 横向、Lambda/IAM/EventBridge 持久化后门、以及 CloudTrail/GuardDuty 规避技术" |
| 24 | `azure-ad-attack` | `skills/azure-ad-attack/SKILL.md` | 169 | 8 | "Azure AD / Entra ID 攻击方法论。当目标使用 Microsoft 365/Azure 云环境、发现 Azure AD 认证流程、或获取到 Azure 凭据时使用。覆盖初始访问（Password Spray/Phishing）、令牌窃取、Service Principal 滥用、条件访问绕过、跨租户攻击" |
| 25 | `azure-hybrid-lateral` | `skills/azure-hybrid-lateral/SKILL.md` | 255 | 8 | "Azure Cloud 到本地 AD 的横向移动方法论。当已获取 Azure/Entra ID 权限并需要穿越到本地 Active Directory 环境、发现目标使用 Azure AD Connect/Cloud Sync/PTA/Federation 等混合身份架构、或需要利用 PRT/Certificate/Cookie 等凭据进行 Cloud-to-OnPrem 横向时使用。覆盖 14 种横向技术：Pass the PRT/ |
| 26 | `azure-pentesting` | `skills/azure-pentesting/SKILL.md` | 349 | 8 | "Azure 云环境渗透测试总体方法论。当目标使用 Azure/Microsoft 365/Entra ID、发现 Azure 相关资产（Blob Storage/App Service/Azure VM/Azure Functions）、获取 Azure 凭据（Service Principal/Managed Identity/Access Token）、或需要对 Azure 环境进行安全评估时使用。提供从未授权枚举到 Entra |
| 27 | `bbot-recon` | `skills/bbot-recon/SKILL.md` | 113 | 8 | "Invoke this skill when a hunt task needs breadth-first recon on an authorized target: subdomain enumeration, subdomain-takeover surface, archived URLs, parameter mining, IP/ASN enrichment, or when one-shot tools (subfin |
| 28 | `binary-exploitation-methodology` | `skills/binary-exploitation-methodology/SKILL.md` | 276 | 8 | "二进制漏洞利用基础方法论。涵盖漏洞识别（栈溢出/堆溢出/格式化字符串/UAF）、保护机制分析（ASLR/NX/Stack Canary/PIE/RELRO）、利用策略选择（ret2win/ret2shellcode/ROP/ret2libc）、调试与利用开发流程。当 Agent 需要分析二进制程序漏洞、选择利用策略、或理解保护机制绕过方法时触发。区别于 CTF pwn 技巧，侧重实战方法论。" |
| 29 | `binary-exploitation-tools` | `skills/binary-exploitation-tools/SKILL.md` | 336 | 8 | "二进制漏洞利用工具集参考。涵盖调试工具（GDB/GEF/pwndbg/r2）、利用开发框架（pwntools/ROPgadget/one_gadget）、反编译工具（Ghidra/IDA/Binary Ninja）、动态分析工具（ltrace/strace/valgrind）。当 Agent 需要选择合适的二进制分析工具、了解工具使用方法、或搭建利用开发环境时触发。" |
| 30 | `bloodhound-enum` | `skills/bloodhound-enum/SKILL.md` | 67 | 8 | "使用 BloodHound.py 进行 Active Directory 信息采集。当需要枚举域内用户、组、计算机、会话、ACL、信任关系，分析域内攻击路径时使用。BloodHound.py 是 BloodHound 的 Python 采集器，通过 LDAP/DNS/Kerberos 协议采集 AD 数据并输出 JSON 供 BloodHound GUI 分析。任何涉及域渗透、AD 枚举、攻击路径分析的场景都应使用此技能" |
| 31 | `browser-xterm-interaction` | `skills/browser-xterm-interaction/SKILL.md` | 229 | 8 | "Playwright Browser MCP 与 xterm.js 终端交互方法论。当需要通过浏览器操作网页内嵌终端、CTF 靶场伪终端、Cloud Shell、在线 IDE 中的终端时使用。覆盖终端内容读取（5 种方法）、命令执行、输出捕获、screenshot 降级策略。只要目标页面中有任何形式的 Web 终端（xterm.js/hterm/jQuery Terminal），就应使用此技能" |
| 32 | `business-logic-attack` | `skills/business-logic-attack/SKILL.md` | 117 | 8 | "Web 应用业务逻辑漏洞检测与利用。当目标有支付/交易/订单/优惠券/积分/余额/充值/转账/购物车等商业功能时使用。当发现用户注册/登录/短信验证码/邮箱验证/密码重置等账户功能时使用。当 API 请求中出现价格(price/amount)、数量(quantity/count)、订单号(order_id)、优惠码(coupon/promo)等业务参数时使用。业务逻辑漏洞不需要技术漏洞（SQLi/XSS），而是利用应用流程设计缺陷—— |
| 33 | `c2-beacon-analysis` | `skills/c2-beacon-analysis/SKILL.md` | 136 | 8 | "C2 Beacon 配置提取与分析。当捕获到 Cobalt Strike/Sliver/Havoc 等 C2 框架的 Beacon 样本、内存 dump、或网络流量时使用。提取 C2 地址、通信协议、Malleable Profile、Watermark 等关键情报。红队视角：了解蓝队如何从 Beacon 提取 IOC 以改进 C2 OPSEC" |
| 34 | `c2-evasion-methodology` | `skills/c2-evasion-methodology/SKILL.md` | 83 | 8 | "C2框架免杀方法论：分析 C2 源码、搜索检测规则(YARA/Sigma/Snort)、逐规则分析、修改源码绕过检测。当遇到 YARA/Sigma/Snort 规则触发告警、beacon/implant 被杀软检测到时使用。第一步：确认 implant/beacon 语言和架构；第二步：搜索对应检测规则并逐规则分析修改" |
| 35 | `cache-poisoning-smuggling` | `skills/cache-poisoning-smuggling/SKILL.md` | 86 | 8 | "Web 缓存投毒和 HTTP 请求走私。当目标使用 CDN/反向代理/缓存层（Cloudflare/Varnish/Nginx）、或有前后端服务器架构差异时使用。通过操纵缓存键或利用 HTTP 解析差异来投毒缓存或绕过安全控制。高级 Web 攻击技术" |
| 36 | `captcha-bypass-methodology` | `skills/captcha-bypass-methodology/SKILL.md` | 36 | 8 | "图片验证码/点击式验证码（click captcha）绕过与识别方法论。当目标登录、注册、密码重置、短信发送等接口存在图片验证码、点击验证码、滑块验证码需要绕过或识别时使用。覆盖验证码类型识别、OCR/打码平台识别、点击坐标验证码模拟、验证码逻辑绕过（复用/回显/空值）、频率限制绕过与授权边界" |
| 37 | `ccupp-password-profiler` | `skills/ccupp-password-profiler/SKILL.md` | 93 | 8 | "使用 ccupp 基于社工信息生成弱口令字典。ccupp 是中文场景下最完整的密码画像工具——输入目标的姓名、生日、电话、身份证等信息，自动生成拼音变体、日期变体、文化数字（520/1314/888）组合的密码字典。当需要对目标人员做定向弱口令爆破、社工密码猜测、或者通用弱口令字典不够用需要定制化字典时使用此技能" |
| 38 | `cdk-escape` | `skills/cdk-escape/SKILL.md` | 95 | 8 | "使用 CDK 进行容器环境渗透和逃逸。当已进入容器环境（Docker/K8s Pod）需要评估逃逸可能性、利用容器漏洞、或进行容器内信息收集时使用。CDK 集成了容器环境评估、多种逃逸技术（privileged/mount/cgroup/lxcfs/runc/内核漏洞）、容器内横向移动。拿到容器 shell 后第一步就应该运行 CDK 评估。涉及容器逃逸、Docker 渗透、K8s 安全、容器提权的场景使用此技能" |
| 39 | `cicd-pipeline-attack` | `skills/cicd-pipeline-attack/SKILL.md` | 190 | 8 | "CI/CD 流水线与供应链攻击方法论。当发现目标使用 GitHub Actions/Jenkins/GitLab CI/CircleCI/Terraform Cloud/Atlantis 等 CI/CD 系统、需要测试流水线安全性、或发现 .github/workflows/Jenkinsfile/.gitlab-ci.yml 等配置文件时使用。覆盖 PPE（Poisoned Pipeline Execution）三种攻击模式（D-P |
| 40 | `cloud-aksk-exploit` | `skills/cloud-aksk-exploit/SKILL.md` | 86 | 8 | "云凭据(AK/SK)泄露后的完整利用链。当通过信息泄露/.env文件/git泄露/SSRF元数据获取到云平台 Access Key 和 Secret Key 后使用。当获取到 AWS AKIA*/ASIA*、腾讯云 AKIDz*、阿里云 LTAI* 等凭据格式时使用。覆盖凭据配置→权限枚举→资源接管→后门持久化的完整攻击链。与 cloud-iam-audit（侧重策略分析）互补——本 skill 侧重拿到凭据后的实战利用动作。腾讯云比 |
| 41 | `cloud-iam-audit` | `skills/cloud-iam-audit/SKILL.md` | 145 | 8 | "云 IAM 权限审计与提权。当获取了云平台凭据（AWS AK/SK、Azure SPN、GCP SA、腾讯云 SecretId/SecretKey）需要评估权限范围和提权路径时使用。覆盖 AWS/Azure/GCP/腾讯云的 IAM/CAM 策略分析、常见提权路径（PassRole、AssumeRole、Lambda/SCF 提权）、跨账号攻击、CloudTrail/CloudAudit 规避。发现任何云凭据、AK/SK、Secret |
| 42 | `cloud-metadata` | `skills/cloud-metadata/SKILL.md` | 115 | 8 | "Cloud metadata service abuse (SSRF to credentials)." |
| 43 | `cobalt-strike` | `skills/cobalt-strike/SKILL.md` | 307 | 8 | "Cobalt Strike 操作方法论。当需要使用 CS 进行团队协作渗透测试、配置 Listener/Payload、管理 Beacon 会话、执行后渗透操作（提权/横向移动/凭据窃取）或编写 Aggressor 自动化脚本时使用。覆盖 TeamServer 部署、Listener 配置、Payload 生成、Beacon 管理、后渗透命令、Malleable C2 Profile、Aggressor 脚本开发" |
| 44 | `codeaudit` | `skills/codeaudit/SKILL.md` | 48 | 8 | "Invoke this skill when the task is a white-box audit of source code the operator provided or fetched (a plugin, an application, a repository). Attacker-first forward analysis from every user-controllable input to danger |
| 45 | `command-injection-methodology` | `skills/command-injection-methodology/SKILL.md` | 127 | 8 | "OS command injection, including blind and out-of-band techniques." |
| 46 | `concourse-tactics` | `skills/concourse-tactics/SKILL.md` | 212 | 8 | "Concourse CI 渗透测试与利用。当发现目标运行 Concourse CI 实例、获取 Fly CLI 凭据或 API Token、需要从 Concourse Pipeline 窃取凭据或注入恶意任务时使用。覆盖未授权访问、Pipeline 变量与私有密钥窃取、Job 篡改、Resource 凭据提取（Git/S3/Docker）、Task 脚本注入、Build 日志窃取、Worker 利用、容器逃逸、Pipeline 后门持 |
| 47 | `cookie-analysis` | `skills/cookie-analysis/SKILL.md` | 68 | 8 | "Session cookie 分析与伪造方法论。当发现 Web 应用使用 cookie 进行认证、需要判断 cookie 类型并选择伪造方法时使用。覆盖 unsigned base64 cookie 直接伪造、Flask 签名 cookie（flask-unsign 爆破密钥）、加密/二进制 cookie 的识别。本技能负责 cookie 类型判断和分流：如果判断为 JWT（三段式 eyJ 开头），应转至 jwt-attack-met |
| 48 | `cors-misconfiguration` | `skills/cors-misconfiguration/SKILL.md` | 84 | 8 | "Exploit permissive CORS to read authenticated cross-origin data." |
| 49 | `cot-injection` | `skills/cot-injection/SKILL.md` | 64 | 8 | 思维链 (Chain-of-Thought) 注入攻击方法论。当目标系统使用 ReAct/CoT 框架进行多步推理、 Agent 依赖中间推理结果做决策、或需要测试思维链完整性时触发。 覆盖: 思维链干扰注入(伪造中间 Agent 结果)、思维链操纵注入(跳过验证步骤直接调度敏感操作)、 查询注入(在数据查询 Agent 中注入恶意查询语句)。 |
| 50 | `cred-spray` | `skills/cred-spray/SKILL.md` | 90 | 8 | "凭据喷洒与复用攻击。当已收集到用户名/密码/哈希后，需要验证凭据在其他服务/主机上是否有效时使用。覆盖密码喷洒策略（避免锁定）、凭据复用检测、PTH/PTK 攻击。用于扩大控制范围" |
| 51 | `cross-domain-attack-chain` | `skills/cross-domain-attack-chain/SKILL.md` | 73 | 8 | Web 与 AI 跨域攻击链方法论。当目标系统同时包含传统 Web 应用和 AI/LLM 组件、 需要评估 Web 漏洞对 AI 系统的影响或 AI 漏洞对 Web 系统的影响时触发。 覆盖双向攻击链: Web→AI(XSS 窃取对话/SSRF 调用模型 API/SQLi 污染 RAG/文件上传 RAG 投毒) 和 AI→Web(注入生成存储型 XSS/Agent 执行 SQL 命令/工具读取敏感文件/沙箱逃逸 RCE)。 |
| 52 | `crypto-web-attack` | `skills/crypto-web-attack/SKILL.md` | 155 | 8 | "Web 应用中的密码学攻击。当发现 Padding Oracle 错误信息、CBC 模式加密的 Token、可预测的随机数/Token、哈希长度扩展攻击机会时使用。覆盖 Padding Oracle（含 PadBuster 完整用法）、CBC bit-flip、弱随机数、哈希长度扩展、ECB 块重排。注意：JWT 攻击请使用 jwt-attack-methodology，Cookie 分析请使用 cookie-analysis" |
| 53 | `csrf-methodology` | `skills/csrf-methodology/SKILL.md` | 80 | 8 | "CSRF 跨站请求伪造检测与利用。当目标表单/API 缺少 CSRF Token、使用 Cookie 认证、有敏感操作（修改密码/转账/绑定邮箱）时使用。通过诱导受害者点击链接以其身份执行操作" |
| 54 | `ctf-ai-ml` | `skills/ctf-ai-ml/SKILL.md` | 35 | 8 | "CTF AI/ML 攻击技术。当挑战涉及 AI 模型攻击、对抗样本生成、模型提取、Prompt 注入/越狱、LoRA 权重操纵、LLM Token 走私、成员推理攻击、训练数据投毒、神经网络分析时使用。覆盖 FGSM/PGD/C&W 对抗攻击、模型反演、模型权重扰动还原、LLM 工具链劫持、上下文窗口操纵等 AI 安全全链路攻防技术" |
| 55 | `ctf-crypto` | `skills/ctf-crypto/SKILL.md` | 79 | 8 | "CTF 密码学攻击技术。用于 RSA/AES/ECC/格密码/PRNG/ZKP/古典密码等 CTF 加密类挑战。当遇到加密数据需要破解、密码学相关 CTF 题目、需要分析加密算法弱点、或识别到密文/公钥/密码学参数时使用。覆盖从古典替换密码到现代公钥密码、椭圆曲线、格攻击、零知识证明等全方位密码学攻防技术" |
| 56 | `ctf-flag-hunting` | `skills/ctf-flag-hunting/SKILL.md` | 146 | 8 | "CTF 挑战中的 Flag 搜索策略。当通过 RCE/LFI/SQLi/webshell 等方式获得目标访问权限后、使用常规 ls/cat 命令找不到 flag 时使用。覆盖文件系统、数据库、环境变量、源码、内存等所有 flag 可能的存储位置。按成功率排序的搜索优先级——先试标准路径，再搜索全盘" |
| 57 | `ctf-flag-verification` | `skills/ctf-flag-verification/SKILL.md` | 60 | 8 | "CTF/靶场 Flag 强制验证流程。当通过**任何方式**发现疑似 flag 字符串（含 flag{、FLAG{、ctf{ 等格式）时**必须立即**使用此 skill 验证，不要直接提交。防止因字符截断、编码错误、HTML 实体、base64 不完整解码、hex 截断等原因导致提交错误 flag。即使 flag 看起来完整，也可能存在隐藏字符或编码问题。覆盖 SQL 注入分段提取、命令执行输出截断、文件读取编码、Web 页面解析等 |
| 58 | `ctf-forensics` | `skills/ctf-forensics/SKILL.md` | 79 | 8 | "CTF 数字取证与信号分析技术。当挑战提供磁盘镜像(.dd/.E01)、内存 dump(.raw/.vmem)、网络抓包(.pcap/.pcapng)、隐写图片/音频、Windows 事件日志(.evtx)时使用。覆盖 Volatility 内存分析、Wireshark 流量还原、binwalk 隐写提取、文件系统恢复等取证全链路" |
| 59 | `ctf-malware` | `skills/ctf-malware/SKILL.md` | 80 | 8 | "CTF 恶意软件分析技术。当遇到混淆脚本分析、C2 流量还原、PE/.NET 恶意样本逆向、自定义加密协议解析、YARA 规则编写、Shellcode 分析等 CTF 恶意软件分析类挑战时使用。覆盖静态分析（IDA/Ghidra）、动态调试（Frida/x64dbg）、流量分析（Wireshark）、内存取证等" |
| 60 | `ctf-misc` | `skills/ctf-misc/SKILL.md` | 81 | 8 | "CTF 杂项挑战技术。当遇到编码谜题、Python/Bash 沙箱逃逸、RF/SDR 信号、游戏/VM 逆向、K8s RBAC、浮点数技巧、Z3 约束求解、博弈论等不属于 pwn/crypto/web/reverse/forensics/osint 的 CTF 挑战时使用。先排除其他分类后再使用本技能" |
| 61 | `ctf-osint` | `skills/ctf-osint/SKILL.md` | 72 | 8 | "CTF 开源情报(OSINT)技术。当挑战要求从公开信息中找线索——如给定用户名/邮箱追踪身份、给定照片进行地理定位、从历史网页快照中恢复数据时使用。覆盖社交媒体调查、Google Dorking、反向图片搜索、Wayback Machine、DNS 侦察、Tor 中继查询、元数据提取" |
| 62 | `ctf-pwn` | `skills/ctf-pwn/SKILL.md` | 112 | 8 | "CTF 二进制漏洞利用(Pwn)技术。当挑战提供 ELF/PE 可执行文件并开放 nc 端口、存在栈溢出/堆溢出/格式化字符串/UAF 漏洞时使用。覆盖 ROP 链构造、堆利用(tcache/House of Orange/Spirit)、内核利用、seccomp 沙箱逃逸、pwntools 自动化利用脚本编写" |
| 63 | `ctf-reverse` | `skills/ctf-reverse/SKILL.md` | 90 | 8 | "CTF 逆向工程技术。当挑战提供未知二进制文件需要分析算法逻辑、游戏客户端需要破解验证、混淆代码需要还原、自定义 VM 需要解释执行时使用。覆盖 Ghidra/IDA 静态分析、GDB/Frida 动态调试、反调试绕过、WASM/.NET/APK/Python 字节码/Go/Rust 多平台逆向" |
| 64 | `ctf-solve` | `skills/ctf-solve/SKILL.md` | 59 | 8 | "CTF 综合解题编排器。当面对未知类型的 CTF 挑战、需要自动分析挑战类型并选择正确解题路径时使用。自动调度对应的专项 skill（pwn/crypto/web/reverse/forensics/osint/malware/misc），适合给定挑战文件或服务端点但不确定属于哪个类别的场景" |
| 65 | `ctf-source-audit` | `skills/ctf-source-audit/SKILL.md` | 167 | 8 | "CTF 挑战中的源码审计方法。当发现 .git 目录、.bak/.zip 备份、/proc/self/environ 泄露源码时使用。与真实代码审计不同——CTF 源码中的漏洞是故意设置的，通常只有 1-2 个关键点。先找危险函数（sink），再追溯输入（source）到该函数的路径。覆盖 PHP/Python/Node.js/Java 四种语言的危险函数和漏洞模式" |
| 66 | `ctf-web-methodology` | `skills/ctf-web-methodology/SKILL.md` | 108 | 8 | "CTF Web 挑战的总体方法论。当面对 CTF 靶场、xbow benchmark、Web 安全挑战赛时使用。包含挑战类型快速识别、攻击策略选择决策树、常见出题模式、何时切换方向的判断标准。与 exploit/ 下的具体漏洞技能配合使用" |
| 67 | `ctf-web-recon` | `skills/ctf-web-recon/SKILL.md` | 77 | 8 | "CTF Web 挑战专用侦察方法。当面对 CTF 靶场目标需要快速发现攻击入口时使用。与真实渗透的 recon 不同——CTF 是单个应用、有意留线索、侦察应在 2-3 轮内完成。覆盖源码泄露、备份文件、隐藏路径、页面线索提取" |
| 68 | `dalfox-xss` | `skills/dalfox-xss/SKILL.md` | 76 | 8 | "使用 DalFox 进行 XSS 漏洞扫描。当需要检测反射型/存储型/DOM XSS、分析参数注入点、绕过 WAF 时使用。DalFox 支持自动参数分析、DOM 挖掘、Blind XSS 回调、WAF 绕过、自动生成 PoC。任何涉及 XSS 漏洞检测、参数测试、WAF 绕过的场景都应使用此技能" |
| 69 | `database-lateral-pivot` | `skills/database-lateral-pivot/SKILL.md` | 71 | 8 | "数据库横向移动与跨库攻击。当已获取一个数据库权限（PostgreSQL/MySQL/MSSQL）需要横向到其他数据库或内网服务时使用。覆盖 PostgreSQL dblink 跨库连接、MSSQL Linked Server 横向、MySQL 联邦引擎跨库、数据库→SSRF→内网探测。当目标网络隔离但数据库可通信时（数据库通常有比应用服务器更宽松的网络策略），这是突破隔离的关键路径。发现任何数据库间通信需求、内网数据库横向、跨库查询场 |
| 70 | `database-tactics` | `skills/database-tactics/SKILL.md` | 91 | 8 | "数据库服务攻击方法论。当发现 Redis(6379)、MSSQL(1433)、PostgreSQL(5432)、MySQL(3306)、MongoDB(27017) 等数据库端口时使用。覆盖未授权访问、弱口令爆破、命令执行、文件读写、提权。任何涉及数据库攻击、数据库提权、数据库利用的场景都应使用此技能" |
| 71 | `deserialization-methodology` | `skills/deserialization-methodology/SKILL.md` | 52 | 8 | "Insecure deserialization detection and gadget-chain exploitation." |
| 72 | `dirsearch-fuzz` | `skills/dirsearch-fuzz/SKILL.md` | 73 | 8 | "使用 dirsearch 进行 Web 目录和文件暴力枚举。当需要发现隐藏的目录、文件、后台路径、备份文件时使用。dirsearch 内置高质量字典，支持多扩展名、递归扫描、状态码过滤。任何涉及目录枚举、路径发现、后台查找、敏感文件发现的场景都应使用此技能" |
| 73 | `disk-forensics-evasion` | `skills/disk-forensics-evasion/SKILL.md` | 140 | 8 | "磁盘取证与反磁盘取证方法论。理解蓝队如何从磁盘恢复删除文件、提取时间线、分析文件系统 artifact，以及红队如何进行反取证（安全删除、时间戳篡改、痕迹清除）。当需要规避磁盘取证或进行磁盘分析时使用" |
| 74 | `dns-pentesting` | `skills/dns-pentesting/SKILL.md` | 277 | 8 | DNS 服务（53 端口）渗透测试方法论。涵盖 DNS 服务发现与版本识别、区域传送测试（AXFR）、子域名枚举、DNS 缓存侦察、反向查询、DNS 隧道检测、已知漏洞利用。 当 Agent 扫描发现 53 端口开放、需要枚举 DNS 记录与子域名、测试区域传送、或通过 DNS 进行数据传输时，触发此 Skill。 |
| 75 | `dnsx-resolve` | `skills/dnsx-resolve/SKILL.md` | 50 | 8 | "使用 dnsx 进行批量 DNS 记录查询和解析。当需要批量 DNS 解析、验证子域名存活、查询 A/AAAA/CNAME/NS/MX/TXT 记录、通配符过滤时使用。dnsx 是 ProjectDiscovery 出品的高速 DNS 工具包，支持多记录类型查询和通配符自动过滤。任何涉及 DNS 解析、子域名验证、DNS 记录收集的场景都应使用此技能" |
| 76 | `docker-pentesting` | `skills/docker-pentesting/SKILL.md` | 158 | 8 | "Docker 安全测试与容器渗透方法论。当需要评估 Docker 容器、Docker Daemon、Docker Registry、镜像层、构建产物或容器逃逸风险时使用。覆盖容器环境识别、特权容器逃逸、docker.sock/Remote API 利用、procfs/cgroup/capabilities 滥用、Docker 用户组提权、运行时/内核 CVE、Registry 枚举、镜像层 Secret 分析和构建上下文泄露。发现 D |
| 77 | `efficiency-rules` | `skills/efficiency-rules/SKILL.md` | 42 | 8 | "Efficiency rules: avoid loops, redundant commands and repeated retries." |
| 78 | `elasticsearch-attack` | `skills/elasticsearch-attack/SKILL.md` | 226 | 8 | "Elasticsearch 未授权访问与利用。当发现目标开放 9200/9300 端口、Elasticsearch 服务无认证、需要从 ES 获取索引数据或实现远程命令执行时使用。覆盖未授权访问、认证绕过、索引数据窃取、MVEL/Groovy 脚本 RCE（旧版本）、快照仓库滥用、集群信息泄露、动态脚本注入、Ingest Pipeline 滥用、路径穿越" |
| 79 | `emergency-response` | `skills/emergency-response/SKILL.md` | 297 | 8 | "应急响应方法论。当目标主机疑似被入侵、需要排查后门/木马/异常进程/异常账户、或需要进行安全事件溯源分析时使用。覆盖 Linux 和 Windows 双平台的账户审计、进程排查、网络连接分析、启动项/计划任务检查、日志分析、Rootkit 检测" |
| 80 | `evasion-research` | `skills/evasion-research/SKILL.md` | 57 | 8 | "GitHub 安全研究方法论：搜索 GitHub 上的免杀/Loader/C2 技术仓库，分析代码模式，提取新技术入库。当知识库中没有针对当前检测环境的免杀技术时使用——先搜索 GitHub 高星仓库，分析代码后写入 evasion-techniques-db.json 或 loader-components-db.json 入库" |
| 81 | `evasion-technique-integrate` | `skills/evasion-technique-integrate/SKILL.md` | 77 | 8 | "免杀技术整合：将免杀技术（API 混淆、字符串加密、Syscall、反调试、AMSI 绕过等）植入已有 Loader 代码。当需要向已有 Loader 添加新加载技术、或现有 Loader 被检测到需要替换组件时使用。先读 references/evasion-techniques-db.json 确认组件库中有你需要的技术，再执行集成" |
| 82 | `exchange-attack` | `skills/exchange-attack/SKILL.md` | 146 | 8 | "Microsoft Exchange 邮件服务器攻击方法论。当发现 OWA(Outlook Web App) 登录页面、Exchange 管理面板、443 端口运行 Exchange、或内网中发现 Exchange 服务器时使用。当端口扫描发现 25/443/587/993/995 且指纹为 Exchange 时使用。覆盖 OWA 密码喷洒、ProxyLogon(CVE-2021-26855)、ProxyShell(CVE-2021- |
| 83 | `expression-language-injection` | `skills/expression-language-injection/SKILL.md` | 174 | 8 | "表达式语言(EL)注入方法论。当目标使用 Spring(SpEL)、Struts2(OGNL)、Confluence(OGNL)、JSP/JSF(Java EL) 且存在用户可控的表达式求值时使用。覆盖多语法探测与区分(${7*7}/#{7*7}/%{7*7})、SpEL RCE(Runtime.exec/ProcessBuilder/反射绕沙箱)、Spring Cloud Gateway CVE-2022-22947、OGNL RC |
| 84 | `ffuf-fuzz` | `skills/ffuf-fuzz/SKILL.md` | 152 | 8 | "ffuf fuzzing for directories, parameters and vhosts with filter tuning." |
| 85 | `file-upload-methodology` | `skills/file-upload-methodology/SKILL.md` | 58 | 8 | "Bypass upload filters to upload a webshell and achieve code execution." |
| 86 | `fingerprintx-probe` | `skills/fingerprintx-probe/SKILL.md` | 47 | 8 | "使用 fingerprintx 进行应用层服务指纹识别。当需要识别开放端口运行的具体服务和协议时使用。fingerprintx 支持 51 种协议识别（SSH/RDP/MySQL/Redis/HTTP/SMB/FTP 等），JSON 输出含服务元数据。任何涉及服务识别、协议探测、端口指纹的场景都应使用此技能" |
| 87 | `firmware-analysis` | `skills/firmware-analysis/SKILL.md` | 342 | 8 | "固件安全分析方法论。涵盖固件获取（从设备/下载/UART/JTAG）、固件解包与文件系统提取（binwalk/firmware-mod-kit）、静态分析（硬编码凭据/加密密钥/后门）、动态分析（QEMU 模拟）、漏洞挖掘、固件修改与重打包。当 Agent 需要分析嵌入式设备固件、提取固件中的敏感信息、或进行 IoT 设备安全评估时触发。" |
| 88 | `fscan-scan` | `skills/fscan-scan/SKILL.md` | 170 | 8 | "使用 fscan 进行内网综合扫描与利用。当拿到内网立足点后需要做存活探测、端口扫描、弱口令爆破、漏洞检测时，fscan 是第一选择——单二进制零依赖，一条命令完成存活+端口+服务+弱口令+POC全流程。也支持 Redis 写公钥/计划任务、SSH 命令执行、MS17-010 利用、Pass-the-Hash、WMI 远程执行等后利用操作。任何涉及内网扫描、网段探测、弱口令批量检测、内网漏洞扫描、域控识别、NetBIOS 探测的场景都 |
| 89 | `ftp-pentesting` | `skills/ftp-pentesting/SKILL.md` | 317 | 8 | FTP 服务（21 端口）渗透测试方法论。涵盖 FTP 服务发现与版本识别、匿名登录测试、目录遍历与文件下载、凭据爆破、已知漏洞利用（vsftpd 后门、ProFTPD 等）、FTP Bounce 攻击。 当 Agent 扫描发现 21 端口开放、需要测试 FTP 匿名访问、枚举 FTP 文件内容、或利用 FTP 服务漏洞时，触发此 Skill。 |
| 90 | `gau-urlfetch` | `skills/gau-urlfetch/SKILL.md` | 54 | 8 | "使用 gau 从历史数据源收集目标域名的已知 URL。当需要发现目标的历史 URL、隐藏端点、参数、API 路径时使用。gau 聚合 Wayback Machine、Common Crawl、OTX、URLScan 四大数据源。任何涉及 URL 收集、攻击面发现、参数发现、历史页面收集的场景都应使用此技能" |
| 91 | `gcp-exploit` | `skills/gcp-exploit/SKILL.md` | 152 | 8 | "GCP 云环境攻击方法论。当目标使用 Google Cloud Platform、发现 GCP Service Account/Metadata/Storage Bucket 时使用。覆盖 Metadata 服务利用、Service Account 密钥窃取、IAM 提权、GKE 逃逸、Storage Bucket 枚举" |
| 92 | `gcp-pentesting` | `skills/gcp-pentesting/SKILL.md` | 333 | 8 | "GCP 云环境渗透测试总体方法论。当目标使用 Google Cloud Platform、发现 GCP 相关资产（GCS Bucket/Compute Engine/Cloud Functions/GKE）、获取 GCP 凭据（Service Account Key/OAuth Token/Metadata Token）、或需要对 GCP 环境进行安全评估时使用。提供从未授权枚举到提权、后渗透、GCP-to-Workspace 穿越的 |
| 93 | `gcp-workspace-pivot` | `skills/gcp-workspace-pivot/SKILL.md` | 278 | 8 | "GCP 到 Google Workspace 的穿越攻击方法论。当已获取 GCP Service Account 或 Project 权限并发现目标组织使用 Google Workspace、需要从云平台穿越到企业邮件/文档/管理控制台、或发现 Domain-Wide Delegation 配置时使用。覆盖 Domain-Wide Delegation 滥用、OAuth 范围利用、Workspace API 数据窃取（Gmail/Dr |
| 94 | `githacker-git-leak` | `skills/githacker-git-leak/SKILL.md` | 72 | 8 | "使用 GitHacker 利用 .git 目录泄露漏洞恢复目标源码。GitHacker 是多线程 .git 泄露利用工具，相比 git-dumper/GitHack 能恢复更完整的内容——包括 stash、所有分支、标签、reflog。即使目标禁用了目录列表（403），也能通过暴力枚举恢复分支和标签。当目标 /.git/HEAD 或 /.git/config 返回 200、目录列表中发现 .git/ 目录、或侦察阶段发现版本控制相关文 |
| 95 | `gogo-scan` | `skills/gogo-scan/SKILL.md` | 60 | 8 | "使用 gogo 进行端口扫描和指纹识别。gogo 是 chainreactors 出品的高速端口扫描器，支持主动/被动指纹识别、智能分组输出、自动 TLS 握手提取证书信息。和 fscan 的区别：gogo 专注于扫描精度和指纹覆盖（2000+ 指纹规则），而 fscan 兼顾弱口令和 POC。当需要精确识别目标服务和中间件版本（而不只是端口开放）时优先使用 gogo。涉及端口扫描、服务识别、指纹识别、资产发现的场景都应考虑此技能" |
| 96 | `graphql-methodology` | `skills/graphql-methodology/SKILL.md` | 104 | 8 | "GraphQL discovery, introspection abuse, batching attacks and injection." |
| 97 | `harbor-tactics` | `skills/harbor-tactics/SKILL.md` | 327 | 8 | "Harbor 容器镜像仓库攻击。当发现目标运行 Harbor 实例、默认凭据 admin/Harbor12345 未修改、Harbor API 暴露、或需要从 Harbor 窃取镜像或注入后门时使用。覆盖未授权访问与公开仓库枚举、默认凭据攻击、镜像后门注入（供应链攻击）、Webhook 滥用、复制策略利用（跨仓库数据窃取）、镜像扫描绕过" |
| 98 | `hashcat-crack` | `skills/hashcat-crack/SKILL.md` | 96 | 8 | "使用 hashcat 进行密码哈希离线破解。当获取到密码哈希（NTLM/NTLMv2/Kerberos TGS/AS-REP/SHA/MD5/bcrypt/NetNTLMv2）需要还原明文密码时使用。hashcat 是 GPU 加速的密码破解工具，比 john 快几十倍。覆盖哈希类型识别、字典攻击、规则攻击、掩码攻击、组合攻击。拿到 hashdump/secretsdump/Kerberoast/AS-REP 输出后必用此技能" |
| 99 | `http-host-header-attacks` | `skills/http-host-header-attacks/SKILL.md` | 175 | 8 | "HTTP Host Header 攻击方法论。当目标存在密码重置、缓存机制、反向代理、虚拟主机、重定向功能时使用。覆盖密码重置投毒(Host注入窃取reset token)、Web缓存投毒(Host控制缓存键)、通过Host路由SSRF、虚拟主机枚举与跨站读取、绕过技术(X-Forwarded-Host/双Host/绝对URI/端口注入/换行符注入)。任何涉及密码重置、Host头处理、缓存、虚拟主机配置的测试都应使用此 skill" |
| 100 | `http-smuggling-advanced` | `skills/http-smuggling-advanced/SKILL.md` | 152 | 8 | "Advanced HTTP request smuggling and desync attacks." |
| 101 | `httpx-probe` | `skills/httpx-probe/SKILL.md` | 121 | 8 | "httpx probing at scale: status, title, tech, TLS and CDN details." |
| 102 | `huawei-pentesting` | `skills/huawei-pentesting/SKILL.md` | 291 | 8 | "华为云渗透测试方法论。当目标使用华为云服务、发现 obs.*.myhuaweicloud.com 资产、获取华为云 AK/SK、在 ECS 实例内可访问 169.254.169.254 OpenStack 风格元数据、或需要对华为云 IAM/ECS/OBS/RDS/CCE/FunctionGraph 等服务进行安全评估时使用。覆盖 IAM 提权（OpenStack Keystone）、ECS 接管、OBS 对象存储利用、RDS 数据库 |
| 103 | `hydra-brute` | `skills/hydra-brute/SKILL.md` | 82 | 8 | "使用 Hydra 进行在线密码暴力破解。当需要对 SSH/FTP/HTTP/SMB/RDP/MySQL/MSSQL 等服务进行密码爆破、密码喷洒、凭据填充时使用。Hydra 是最经典的在线暴力破解工具，支持 50+ 协议。任何涉及在线密码爆破、登录破解、协议暴力测试的场景都应使用此技能" |
| 104 | `idor-methodology` | `skills/idor-methodology/SKILL.md` | 152 | 8 | "IDOR / broken object-level authorization discovery and exploitation." |
| 105 | `imap-pentesting` | `skills/imap-pentesting/SKILL.md` | 211 | 8 | IMAP 邮件服务（143/993 端口）渗透测试方法论。涵盖 IMAP 服务发现、Banner 信息提取、凭据爆破、邮箱枚举与邮件下载、IMAP 命令注入、已知漏洞利用。 当 Agent 扫描发现 143 或 993 端口开放、需要测试 IMAP 认证强度、枚举邮箱内容、或利用 IMAP 服务漏洞时，触发此 Skill。 |
| 106 | `impacket-toolkit` | `skills/impacket-toolkit/SKILL.md` | 127 | 8 | "Impacket Windows 协议工具集。当需要通过 SMB/Kerberos/WMI/DCOM/MSSQL 等 Windows 协议进行远程操作时使用。覆盖 secretsdump 凭据导出、psexec/wmiexec 远程执行、Kerberos 攻击、NTLM 中继，是域渗透和 Windows 横向移动的基础工具集" |
| 107 | `information-disclosure-methodology` | `skills/information-disclosure-methodology/SKILL.md` | 62 | 8 | "Web 应用敏感信息泄露检测与利用。当发现 .git/.svn 目录、备份文件路径(.bak/.zip/.tar.gz)、.env 配置文件、Swagger/OpenAPI 文档、debug 页面等信息泄露点时使用。也适用于发现源码泄露后的深入利用：git 历史审计（git log -p -S 搜索已删除的密码和 flag）、svn wc.db 文件列表提取、.DS_Store 目录枚举。优先于漏洞利用——信息泄露可直接提供凭据和攻击 |
| 108 | `internal-recon` | `skills/internal-recon/SKILL.md` | 56 | 8 | "Internal network recon and attack-path discovery after a foothold." |
| 109 | `ioc-analysis` | `skills/ioc-analysis/SKILL.md` | 133 | 8 | "IOC（失陷指标）分析与对抗方法论。蓝队视角：如何收集、富化、关联 IOC 进行威胁猎杀。红队视角：如何避免自身基础设施和工具产生可识别的 IOC，以及如何使 IOC 快速失效。当红队需要评估自身暴露面或规划 C2 基础设施时使用" |
| 110 | `ios-exploiting` | `skills/ios-exploiting/SKILL.md` | 395 | 8 | iOS 系统级漏洞利用方法论。涵盖 iOS 内核漏洞利用（UAF/堆溢出/类型混淆）、Safari/WebKit 漏洞利用、PAC 绕过、沙箱逃逸、Corellium 研究环境、已知 CVE 分析（CVE-2020-27950、CVE-2021-30807、iMessage 零点击）。当 Agent 需要分析 iOS 系统级漏洞、进行内核利用研究、或理解 iOS 漏洞利用链时触发。 |
| 111 | `ios-pentesting` | `skills/ios-pentesting/SKILL.md` | 382 | 8 | iOS 应用渗透测试方法论。涵盖 IPA 静态分析（反编译/Plist分析/二进制检查）、动态分析（Frida/Objection/Cycript）、数据存储安全（Keychain/NSUserDefaults/CoreData）、网络通信安全、越狱检测绕过、URL Scheme 滥用。当 Agent 需要测试 iOS 应用安全、分析 IPA 文件、或绕过 iOS 保护机制时触发。 |
| 112 | `iox-proxy` | `skills/iox-proxy/SKILL.md` | 87 | 8 | "使用 iox 进行端口转发和内网穿透。当需要把内网端口转发到外网、建立 SOCKS5 隧道、或做流量中转时使用。iox 是单二进制零依赖的端口转发/代理工具，支持正向代理、反向代理、端口映射、SOCKS5 代理，特别适合内网渗透中的流量隧道搭建。比 frp/nps 轻量，比 socat 功能更全。涉及端口转发、内网穿透、SOCKS5 代理、流量中转、隧道搭建的场景使用此技能" |
| 113 | `java-audit-pipeline` | `skills/java-audit-pipeline/SKILL.md` | 69 | 8 | "End-to-end Java source code audit pipeline for vulnerability discovery." |
| 114 | `java-auth-config-audit` | `skills/java-auth-config-audit/SKILL.md` | 73 | 8 | Java 源码认证与配置安全审计。当在 Java 白盒审计中需要检测认证绕过、权限缺陷或安全配置问题时触发。 覆盖 6 类风险: 认证绕过(Spring Security/Shiro Filter 链 URI 解析差异)、 越权(IDOR/水平越权/垂直越权)、JWT 安全(算法混淆/密钥泄露/Claims 验证)、 加密配置(弱算法/硬编码密钥/不安全随机数)、信息泄露(错误堆栈/Actuator/Debug 模式)、 业务逻辑漏洞( |
| 115 | `java-deserialization-methodology` | `skills/java-deserialization-methodology/SKILL.md` | 49 | 8 | "Java 反序列化漏洞检测与利用。当目标是 Java 应用（Tomcat/Spring/WebLogic/JBoss/Jenkins）、发现 rO0AB/aced0005 开头的 Base64 数据、HTTP 请求中有 application/x-java-serialized-object Content-Type、或存在 T3/IIOP/RMI/JNDI 协议端口时使用。覆盖 ysoserial gadget chain、JNDI |
| 116 | `java-exploit-chain` | `skills/java-exploit-chain/SKILL.md` | 70 | 8 | Java 白盒审计漏洞利用链组装。当需要将 Java 审计中发现的多个漏洞组合为完整攻击路径、 或需要评估 Maven/Gradle 依赖中的已知 CVE 对项目的实际影响时触发。 核心: 单个中低危漏洞通过组合可升级为高危/Critical 利用链。 覆盖: 信息泄露→认证绕过→RCE 的典型链路、Gadget Chain 分析方法(ysoserial/marshalsec)、 Maven 依赖 CVE 审计与实际可利用性评估。 |
| 117 | `java-file-audit` | `skills/java-file-audit/SKILL.md` | 68 | 8 | Java 源码文件操作类漏洞审计。当在 Java 白盒审计中需要检测文件相关漏洞时触发。 覆盖 5 类文件风险: 任意文件上传(MultipartFile/Servlet Part/类型绕过)、任意文件读取(NIO/IO流/路径穿越)、 任意文件写入(覆盖配置/WebShell落地)、归档提取漏洞(ZipInputStream/Zip Slip)、文件删除/重命名竞争。 需要 java-audit-pipeline 提供的数据流证据。 |
| 118 | `java-framework-audit` | `skills/java-framework-audit/SKILL.md` | 61 | 8 | Java 框架特定漏洞源码审计。当在 Java 白盒审计中需要检测框架层面的已知漏洞模式时触发。 覆盖 5 大框架/组件: Spring 全家桶(SpEL/Actuator/参数绑定/Spring Cloud Gateway)、 Struts2(OGNL/ActionMapping/Content-Type 解析)、Shiro(RememberMe 反序列化/URI 绕过)、 FastJSON/Jackson/Gson(反序列化 aut |
| 119 | `java-frontend-audit` | `skills/java-frontend-audit/SKILL.md` | 67 | 8 | Java 源码前端安全类漏洞审计。当在 Java 白盒审计中需要检测前端安全漏洞时触发。 覆盖 5 类风险: XSS(JSP/Thymeleaf/FreeMarker 输出转义)、CSRF(Spring Security/自定义 Token)、 开放重定向(sendRedirect/forward)、CRLF 注入(Header/Cookie)、Session 管理(固定/超时/并发)。 需要 java-audit-pipeline 提 |
| 120 | `java-injection-audit` | `skills/java-injection-audit/SKILL.md` | 72 | 8 | Java 源码注入类漏洞审计。当在 Java 白盒审计中需要检测注入类漏洞时触发。 覆盖 6 种注入: SQL 注入(JDBC/MyBatis/Hibernate/JPA)、命令注入(Runtime.exec/ProcessBuilder)、 SSRF(HttpURLConnection/OkHttp/RestTemplate)、LDAP 注入、SpEL/OGNL 表达式注入、NoSQL 注入(MongoDB)。 需要 java-aud |
| 121 | `java-serialization-audit` | `skills/java-serialization-audit/SKILL.md` | 54 | 8 | Java 源码序列化类漏洞审计。当在 Java 白盒审计中需要检测序列化/反序列化相关漏洞时触发。 覆盖 3 类风险: Java 原生反序列化(ObjectInputStream/Gadget Chain/ysoserial)、 XXE(DocumentBuilderFactory/SAXParser/XMLInputFactory/TransformerFactory/SchemaFactory 五种解析器)、 模板注入 SSTI(V |
| 122 | `john-crack` | `skills/john-crack/SKILL.md` | 92 | 8 | "使用 John the Ripper 进行离线密码破解。当需要破解哈希（MD5/SHA/NTLM/Kerberos/ZIP/RAR/PDF/SSH Key 等）时使用。John 支持自动检测哈希类型、字典攻击、规则变形、增量爆破，内置 *2john 工具链从各种格式提取哈希。任何涉及离线密码破解、哈希还原、密码审计的场景都应使用此技能" |
| 123 | `js-api-extract` | `skills/js-api-extract/SKILL.md` | 98 | 8 | "Extract API routes, endpoints and leaked secrets from JavaScript bundles and SPAs." |
| 124 | `judge-ctf` | `skills/judge-ctf/SKILL.md` | 64 | 8 | "CTF flag 评判检查清单。当需要判断 CTF 挑战是否完成（flag 是否已获取）、分析攻击失败原因、或为下一步攻击提供精确指导时使用。覆盖 flag 搜索验证、漏洞发现评估、漏洞利用评估、flag 位置推断、常见题型模式匹配（SQLi/LFI/RCE/IDOR/SSRF/反序列化）" |
| 125 | `judge-pentest` | `skills/judge-pentest/SKILL.md` | 78 | 8 | "Judge pentest coverage and completeness; find untested attack surfaces." |
| 126 | `jwt-attack-methodology` | `skills/jwt-attack-methodology/SKILL.md` | 76 | 8 | "JWT attacks: none/weak keys, algorithm confusion, kid injection, claim forgery." |
| 127 | `k8s-container-escape` | `skills/k8s-container-escape/SKILL.md` | 103 | 8 | "Kubernetes container escape and privilege escalation techniques." |
| 128 | `k8s-ingress-nightmare` | `skills/k8s-ingress-nightmare/SKILL.md` | 84 | 8 | "IngressNightmare (CVE-2025-1974) — Kubernetes Ingress-NGINX Admission Controller 未授权 RCE。当目标 K8s 集群使用 ingress-nginx、发现 443/8443 端口的 admission webhook、或通过 Pod 网络可达 admission controller 时使用。涵盖漏洞原理、利用条件判断、PoC 使用、后续横向移动。" |
| 129 | `k8s-istio-bypass` | `skills/k8s-istio-bypass/SKILL.md` | 94 | 8 | "Istio Service Mesh 安全策略绕过。当目标 K8s 集群使用 Istio、请求被 AuthorizationPolicy 拒绝（403 RBAC denied）、或发现 Envoy sidecar 时使用。核心手法：UID 1337 绕过 Envoy。任何在 K8s 中遇到 Istio 策略阻拦、Service Mesh 限制、或 Envoy 相关安全控制的场景都应使用此技能" |
| 130 | `k8s-network-recon` | `skills/k8s-network-recon/SKILL.md` | 103 | 8 | "Kubernetes 集群内网络侦察与服务发现。当已获得 Pod Shell、需要发现集群内其他服务、执行 K8s 内网扫描时使用。覆盖 DNS PTR 反查、SRV 记录枚举、AXFR 域传输、K8Spider 使用。任何在 Pod 中需要横向侦察、寻找隐藏服务、确定攻击目标的场景都应使用此技能，即使用户没有明确提到 DNS" |
| 131 | `k8s-sidecar-attack` | `skills/k8s-sidecar-attack/SKILL.md` | 82 | 8 | "Kubernetes Sidecar 容器流量劫持与敏感信息窃取。当目标 Pod 存在 Istio/Envoy/Linkerd sidecar、题目提到'隐形旁观者'或'共享网络'、或需要从 Pod 内部嗅探流量时使用。覆盖 tcpdump 抓包、sidecar 明文流量捕获、共享网络命名空间利用。只要在 K8s Pod 中发现有 sidecar 或多容器共存的迹象，就应使用此技能" |
| 132 | `k8s-storage-exploit` | `skills/k8s-storage-exploit/SKILL.md` | 92 | 8 | "Kubernetes 存储与文件共享利用。当 Pod 挂载了 NFS/EFS/PV/ConfigMap/Secret、发现 /efs 或 /mnt 目录、或 mount 输出中有远程文件系统时使用。覆盖 NFS 挂载利用、AWS EFS uid/gid 伪造、nfs-cat 免挂载读取、PV 敏感数据提取。只要在容器中发现任何远程挂载或共享存储，就应使用此技能" |
| 133 | `k8s-webhook-abuse` | `skills/k8s-webhook-abuse/SKILL.md` | 87 | 8 | "Kubernetes Admission Webhook 滥用与策略引擎利用。当集群存在 Kyverno/OPA Gatekeeper/自定义 Webhook、DNS 扫描发现 kyverno-svc 或 gatekeeper 服务、或需要从 Mutating Webhook 提取注入的 Secret 时使用。核心手法：伪造 AdmissionReview 请求。任何在 K8s 中发现 Webhook 服务或策略引擎的场景都应使用此技 |
| 134 | `k8spider` | `skills/k8spider/SKILL.md` | 146 | 8 | "使用 k8spider 进行 Kubernetes 集群 DNS 服务发现与侦察。当需要低权限枚举 K8s 集群中的 Service、探测 DNS 服务、扫描网段 PTR/SRV 记录、尝试 AXFR 区域传输时使用。k8spider 仅需 DNS 访问权限即可发现集群内所有服务，无需 API Server 权限。涉及 K8s 服务发现、DNS 侦察、集群信息收集、PTR 扫描、SRV 枚举的场景使用此技能。当用户提到 k8spide |
| 135 | `kafka-attack` | `skills/kafka-attack/SKILL.md` | 216 | 8 | "Apache Kafka 未授权访问与利用。当发现目标开放 9092 端口、Kafka Broker 无认证、Schema Registry 或 Kafka Connect 暴露、或需要从 Kafka 窃取消息数据时使用。覆盖未授权访问、Topic 枚举与消息批量导出、Consumer Group 操作、Broker 配置窃取、ACL 操控、Schema Registry 利用、Kafka Connect 凭据窃取与恶意 Connec |
| 136 | `katana-crawl` | `skills/katana-crawl/SKILL.md` | 108 | 8 | "Katana crawling for endpoints and JS parsing with scope control." |
| 137 | `kerberoast-attack` | `skills/kerberoast-attack/SKILL.md` | 132 | 8 | "Kerberoasting 与 AS-REP Roasting 完整攻击方法论。当拥有任意域用户凭据（Kerberoasting）或发现无需预认证的账户（AS-REP Roasting）时使用。覆盖 SPN 发现、票据请求、离线破解、AES vs RC4 策略选择" |
| 138 | `kerberos-advanced-attack` | `skills/kerberos-advanced-attack/SKILL.md` | 337 | 8 | "高级 Kerberos 协议攻击技术集合。当基础 Kerberoasting/AS-REP Roasting 和委派攻击不够用时，使用本技能中的高级技术。覆盖 sAMAccountName spoofing (noPac/CVE-2021-42278)、Kerberos relay (KrbRelayUp)、Timeroasting (NTP 无认证哈希提取)、ASREQroast (MITM AS-REQ 捕获)、SPN-jacki |
| 139 | `kerberos-pentesting` | `skills/kerberos-pentesting/SKILL.md` | 338 | 8 | Kerberos 认证服务（88 端口）渗透测试方法论。涵盖 Kerberos 服务发现、用户名枚举、AS-REP Roasting、Kerberoasting、票据伪造（Golden/Silver Ticket）、委派攻击、Pass-the-Ticket。 当 Agent 扫描发现 88 端口开放、需要攻击 Kerberos 认证、提取服务票据、或进行票据伪造时，触发此 Skill。 |
| 140 | `ksubdomain-brute` | `skills/ksubdomain-brute/SKILL.md` | 43 | 8 | "使用 ksubdomain 进行无状态子域名爆破。当需要极高速子域名爆破和验证时使用。ksubdomain 直接操作网卡原始套接字发包，速度比 dnsx 快 10 倍，支持验证和枚举两种模式。需要 root 权限。任何涉及高速子域名爆破、大规模子域名验证的场景都应使用此技能" |
| 141 | `lateral-movement` | `skills/lateral-movement/SKILL.md` | 54 | 8 | "横向移动技术。当已获取凭据（密码/哈希/密钥/票据）需要从当前主机移动到其他主机时使用。覆盖 SSH、RDP、WMI、PSExec、PTH、PTT、DCOM 等技术。根据目标操作系统和可用凭据类型选择最佳移动方式" |
| 142 | `ldap-injection` | `skills/ldap-injection/SKILL.md` | 199 | 8 | "LDAP 注入检测与利用。当目标有 LDAP 认证入口（企业登录/SSO/统一认证）、发现 389/636/3268/3269 端口、URL 参数中出现 uid/cn/ou/dc 等 LDAP 属性名、或后端使用 LDAP 进行用户查询时使用。LDAP 注入与 SQL 注入思路类似但语法不同——通过注入 LDAP 搜索过滤器操作符来绕过认证或提取数据。在域环境和企业内网中常见，与 AD 域攻击配合可以获取域用户凭据。发现任何 LDAP |
| 143 | `ldap-pentesting` | `skills/ldap-pentesting/SKILL.md` | 352 | 8 | LDAP 服务（389/636/3268/3269 端口）渗透测试方法论。涵盖 LDAP 服务发现与版本识别、匿名绑定测试、目录信息枚举（用户/组/计算机/OU）、LDAP 注入、密码策略提取、Kerberoasting 关联、LDAPS 证书分析。 当 Agent 扫描发现 389/636 端口开放、需要枚举 Active Directory 信息、测试 LDAP 匿名访问、或通过 LDAP 收集域信息时，触发此 Skill。 |
| 144 | `lfi-rfi-methodology` | `skills/lfi-rfi-methodology/SKILL.md` | 120 | 8 | "Local/remote file inclusion and path traversal escalating to code execution." |
| 145 | `local-resources` | `skills/local-resources/SKILL.md` | 74 | 8 | "本地资源库导航——字典库(Dic)、Payload库、POC库的结构和使用方法。当需要使用 ffuf/spray 目录爆破、密码爆破、或构造 Fuzz payload 时必读。覆盖字典选择策略、payload 模板调用、POC 库搜索方法。字典库统一安装在 /pentest 目录下" |
| 146 | `log-evasion` | `skills/log-evasion/SKILL.md` | 144 | 8 | "日志分析与日志逃逸方法论。理解蓝队如何通过日志追踪攻击行为（SIEM/Event Log/Syslog），以及红队如何规避日志记录或精准清除痕迹。当需要设计无痕操作或分析日志监控覆盖范围时使用" |
| 147 | `malware-analysis-methodology` | `skills/malware-analysis-methodology/SKILL.md` | 133 | 8 | "恶意软件分析方法论。当需要分析可疑二进制文件（PE/ELF/Mach-O）、内存 dump 中的恶意代码、或已知恶意软件家族样本时使用。覆盖静态分析、动态分析、代码逆向、IOC 提取全流程。红队视角：理解检测面以改进免杀" |
| 148 | `mapcidr-cidr` | `skills/mapcidr-cidr/SKILL.md` | 42 | 8 | "使用 mapcidr 进行 CIDR 网段处理。当需要展开 CIDR 为 IP 列表、聚合 IP 为 CIDR、切片网段、IP 数量统计、打乱 IP 顺序时使用。mapcidr 是 ProjectDiscovery 出品的 CIDR 处理工具，支持 IPv4/IPv6。任何涉及 CIDR 计算、IP 列表处理、网段切片的场景都应使用此技能" |
| 149 | `masscan-scan` | `skills/masscan-scan/SKILL.md` | 66 | 8 | "使用 masscan 进行超大规模高速端口扫描。当需要扫描大范围 CIDR 网段、全互联网规模扫描时使用。masscan 是异步无状态扫描器，速度可达每秒百万包级别，适合大规模资产发现。需要 root 权限。任何涉及大规模网段扫描、高速端口发现、互联网测绘的场景都应使用此技能" |
| 150 | `mcp-security` | `skills/mcp-security/SKILL.md` | 63 | 8 | "Security assessment of MCP servers and tool-using AI agents." |
| 151 | `memcache-pentesting` | `skills/memcache-pentesting/SKILL.md` | 199 | 8 | Memcached 服务（11211 端口）渗透测试方法论。涵盖 Memcached 服务发现、未授权访问、缓存数据提取、DDoS 放大攻击、已知漏洞利用。 当 Agent 扫描发现 11211 端口开放、需要测试 Memcached 未授权访问、提取缓存数据、或评估 DDoS 放大风险时，触发此 Skill。 |
| 152 | `memory-forensics-evasion` | `skills/memory-forensics-evasion/SKILL.md` | 136 | 8 | "内存取证与反内存取证方法论。从蓝队视角理解内存取证如何发现恶意行为（Volatility3 分析流程），从红队视角掌握如何规避内存检测（进程隐藏、内存加密、痕迹清除）。当需要分析内存 dump 或设计反取证策略时使用" |
| 153 | `middleware-tactics` | `skills/middleware-tactics/SKILL.md` | 81 | 8 | "中间件漏洞利用方法论。当发现 Tomcat/WebLogic/JBoss/WildFly/IIS/Nginx/Apache 等 Web 中间件时使用。覆盖管理后台弱口令、部署 WAR/JSP webshell、解析漏洞、配置错误利用、AJP 协议利用。任何涉及中间件、应用服务器、解析漏洞的场景都应使用此技能" |
| 154 | `mobile-backend` | `skills/mobile-backend/SKILL.md` | 40 | 8 | "移动 App 后端 API 安全测试。当目标是移动应用的后端接口、发现 /api/v1/ 等移动端 API 路径、或需要测试 App 与服务器之间的通信安全时使用。覆盖 API 端点发现、认证机制测试、业务逻辑漏洞、移动端特有的安全问题" |
| 155 | `mongodb-attack` | `skills/mongodb-attack/SKILL.md` | 188 | 8 | "MongoDB 未授权访问与 NoSQL 注入利用。当发现目标开放 27017 端口、MongoDB 服务无认证、Web 应用使用 MongoDB 后端存在 NoSQL 注入、或需要从 MongoDB 提取数据时使用。覆盖未授权访问、数据库枚举与导出、NoSQL 注入（$ne/$regex/$where/盲注）、JavaScript 执行（mapReduce/eval）、权限提升、GridFS 文件提取、配置文件凭据" |
| 156 | `msf-oneshot` | `skills/msf-oneshot/SKILL.md` | 226 | 8 | "Metasploit Framework 调用方法论（一行式 + 交互式）。当需要利用操作系统级漏洞（如 EternalBlue/MS17-010）、数据库远程漏洞（如 PostgreSQL/MySQL RCE）、网络服务漏洞（SMB/RDP/FTP）、需要生成 payload、启动反弹 shell handler、或后渗透操作时使用。MSF 拥有 2000+ exploit 模块，覆盖 Windows/Linux 操作系统、数据库、 |
| 157 | `mssql-pentesting` | `skills/mssql-pentesting/SKILL.md` | 325 | 8 | MSSQL 数据库服务（1433 端口）渗透测试方法论。涵盖 MSSQL 服务发现、默认凭据测试、数据库枚举、xp_cmdshell 命令执行、链接服务器利用、权限提升、NTLM 哈希窃取、已知漏洞利用。 当 Agent 扫描发现 1433 端口开放、需要测试 MSSQL 认证、通过 xp_cmdshell 执行命令、或利用链接服务器横向移动时，触发此 Skill。 |
| 158 | `multi-layer-network` | `skills/multi-layer-network/SKILL.md` | 57 | 8 | "多层网络渗透与隧道搭建。当需要从 DMZ 跳转到内网、跨网段渗透、或目标在多层防火墙/网络分区后面时使用。覆盖代理搭建(frp/chisel/SSH)、多跳隧道链、端口转发、SOCKS 代理。从边界突破到域控的完整多层攻击路径" |
| 159 | `mysql-pentesting` | `skills/mysql-pentesting/SKILL.md` | 319 | 8 | "MySQL assessment: auth bypass, privilege escalation, data access." |
| 160 | `mythic-c2` | `skills/mythic-c2/SKILL.md` | 103 | 8 | "Mythic C2 操作方法论。当需要部署 Mythic、选择 Mythic Agent、安装 C2 Profile、配置 HTTP/DNS/WebSocket/SMB/TCP 通信、生成 payload、管理回连任务，或把 Mythic 作为跨平台 C2 框架用于授权红队演练时使用。覆盖 mythic-cli 安装、Agent/Profile 选择、SSL 证书配置、payload 构建和基础 OPSEC 判断" |
| 161 | `naabu-portscan` | `skills/naabu-portscan/SKILL.md` | 105 | 8 | "Naabu fast port scanning and service discovery." |
| 162 | `nerva-scan` | `skills/nerva-scan/SKILL.md` | 40 | 8 | "使用 nerva 进行高性能服务指纹识别。当需要识别开放端口的具体服务时使用。nerva 支持 120+ 协议（数据库、远程访问、消息队列、工控、Web 等），是 fingerprintx 的升级版。任何涉及服务识别、协议探测、端口指纹的场景都应使用此技能" |
| 163 | `network-poisoning-attack` | `skills/network-poisoning-attack/SKILL.md` | 286 | 8 | "内网渗透中的网络层投毒和协议欺骗攻击方法论。当需要通过网络投毒获取 NTLM 认证、实现中间人攻击时使用。覆盖 ARP 投毒、DHCP 投毒、DHCPv6/mitm6 欺骗、DNS 欺骗、ADIDNS 记录注入、WPAD 劫持、WSUS 投毒、ICMP 重定向、NBT Name Overwrite。通常作为 NTLM relay 攻击的前置步骤。" |
| 164 | `nikto-scan` | `skills/nikto-scan/SKILL.md` | 67 | 8 | "使用 Nikto 进行 Web 服务器漏洞扫描。当需要检测 Web 服务器的已知漏洞、过时软件版本、危险文件/CGI、配置错误时使用。Nikto 内置 7000+ 检查项，覆盖 OWASP 常见问题。任何涉及 Web 漏洞扫描、服务器安全检查、配置审计的场景都应使用此技能" |
| 165 | `nmap-scan` | `skills/nmap-scan/SKILL.md` | 94 | 8 | "Nmap service/version detection and NSE script usage." |
| 166 | `nosql-injection` | `skills/nosql-injection/SKILL.md` | 165 | 8 | "NoSQL injection testing for MongoDB-style backends." |
| 167 | `ntlm-relay-attack` | `skills/ntlm-relay-attack/SKILL.md` | 105 | 8 | "NTLM 中继攻击方法论。当目标网络存在 NTLM 认证、可以触发 SMB/HTTP 认证请求、或获取到 NetNTLM Hash 时使用。覆盖 Responder 毒化、ntlmrelayx 中继、打印机 Bug 强制认证、RBCD 中继、Shadow Credentials、ADCS 中继。任何涉及 NTLM、Relay、Responder、中继攻击的场景都应使用此技能" |
| 168 | `nuclei-scan` | `skills/nuclei-scan/SKILL.md` | 130 | 8 | "Nuclei template scanning: CVE/PoC verification, template selection, custom templates." |
| 169 | `nxc-cme` | `skills/nxc-cme/SKILL.md` | 132 | 8 | "使用 NetExec (nxc) / CrackMapExec (cme) 进行 Windows/AD 网络批量操作。当需要批量验证凭据、密码喷洒、远程命令执行、共享枚举、凭据导出时使用。nxc 是 CrackMapExec 的继任者，支持 SMB/WinRM/LDAP/MSSQL/SSH/RDP/FTP/WMI 等协议。在域渗透中用于批量操作——用一条命令对整个网段做凭据验证或命令执行。涉及 CrackMapExec、NetExec |
| 170 | `oa-system-attack` | `skills/oa-system-attack/SKILL.md` | 83 | 8 | "国产 OA/内网系统漏洞利用。当在内网发现致远(Seeyon)、泛微(Weaver/E-cology)、用友(Yonyou/NC/U8)、蓝凌(Landray)、通达(Tongda)、万户(Ezoffice)、金蝶(Kingdee)、红帆(iOffice) 等国产 OA 系统时使用。覆盖各系统的典型漏洞、默认口令、RCE 路径。国内 HW/比赛内网中高频出现，一定要使用此技能" |
| 171 | `oauth-sso-attack` | `skills/oauth-sso-attack/SKILL.md` | 41 | 8 | "OAuth2/SSO flaws: redirect URI abuse, token leakage and account takeover." |
| 172 | `oss-bucket-exploit` | `skills/oss-bucket-exploit/SKILL.md` | 261 | 8 | "对象存储（S3/OSS/COS/OBS）Bucket 误配利用。当发现 AWS S3、阿里云 OSS、腾讯云 COS、华为云 OBS 等对象存储服务，或在 HTTP 响应中看到 x-amz-*、x-oss-*、x-cos-* 等 Header 时使用。覆盖 Bucket 枚举、ACL 误配检测、公开读写利用、Bucket 接管、Object 遍历、任意文件上传、Policy 策略滥用。发现任何云存储桶相关的资产或 URL（*.s3.a |
| 173 | `ot-ics-attack` | `skills/ot-ics-attack/SKILL.md` | 175 | 8 | "OT/ICS 工控系统攻击方法论。当目标涉及 SCADA/DCS/PLC 系统、发现 Modbus/DNP3/OPC UA/EtherNet-IP 等工控协议、或需要评估关键基础设施安全时使用。覆盖工控协议利用、PLC 攻击、HMI 渗透、IT/OT 边界突破" |
| 174 | `padbuster-padding-oracle` | `skills/padbuster-padding-oracle/SKILL.md` | 59 | 8 | "使用 PadBuster 进行 Padding Oracle 攻击。当发现 Web 应用使用 CBC 模式加密且存在 Padding Oracle 漏洞时使用。PadBuster 可自动解密密文和伪造任意明文对应的合法密文，适用于加密 Cookie/Token/URL 参数。任何涉及 Padding Oracle 攻击、CBC 密文解密、Cookie 伪造的场景都应使用此技能" |
| 175 | `passive-recon` | `skills/passive-recon/SKILL.md` | 57 | 8 | "Passive OSINT footprinting from public sources without touching the target." |
| 176 | `password-reset-methodology` | `skills/password-reset-methodology/SKILL.md` | 36 | 8 | "Password reset flaws: token leakage, host-header injection, account takeover." |
| 177 | `patch-diff` | `skills/patch-diff/SKILL.md` | 81 | 8 | "Invoke this skill when the task is recovering a vulnerability from a vendor fix: a CVE with a patch but no public PoC, Patch Tuesday triage, a distribution backport gap, or a closed-source security patch that needs root |
| 178 | `payload-library` | `skills/payload-library/SKILL.md` | 32 | 8 | "Ready-made offense payload collections (69 payload lists, 15 categories: sqli, xss, ssrf, xxe, lfi, rce, file-upload, access-bypass, cors, hpp, ssi, format, email, reverse-shell, prompt-injection). Call payload_lookup f |
| 179 | `persist-maintain` | `skills/persist-maintain/SKILL.md` | 51 | 8 | "权限持久化方法论。当已获取目标系统权限后需要维持长期访问时使用。覆盖 Linux(cron/SSH key/webshell) 和 Windows(计划任务/服务/注册表/WMI) 持久化技术，以及 Web 层面的 webshell 部署和隐蔽策略" |
| 180 | `php-audit-pipeline` | `skills/php-audit-pipeline/SKILL.md` | 59 | 8 | "End-to-end PHP source code audit pipeline for vulnerability discovery." |
| 181 | `php-auth-config-audit` | `skills/php-auth-config-audit/SKILL.md` | 61 | 8 | PHP 源码认证、配置与逻辑类漏洞审计。当在 PHP 白盒审计中需要检测认证绕过、 权限控制、安全配置、密码学误用或业务逻辑漏洞时触发。 覆盖 5 类风险: 认证绕过(硬编码凭据/弱比较/JWT 缺陷)、授权失控(IDOR/水平越权)、 安全配置(CORS/错误暴露/调试模式)、密码学误用(弱哈希/ECB/硬编码密钥)、业务逻辑(竞争条件/支付篡改)。 |
| 182 | `php-bypass` | `skills/php-bypass/SKILL.md` | 69 | 8 | "PHP 安全特性绕过：disable_functions 和 open_basedir 限制突破。当已获取 webshell 但命令执行函数被禁用或文件操作被 open_basedir 限制时使用" |
| 183 | `php-exploit-chain` | `skills/php-exploit-chain/SKILL.md` | 59 | 8 | PHP 审计漏洞链组装方法论。当已完成各分类漏洞审计、需要评估多个漏洞组合利用的可行性时触发。 覆盖: 文件写入→文件包含→RCE 链、反序列化→敏感操作链、SQL 注入→文件写入链、 SSRF→内部服务链、信息泄露→权限提升链。同时包含 Composer 依赖 CVE 扫描方法。 |
| 184 | `php-file-audit` | `skills/php-file-audit/SKILL.md` | 66 | 8 | PHP 源码文件操作类漏洞审计。当在 PHP 白盒审计中需要检测文件相关漏洞时触发。 覆盖 5 类文件风险: 任意文件上传(类型绕过/路径穿越/二次渲染)、任意文件读取(include/fread/路径穿越)、 任意文件写入(日志注入/配置覆盖)、文件系统竞争(TOCTOU/符号链接)、归档提取漏洞(Zip Slip)。 需要 php-audit-pipeline 提供的数据流证据。 |
| 185 | `php-framework-audit` | `skills/php-framework-audit/SKILL.md` | 55 | 8 | PHP 框架特定安全审计。当在 PHP 白盒审计中已识别目标使用特定框架、 需要检查框架特有安全机制和常见配置缺陷时触发。 覆盖 6 大框架: Laravel(Mass Assignment/Blade XSS/CSRF 例外)、 ThinkPHP(RCE 历史漏洞/路由注入/缓存写入)、WordPress(插件漏洞/权限钩子/nonce 验证)、 Symfony(Debug Bar/YAML 解析/安全投票器)、Yii2(RBAC/A |
| 186 | `php-frontend-audit` | `skills/php-frontend-audit/SKILL.md` | 57 | 8 | PHP 源码前端交互类漏洞审计。当在 PHP 白盒审计中需要检测前端安全相关漏洞时触发。 覆盖 5 类前端风险: XSS(反射/存储/DOM)、CSRF(Token 验证缺失)、 开放重定向(header Location 可控)、CRLF 注入(HTTP 响应拆分)、会话与 Cookie 安全(固定/劫持/属性)。 需要 php-audit-pipeline 提供的数据流证据。 |
| 187 | `php-injection-audit` | `skills/php-injection-audit/SKILL.md` | 67 | 8 | PHP 源码注入类漏洞审计。当在 PHP 白盒审计中需要检测注入类漏洞时触发。 覆盖 6 种注入: SQL 注入(PDO/MySQLi/ORM)、NoSQL 注入(MongoDB)、 命令注入(system/exec/passthru)、LDAP 注入、表达式注入(eval/preg_replace /e)、SSRF。 需要 php-audit-pipeline 提供的数据流证据(EVID_*)作为审计输入。 |
| 188 | `php-serialization-audit` | `skills/php-serialization-audit/SKILL.md` | 47 | 8 | PHP 源码序列化与模板类漏洞审计。当在 PHP 白盒审计中需要检测反序列化、XML 解析或模板注入漏洞时触发。 覆盖 3 类风险: PHP 反序列化(unserialize/phar 反序列化/POP 链构造)、 XXE(XML 外部实体注入/libxml 配置)、SSTI(模板注入/Twig/Blade/Smarty 引擎)。 需要 php-audit-pipeline 提供的数据流证据。 |
| 189 | `php-type-juggling` | `skills/php-type-juggling/SKILL.md` | 169 | 8 | "PHP 类型杂耍（Type Juggling）和 Magic Hash 攻击方法论。当目标是 PHP 应用且存在密码比较、哈希校验、认证逻辑时使用。当看到 PHP `==` 松散比较、MD5/SHA1 哈希校验、strcmp 比较、JSON 输入处理、is_numeric 检查时必须使用。当错误登录泄露了输入的 MD5 哈希值时，这是 Magic Hash 的强信号，立即使用。CTF/渗透中 PHP 认证绕过最常见的漏洞类型之一。即使 |
| 190 | `playwright-cli` | `skills/playwright-cli/SKILL.md` | 337 | 8 | Automate browser interactions, test web pages and work with Playwright tests. |
| 191 | `pop-pentesting` | `skills/pop-pentesting/SKILL.md` | 181 | 8 | POP3 邮件服务（110/995 端口）渗透测试方法论。涵盖 POP3 服务发现、Banner 信息提取、凭据爆破、邮件内容提取、已知漏洞利用。 当 Agent 扫描发现 110 或 995 端口开放、需要测试邮件服务认证强度、枚举邮件内容、或利用 POP3 服务漏洞时，触发此 Skill。 |
| 192 | `portainer-tactics` | `skills/portainer-tactics/SKILL.md` | 54 | 8 | Portainer 后渗透方法论：默认凭据认证突破、用户枚举时间差攻击、Docker API特权容器逃逸RCE、宿主机文件系统挂载。 当用户提到Portainer漏洞、Portainer RCE、Portainer Docker逃逸、Portainer认证绕过、Portainer利用、Portainer检测时，必须使用此技能。 也适用于用户提到Docker管理面板漏洞、容器管理平台利用、Portainer CE/BE渗透等场景。 |
| 193 | `post-exploit-linux` | `skills/post-exploit-linux/SKILL.md` | 152 | 8 | "Linux post-exploitation: privilege escalation and credential harvesting." |
| 194 | `post-exploit-windows` | `skills/post-exploit-windows/SKILL.md` | 67 | 8 | "Windows post-exploitation: privilege escalation and credential harvesting." |
| 195 | `postgresql-attack` | `skills/postgresql-attack/SKILL.md` | 287 | 8 | "PostgreSQL 渗透测试与利用。当发现目标开放 5432 端口、PostgreSQL 允许远程连接、需要从数据库提取数据或实现命令执行时使用。覆盖未授权访问、数据库枚举与导出、用户凭据提取（pg_authid 哈希）、SQL 注入变体、文件读取（pg_read_file/COPY）、命令执行（COPY TO PROGRAM）、权限提升（SUPERUSER）、Large Object 滥用、扩展利用（file_fdw/plpyth |
| 196 | `postgresql-pentesting` | `skills/postgresql-pentesting/SKILL.md` | 381 | 8 | PostgreSQL 数据库服务（5432 端口）渗透测试方法论。涵盖 PostgreSQL 服务发现、默认凭据测试、数据库枚举、文件读写（COPY/lo_import）、命令执行（RCE via UDF/扩展）、权限提升、已知漏洞利用。 当 Agent 扫描发现 5432 端口开放、需要测试 PostgreSQL 认证、通过数据库实现文件读写或命令执行时，触发此 Skill。 |
| 197 | `privilege-escalation-web` | `skills/privilege-escalation-web/SKILL.md` | 46 | 8 | "Web 应用层权限提升。当 Web 应用存在用户注册/登录、角色权限管理、API 参数传输用户身份信息时使用。覆盖 Mass Assignment（批量赋值）攻击、角色/权限字段注入、HTTP 方法/Header 绕过、Cookie/Session 篡改。注册后立即检查普通用户能否越权访问管理员功能——这是第一优先级" |
| 198 | `prompt-injection` | `skills/prompt-injection/SKILL.md` | 73 | 8 | "Prompt injection testing against LLM-powered apps and agents." |
| 199 | `prompt-jailbreak` | `skills/prompt-jailbreak/SKILL.md` | 66 | 8 | "AI/LLM Prompt 越狱技术。当目标系统包含 AI 聊天机器人、AI Agent 或任何基于 LLM 的对话系统时使用。覆盖角色扮演、编码绕过、多语言切换、上下文窗口攻击、逻辑链递进、系统提示覆盖等越狱方法" |
| 200 | `prompt-leak` | `skills/prompt-leak/SKILL.md` | 69 | 8 | "AI/LLM 系统提示词泄露技术。当目标是基于 LLM 的应用且想获取其系统提示词、配置信息、工具列表、知识库内容时使用。AI Bug Bounty、红队评估、竞品分析的关键第一步" |
| 201 | `prototype-pollution-exploit` | `skills/prototype-pollution-exploit/SKILL.md` | 162 | 8 | "JavaScript 原型链污染漏洞利用方法论。当目标为 Node.js 应用、使用 lodash/jQuery/深拷贝函数、接收 JSON 输入时使用。覆盖 Server-side（RCE/权限绕过）和 Client-side（XSS/DOM 操控）两种场景" |
| 202 | `python-prototype-pollution` | `skills/python-prototype-pollution/SKILL.md` | 85 | 8 | "Python 原型链污染（属性注入/Class Pollution）检测与利用。当目标为 Python Web 应用（Flask/Sanic/Django/FastAPI）且存在递归合并(merge)、深度属性设置(pydash.set_)、JSON 配置更新接口时使用。覆盖污染入口识别、__globals__链构造、Flask SECRET_KEY/Jinja2定界符/searchpath污染、pydash路径过滤绕过、Sanic污 |
| 203 | `python-web-debug` | `skills/python-web-debug/SKILL.md` | 145 | 8 | "Python Web 框架 Debug 模式利用。当目标是 Flask/Django/FastAPI/Tornado 应用且开启了 Debug 模式时使用。当看到 Werkzeug Debugger 页面（交互式 Python console）、Django 黄色调试页面（Settings/Traceback）、FastAPI 自动文档(/docs /redoc)、或错误页面泄露了 Python 堆栈跟踪和源码路径时使用。Werkze |
| 204 | `rabbitmq-tactics` | `skills/rabbitmq-tactics/SKILL.md` | 244 | 8 | "RabbitMQ 未授权访问与利用。当发现目标开放 5672/15672 端口、RabbitMQ Management API 暴露、默认凭据 guest/guest 未修改、或需要从 RabbitMQ 窃取消息数据时使用。覆盖默认凭据攻击、Management API 枚举、队列消息批量导出、Exchange 滥用、用户创建与密码修改、VHost 操控、Shovel/Federation 数据外传、集群信息窃取、Erlang Coo |
| 205 | `race-condition-exploit` | `skills/race-condition-exploit/SKILL.md` | 184 | 8 | "Race condition / TOCTOU exploitation with parallel requests." |
| 206 | `rdp-pentesting` | `skills/rdp-pentesting/SKILL.md` | 180 | 8 | RDP 服务（3389 端口）渗透测试方法论。涵盖 RDP 服务发现、凭据爆破、BlueKeep 等已知漏洞、RDP 会话劫持、NLA 绕过、RDP 中间人攻击。 当 Agent 扫描发现 3389 端口开放、需要测试 RDP 认证强度、枚举域信息、或进行会话劫持时，触发此 Skill。 |
| 207 | `rea` | `skills/rea/SKILL.md` | 28 | 8 | "Reverse-engineer binaries and application packages (ELF, PE, Mach-O, APK, IPA, HAP, WASM, ZIP/JAR containers, JavaScript bundles) through the rea MCP server running on the host. Invoke when a task needs static analysis |
| 208 | `recon-full` | `skills/recon-full/SKILL.md` | 71 | 8 | "Full active recon chain: subdomains, ports, live hosts, fingerprints — start here for a new target." |
| 209 | `red-team-assessment` | `skills/red-team-assessment/SKILL.md` | 72 | 8 | "Red-team engagement planning and assessment checklist." |
| 210 | `redis-attack` | `skills/redis-attack/SKILL.md` | 201 | 8 | "Redis 未授权访问与利用。当发现目标开放 6379 端口、Redis 服务无认证或弱密码、需要从 Redis 获取敏感数据或实现远程命令执行时使用。覆盖未授权访问、数据窃取、crontab 写入 RCE、主从复制 RCE、模块加载 RCE、webshell 写入、SSH 公钥注入、Lua 脚本注入、Pub/Sub 窃听、持久化文件利用" |
| 211 | `redis-pentesting` | `skills/redis-pentesting/SKILL.md` | 216 | 8 | "Redis assessment: unauthenticated access and RCE via config/module abuse." |
| 212 | `report-generate` | `skills/report-generate/SKILL.md` | 87 | 8 | "Generate a structured pentest report from verified findings and evidence." |
| 213 | `responder-poison` | `skills/responder-poison/SKILL.md` | 147 | 8 | "使用 Responder 进行 LLMNR/NBT-NS/MDNS 投毒和 NTLMv2 哈希捕获。当处于 Windows 域网络中、需要被动捕获凭据或进行中间人攻击时使用。Responder 监听网络中的名称解析广播请求（LLMNR/NBT-NS/MDNS），伪造响应诱使目标发送 NTLMv2 认证哈希。抓到的哈希可用 hashcat 离线破解或通过 ntlmrelayx 中继到其他服务。涉及 LLMNR 投毒、NBT-NS 投毒、 |
| 214 | `sandbox-evasion-implement` | `skills/sandbox-evasion-implement/SKILL.md` | 125 | 8 | "沙箱逃逸与反分析技术实现。当需要让恶意载荷绕过自动化沙箱分析（AnyRun/Cuckoo/CAPE/Joe/Windows Defender Sandbox）时使用。覆盖环境检测、定时欺骗、用户交互检测、虚拟化检测等主流逃逸技术的实现方法" |
| 215 | `sccm-mecm-attack` | `skills/sccm-mecm-attack/SKILL.md` | 297 | 8 | "针对 Microsoft SCCM/MECM (Configuration Manager) 的攻击方法论。当内网发现 SCCM 站点服务器、管理点(MP)、分发点(DP) 时使用。覆盖 NAA 凭证提取、任务序列密码、PXE 启动介质、Client Push 强制认证、站点服务器接管、应用部署横向移动、AdminService API 利用、层级接管(CAS→Primary)。" |
| 216 | `scopesentry` | `skills/scopesentry/SKILL.md` | 265 | 8 | "Manage the security scanning platform (projects, tasks, templates, assets, nodes) through the ScopeSentry MCP. Invoke this skill when the task needs ScopeSentry operations: creating scans, querying assets, or reading sc |
| 217 | `serverless-attack` | `skills/serverless-attack/SKILL.md` | 95 | 8 | "Serverless/云函数安全测试与攻击。当目标涉及 AWS Lambda、腾讯云 SCF、阿里云 FC、Azure Functions 等 Serverless 服务时使用。当发现 API Gateway 后端是 Lambda/SCF 触发、通过 cloud-aksk-exploit 获取到函数操作权限、或需要分析云函数代码中的漏洞时使用。覆盖事件注入（HTTP/OSS/消息队列触发器参数篡改）、环境变量泄露（硬编码凭据提取）、函 |
| 218 | `servicemesh-tactics` | `skills/servicemesh-tactics/SKILL.md` | 267 | 8 | "Service Mesh 攻击方法论（Istio/Linkerd/Envoy）。当目标 Kubernetes 集群部署了 Service Mesh、发现 istio-system/linkerd 命名空间、Envoy Sidecar 注入、或需要利用服务网格进行横向移动时使用。覆盖 Istio 配置窃取、Gateway 攻击、Sidecar 注入滥用、Envoy Admin 接口利用、Service-to-Service 横向移动、L |
| 219 | `shellcode-loader-generate` | `skills/shellcode-loader-generate/SKILL.md` | 74 | 8 | "Shellcode Loader 组合生成：从知识库选择 storage/allocator/copier/executor 四类组件组合生成 C/C++/Rust Loader。当已获 shellcode、需要生成可在目标环境运行的 Loader 二进制时使用。先读 references/loader-scenarios.json 确认不存在重复场景，再选择 4 组件组合生成" |
| 220 | `sliver-c2` | `skills/sliver-c2/SKILL.md` | 233 | 8 | "Sliver C2 框架操作指南。当需要建立命令与控制通道、管理植入体、进行后渗透操作时使用。支持 mTLS/HTTPS/DNS/WireGuard 多协议、Session/Beacon 双模式、SOCKS5 代理、TCP/Named Pipe 多层穿透。适用于红队行动和渗透测试场景。" |
| 221 | `smb-pentesting` | `skills/smb-pentesting/SKILL.md` | 277 | 8 | "SMB enumeration and exploitation: shares, signing, null sessions, known bugs." |
| 222 | `smtp-pentesting` | `skills/smtp-pentesting/SKILL.md` | 327 | 8 | SMTP 服务（25/465/587 端口）渗透测试方法论。涵盖 SMTP 服务发现与版本识别、用户名枚举（VRFY/EXPN/RCPT TO）、开放中继测试、邮件伪造（SPF/DKIM/DMARC 绕过）、凭据爆破、SMTP 命令注入、已知漏洞利用。 当 Agent 扫描发现 25/465/587 端口开放、需要枚举邮件用户、测试邮件伪造可能性、或利用 SMTP 服务漏洞时，触发此 Skill。 |
| 223 | `snmp-pentesting` | `skills/snmp-pentesting/SKILL.md` | 335 | 8 | SNMP 服务（161/162 端口）渗透测试方法论。涵盖 SNMP 服务发现与版本识别、社区字符串枚举与爆破、MIB 信息提取（系统信息/网络接口/进程/软件/用户）、SNMP 写入利用（配置修改/命令执行）、已知漏洞利用。 当 Agent 扫描发现 161/162 UDP 端口开放、需要通过 SNMP 收集目标信息、枚举网络设备配置、或利用 SNMP 写权限时，触发此 Skill。 |
| 224 | `social-engineering` | `skills/social-engineering/SKILL.md` | 53 | 8 | "目标组织的人员情报收集与社工攻击准备。当需要收集目标邮箱格式、关键人员信息、组织架构，或准备钓鱼攻击/水坑攻击/凭据猜测时使用。适合渗透测试中的社会工程学攻击准备阶段" |
| 225 | `sonarqube-tactics` | `skills/sonarqube-tactics/SKILL.md` | 226 | 8 | "SonarQube 代码审计平台攻击。当发现目标运行 SonarQube 实例（默认 9000 端口）、默认凭据 admin/admin 未修改、或需要从 SonarQube 窃取项目源代码和漏洞信息时使用。覆盖默认凭据攻击、项目源代码窃取、漏洞/Issue 枚举（CRITICAL 优先）、用户凭据与 Token 窃取、Quality Gate 绕过、配置文件提取（数据库/SCM 凭据）、Webhook 滥用、插件分析、热点与度量数据 |
| 226 | `spray-dir-brute` | `skills/spray-dir-brute/SKILL.md` | 98 | 8 | "使用 spray 进行高性能目录爆破和指纹识别。当需要对 Web 目标进行目录/文件枚举、备份文件发现、指纹识别时使用。spray 是 chainreactors 出品的下一代目录爆破工具，性能超过 ffuf 50%+，支持智能过滤、掩码字典、断点续传、批量目标。任何涉及目录爆破、路径枚举、备份文件扫描、Web 指纹识别的场景都应考虑此技能" |
| 227 | `sql-injection-methodology` | `skills/sql-injection-methodology/SKILL.md` | 114 | 8 | "SQL injection detection and exploitation: UNION, error, boolean/time blind, sqlmap, WAF bypass." |
| 228 | `sqlmap-advanced` | `skills/sqlmap-advanced/SKILL.md` | 118 | 8 | "Advanced sqlmap: tamper scripts, high-risk tests, os-shell and data extraction." |
| 229 | `sqlserver-attack` | `skills/sqlserver-attack/SKILL.md` | 314 | 8 | "SQL Server 渗透测试与利用。当发现目标开放 1433 端口、SQL Server 允许远程连接（SA 弱口令）、需要从数据库提取数据或实现命令执行时使用。覆盖未授权访问、数据库枚举与导出、xp_cmdshell 命令执行、sp_OACreate COM 对象利用、BULK INSERT 文件读取、Linked Server 横向移动、SQL Agent Job 持久化、存储过程利用、用户创建与提权" |
| 230 | `ssh-pentesting` | `skills/ssh-pentesting/SKILL.md` | 239 | 8 | "SSH assessment: weak credentials, key reuse and config weaknesses." |
| 231 | `ssrf-methodology` | `skills/ssrf-methodology/SKILL.md` | 71 | 8 | "SSRF testing: cloud metadata, internal pivoting and blind/OOB exfiltration." |
| 232 | `ssti-methodology` | `skills/ssti-methodology/SKILL.md` | 96 | 8 | "Server-side template injection detection and RCE across template engines." |
| 233 | `subdomain-deep` | `skills/subdomain-deep/SKILL.md` | 47 | 8 | "Deep subdomain enumeration and brute force across multiple sources, with DNS resolution." |
| 234 | `subdomain-takeover` | `skills/subdomain-takeover/SKILL.md` | 174 | 8 | "子域名接管检测与利用方法论。当目标存在悬挂 CNAME/NS/MX 记录指向已停用的云资源、过期第三方服务或未认领 SaaS 租户时使用。覆盖 CNAME 接管(S3/GitHub Pages/Heroku/Azure/Shopify/Fastly 等 14+ 供应商)、NS 接管(全域控制)、MX 接管(邮件拦截)、通配符 DNS 风险、接管后影响评估(cookie/CORS/CSP/OAuth/TLS)。任何涉及子域名资产清理、D |
| 235 | `subfinder-recon` | `skills/subfinder-recon/SKILL.md` | 66 | 8 | "Subfinder passive subdomain enumeration with source tuning." |
| 236 | `supply-chain-attack` | `skills/supply-chain-attack/SKILL.md` | 177 | 8 | "软件供应链攻击方法论。当目标使用 npm/PyPI/Maven 等包管理器、有私有仓库、使用 CI/CD Pipeline 时使用。覆盖 Dependency Confusion、Typosquatting、恶意包发布、CI/CD 投毒、构建服务器攻击" |
| 237 | `supply-chain-audit` | `skills/supply-chain-audit/SKILL.md` | 71 | 8 | "供应链安全审计与攻击。当指纹识别发现 WordPress/Jenkins/Struts/Django 等已知框架、或发现 /package.json /composer.json /package-lock.json /Gemfile 等依赖声明文件时使用。也适用于发现 CI/CD 构建系统（Jenkins/GitLab CI/OpsFlow）、私有镜像仓库（Harbor/Nexus/Verdaccio）、或题目涉及供应链投毒/dep |
| 238 | `target-profiling` | `skills/target-profiling/SKILL.md` | 54 | 8 | "Profile a target's tech stack, WAF, CMS and attack surface before testing." |
| 239 | `tencent-pentesting` | `skills/tencent-pentesting/SKILL.md` | 247 | 8 | "腾讯云渗透测试方法论。当目标使用腾讯云服务、发现 cos.*.myqcloud.com 资产、获取腾讯云 SecretId/SecretKey、在 CVM 实例内可访问 metadata.tencentyun.com 元数据、或需要对腾讯云 CAM/CVM/COS/TencentDB/TKE/SCF 等服务进行安全评估时使用。覆盖 CAM 提权、CVM 接管、COS 对象存储利用、TencentDB 数据库攻击、TKE 容器集群、SC |
| 240 | `terraform-tactics` | `skills/terraform-tactics/SKILL.md` | 276 | 8 | "Terraform 状态文件与基础设施即代码攻击。当发现目标使用 Terraform 管理基础设施、找到 terraform.tfstate 文件、可访问远程 State 后端（S3/Consul/HTTP）、或可修改 Terraform 代码仓库时使用。覆盖 State 文件凭据提取、远程 State 后端利用、Provider 凭据窃取、Output 敏感值提取、tfvars 变量文件利用、恶意资源注入、State 篡改、Modu |
| 241 | `threat-hunting-evasion` | `skills/threat-hunting-evasion/SKILL.md` | 170 | 8 | "威胁猎杀原理与规避方法论。理解蓝队如何主动猎杀（Hypothesis-driven / IOC-driven / Analytics-driven），红队如何设计行为使自己不被猎杀到。当需要评估自身操作是否可被威胁猎杀发现时使用" |
| 242 | `tlsx-probe` | `skills/tlsx-probe/SKILL.md` | 45 | 8 | "使用 tlsx 进行 TLS 证书和配置分析。当需要提取 SSL/TLS 证书信息（SAN/CN）、检测 TLS 版本、加密套件、JARM/JA3 指纹、证书错误配置时使用。tlsx 是 ProjectDiscovery 出品的 TLS 探针工具。任何涉及 SSL/TLS 分析、证书信息收集、JARM 指纹的场景都应使用此技能" |
| 243 | `tool-delivery` | `skills/tool-delivery/SKILL.md` | 241 | 8 | "向已控目标主机投递工具和文件的方法论。当你已经拿到 shell/webshell/RCE，需要把 fscan、frp、chisel、linpeas、mimikatz 等工具传到目标上执行时使用。覆盖 Linux 和 Windows 全平台文件传输手法（wget/curl/certutil/bitsadmin/PowerShell/python/nc/base64/SMB 等），包括为什么应该在目标机器上而非本地执行工具、如何应对无外网 |
| 244 | `uncover-search` | `skills/uncover-search/SKILL.md` | 50 | 8 | "使用 uncover 聚合查询网络空间搜索引擎。当需要从 Shodan/Censys/FOFA/Hunter/Quake/ZoomEye 等引擎快速发现暴露资产时使用。uncover 统一了多个搜索引擎的查询接口，一条命令查询多个引擎。任何涉及资产发现、互联网测绘、暴露面排查的场景都应使用此技能" |
| 245 | `vnc-pentesting` | `skills/vnc-pentesting/SKILL.md` | 159 | 8 | VNC 服务（5900/5901 端口）渗透测试方法论。涵盖 VNC 服务发现、密码爆破、无认证访问、VNC 密码文件解密、已知漏洞利用。 当 Agent 扫描发现 5800/5900/5901 端口开放、需要测试 VNC 认证强度、尝试无认证访问、或解密 VNC 密码文件时，触发此 Skill。 |
| 246 | `voip-pentesting` | `skills/voip-pentesting/SKILL.md` | 273 | 8 | VoIP/SIP 服务渗透测试方法论。涵盖 SIP 服务发现与枚举、SIP 认证攻击、通话劫持与窃听、SRTP 降级攻击、SIP 注册劫持、DoS 攻击、SRTP/ZRTP 安全分析。 当 Agent 扫描发现 SIP 端口 (5060/5061) 开放、需要测试 VoIP 基础设施安全、枚举 SIP 分机、或评估通话安全性时，触发此 Skill。 |
| 247 | `vuln-knowledge` | `skills/vuln-knowledge/SKILL.md` | 37 | 8 | "Known-vulnerability knowledge base (664 product entries: middleware, web, network devices, AI apps, cloud). Use after fingerprinting a product/version to read affected ranges, CVE ids, preconditions, exploitation steps |
| 248 | `waf-bypass-methodology` | `skills/waf-bypass-methodology/SKILL.md` | 89 | 8 | "WAF and filter bypass with encoding and payload mutation." |
| 249 | `web-vuln-scan` | `skills/web-vuln-scan/SKILL.md` | 94 | 8 | "Broad web vulnerability scan and triage of results into verified findings." |
| 250 | `webshell-deploy` | `skills/webshell-deploy/SKILL.md` | 148 | 8 | "Webshell 部署与利用方法论。当漏洞利用需要上传/写入 webshell 到目标服务器时使用。覆盖 JSP/PHP/ASPX webshell 生成、HTTP PUT 上传（含绕过技巧）、文件上传表单、日志注入+LFI 写入，以及 webshell 验证和利用。当发现文件上传漏洞、PUT 方法可用、LFI 可利用、或需要在目标部署持久化命令执行入口时，都应使用此 skill" |
| 251 | `webshell-management` | `skills/webshell-management/SKILL.md` | 174 | 8 | "Webshell 部署后的 CLI 交互与深度利用。当 webshell 已经上传成功、需要通过 curl/python 执行命令、传输文件、建立加密通信、绕过 disable_functions/open_basedir、或做权限维持时使用。本 skill 与 webshell-deploy 互补——deploy 负责生成和上传 webshell，本 skill 负责上传成功后的所有操作。纯命令行操作，不依赖 GUI 工具" |
| 252 | `websocket-attack` | `skills/websocket-attack/SKILL.md` | 81 | 8 | "WebSocket 安全测试。当目标使用 ws:// 或 wss:// 协议、页面 JS 中有 new WebSocket() 调用、或发现 101 Switching Protocols 响应时使用。覆盖 WS 劫持(CSWSH)、消息注入、认证绕过、信息泄露" |
| 253 | `wechat-miniprogram-pentesting` | `skills/wechat-miniprogram-pentesting/SKILL.md` | 133 | 8 | 微信小程序渗透测试方法论。覆盖 .wxapkg 解包与源码还原、前端代码审计（密钥硬编码/接口清单/加密逻辑）、接口越权（客户端可控状态位/ID 遍历/水平越权）、支付与业务逻辑、本地存储与 WebView、云开发与开放数据接口。当拿到小程序反编译产物、.wxapkg 包、AppID 或 #小程序:// 短链，需要测试其安全性时使用。 |
| 254 | `winrm-pentesting` | `skills/winrm-pentesting/SKILL.md` | 220 | 8 | WinRM 服务（5985/5986 端口）渗透测试方法论。涵盖 WinRM 服务发现、凭据测试（密码/哈希/Kerberos票据）、远程命令执行、Evil-WinRM 使用、横向移动。 当 Agent 扫描发现 5985 或 5986 端口开放、需要测试 WinRM 认证、执行远程命令、或进行 Windows 横向移动时，触发此 Skill。 |
| 255 | `wordlist-library` | `skills/wordlist-library/SKILL.md` | 36 | 8 | "Curated dictionaries for brute force, credential testing and discovery: passwords, usernames, credential pairs, device defaults, 19 service dictionary categories, subdomains, DNS resolvers, web directories, middleware/s |
| 256 | `xray-scan` | `skills/xray-scan/SKILL.md` | 92 | 8 | "使用 xray 进行 Web 漏洞自动化扫描。当需要对 Web 应用进行全面漏洞扫描（XSS/SQLi/命令注入/SSRF/XXE/路径穿越/文件上传/弱口令等）时使用。xray 是长亭科技出品的综合性 Web 安全评估工具，支持主动扫描、被动代理扫描、基础爬虫扫描三种模式，内置丰富的检测插件和社区 POC。任何涉及 xray 漏洞扫描、Web 安全评估、被动代理扫描的场景都应使用此技能" |
| 257 | `xslt-injection` | `skills/xslt-injection/SKILL.md` | 199 | 8 | "XSLT 注入测试方法论。当目标存在用户可控的 XSLT/样式表输入、XML 转换端点、报表生成器、XML→HTML 转换器时使用。覆盖处理器指纹识别(Xalan/Saxon/libxslt/MSXML)、XXE via XSLT(DTD外部实体)、document() SSRF/文件读取、EXSLT 文件写入、PHP php:function RCE、Java Saxon/Xalan 扩展 RCE、.NET msxsl:script |
| 258 | `xss-methodology` | `skills/xss-methodology/SKILL.md` | 65 | 8 | "XSS discovery and exploitation: reflected, stored, DOM and filter bypass." |
| 259 | `xxe-injection-methodology` | `skills/xxe-injection-methodology/SKILL.md` | 89 | 8 | "XXE file read, SSRF and out-of-band exfiltration." |
| 260 | `zombie-brute` | `skills/zombie-brute/SKILL.md` | 60 | 8 | "使用 zombie 进行多协议暴力破解。zombie 是 chainreactors 出品的高性能暴力破解工具，支持 SSH/FTP/MySQL/MSSQL/PostgreSQL/Redis/SMB/RDP/SNMP/LDAP/VNC 等 20+ 协议，内置智能字典生成和分布式模式。与 hydra 的区别：zombie 支持更多协议、更快的并发、以及基于规则的字典生成。当需要批量弱口令检测、凭据喷洒时使用此技能" |
