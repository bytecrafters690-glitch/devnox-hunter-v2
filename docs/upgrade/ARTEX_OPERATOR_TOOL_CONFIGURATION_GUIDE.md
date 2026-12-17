# DEVNOX HUNTER Advanced Tools — Operator Configuration Guide

This guide is for the DEVNOX HUNTER operator. It covers enabling, configuring, probing
and running the fourteen advanced tools/modules, the dashboard scope model, the
two operations that need explicit operator action (hydra authorization and
Starkiller GUI launch), environment overrides and troubleshooting.

Related documents:

- [`ARTEX_ADVANCED_TOOLING_REPORT.md`](ARTEX_ADVANCED_TOOLING_REPORT.md) — what
  was built and verification status
- [`ARTEX_DOCKER_TOOL_INVENTORY.md`](ARTEX_DOCKER_TOOL_INVENTORY.md) — installed
  versions, sources, checksums, licenses, sizes
- [`ARTEX_TOOL_INTEGRATION_MATRIX.md`](ARTEX_TOOL_INTEGRATION_MATRIX.md) —
  per-tool operations, kinds, timeouts, parsers
- [`ARTEX_ADVANCED_TOOLS_API_REFERENCE.md`](ARTEX_ADVANCED_TOOLS_API_REFERENCE.md)
  — endpoint and payload reference

---

## 1. Where the controls are

Dashboard route: **System → Advanced Tools** (`/system/advanced-tools`).

At the top of the page a scope selector chooses:

| Scope | Meaning | Network operations |
|---|---|---|
| **System** | Installation-level checks and local analysis; history is global | Refused — there is no task gate to approve a target |
| **Task** | Runs are bound to a task; the target gate and scope apply | Allowed after per-host gate approval |

Each tool card shows:

- Name, category, pinned version, license, vendor
- **Enabled** switch (all fourteen are seeded enabled)
- Health badges: available/unavailable, version source, asset readiness
- Buttons: **Run**, **Health**, **Configure** and, for Starkiller, **Open GUI**
- A run-history table scoped to the selected task or system

---

## 2. Enable / disable and configure

**Configure** opens a dialog with only the tool's allow-listed
`config_fields`. Typical keys:

| Tool | Configurable keys |
|---|---|
| nuclei_templates | `templates_dir`, `binary_path` |
| osv_scanner | `binary_path` |
| seclists | `root_dir` |
| kiterunner | `binary_path` |
| jwt_tool | `binary_path` |
| testssl | `binary_path` |
| masscan | `binary_path` |
| hydra | `binary_path` |
| ghidra | `binary_path` |
| metasploit | `binary_path` |
| routersploit | `binary_path` |
| sliver | `binary_path`, `config_dir` |
| empire | `binary_path`, `api_url` |
| starkiller | `dist_dir` |

Rules enforced by `PUT /api/advanced-tools/{tool}`:

- Unknown keys are rejected (400). There is no free-form environment editor.
- Values ≤ 2048 bytes each, ≤ 32 keys, no NUL/CR/LF.
- Secret-marked fields are masked as `[stored]` in every response.
- Disabling a tool makes every run fail admission (403 task / 409 system).

Disabling a tool does **not** uninstall it, delete its config, or remove history.
Re-enabling restores availability immediately. The seed migration uses
`ON CONFLICT DO NOTHING`, so upgrades never flip an operator's choice.

---

## 3. Health probe

**Health** runs the probe described in the API reference §3.4. Read it as:

| Field | Operator action |
|---|---|
| `available: false` + "executable not found" | Check the image build or set `binary_path` / the `ARTEX_*_BIN` env var |
| `assets[].available: false` | Check the mounted path (`templates_dir`, `root_dir`, `dist_dir`) |
| `version_source: pinned` | The binary did not answer `--version`; version comes from the pinned build file. Not fatal |
| `version_source: file` | Same idea, read from a version file written at build time |
| `limitations: CAP_NET_RAW is not available` | masscan scans will be `rejected` with `privilege_required` |
| `error: version probe failed` | The binary exists but hung/failed; verify it runs as the executor user |

The probe runs with a 10-second timeout and never mutates state.

---

## 4. Running an operation

1. Choose scope (System or Task) and, for tasks, the task.
2. Click **Run** on a tool card.
3. Pick the operation. The dialog renders the operation's JSON Schema as fields
   with hints, its timeout, and a privilege/authorization notice where relevant.
4. Submit.

What happens:

- Input is validated (types, required keys, ranges, path confinement).
- Network operations require a task and pass the target gate for each declared
  URL/host **before** anything is planned or persisted.
- The run is written to `tool_runs` and launched with the operation's timeout.
- Output is captured (stdout/stderr/exit code), redacted, parsed by the tool's
  adapter, and stored as summary + observations.
- **Results are observations, not findings.** Confirmed issues must be reported
  through the normal finding workflow; nothing in this page creates a finding.

History/detail:

- The table lists recent runs (default 50) with status, duration and target.
- **Detail** shows the exact argv, structured summary, observations and
  bounded stdout/stderr.
- **Cancel** stops a running process and marks the row `cancelled`; a late
  completion cannot overwrite it.

Dedup: submitting the same tool + operation + canonical input while an
identical run is active returns the existing run (`deduplicated: true`) instead
of starting a second process.

---

## 5. Hydra — explicit authorization ("authorized authentication security testing")

Hydra is the only operation with `requires_authorization: true` and
`agent_allowed: false`.

Operator checklist before running:

1. You have written authorization to test authentication against the target.
2. The task's scope includes the target host and the target gate approves it.
3. You supply the username list and password list (from SecLists or your own
   workspace files).
4. You tick the **authorization** checkbox in the Run dialog
   (`"authorize": true`).

Without the flag the run is refused at admission (403 task / 409 system), before
any row is written. Agents cannot dispatch hydra at all — refused both in the
agent tool and again in the server runner. Stored results list usernames/hosts
with passwords redacted.

Hydra never runs in System scope because every hydra operation is a network
operation and network operations need a task gate.

---

## 6. Sliver client configuration

Sliver runs **only** as `sliver-client version` and `config_status` — there is
no operator, listener, implant, session or payload operation in DEVNOX HUNTER.

- `config_status` reads the client config directory and reports **profile names
  and file sizes only**; it does not print tokens or connect to a server.
- Default directory is `~/.sliver-client` for the process user. In Docker the
  compose file mounts the named volume `advtool-sliver` at
  `/root/.sliver-client`, so operator-managed client profiles survive container
  recreation.
- To point at a different directory, set `config_dir` in the tool config.
- An absent directory is reported as a limitation, not an error.

You provision the client config yourself if you want a live client connection;
DEVNOX HUNTER does not generate or install one.

---

## 7. Empire API status

Empire is installed and probed via `empire-server --help` (version). The
`api_status` operation checks an operator-supplied REST endpoint:

- Set `api_url` in the Empire tool config, e.g.
  `https://empire.example:1337`.
- The operation reports configured/reachable and the HTTP status.
- **Boundary:** this check uses the process's default HTTP client, not the
  task's egress proxy. Only point it at an endpoint you intend DEVNOX HUNTER to reach
  directly.
- No listener, stager, agent or module execution operation exists.

Empire itself must be started by the operator (compose or manually); DEVNOX HUNTER does
not auto-start it. `empire-server` is in the image at `/opt/empire` with its own
venv symlinked to `/usr/local/bin/empire-server`.

---

## 8. Starkiller GUI

Starkiller is the Empire web UI, served by DEVNOX HUNTER as a static build under
`/starkiller/`.

Flow:

1. Ensure the **starkiller** tool is enabled and `dist_dir` points at the built
   GUI (`/opt/starkiller/dist` in the image).
2. Click **Open GUI**. The dashboard calls
   `GET /api/advanced-tools/starkiller/launch`, receives a URL containing a
   single-use ticket valid for 90 seconds, and opens it.
3. The server exchanges the ticket for a session and sets an `HttpOnly` cookie
   `artex_sk` (2 hours). The ticket is consumed; it cannot be replayed.

Notes:

- No API token is ever placed in a URL, and the cookie is not sent to `/api`.
- The GUI is a static asset bundle; it is not wired to DEVNOX HUNTER auth or task data.
- If the launch returns 409, the tool is disabled or `dist_dir` is missing —
  check **Health**.

---

## 9. Environment variables

Image defaults are set in the Dockerfile; every binary has an override.

### Asset directories

| Variable | Default | Used by |
|---|---|---|
| `ARTEX_NUCLEI_TEMPLATES` | `/opt/nuclei-templates` | nuclei_templates (`templates_dir` overrides) |
| `ARTEX_SECLISTS_DIR` | `/opt/seclists` | seclists (`root_dir` overrides) |
| `ARTEX_STARKILLER_DIR` | `/opt/starkiller/dist` | starkiller (`dist_dir` overrides) |

### Binary overrides

| Variable | Tool |
|---|---|
| `ARTEX_NUCLEI_BIN` | nuclei |
| `ARTEX_OSV_SCANNER` | osv-scanner |
| `ARTEX_KITERUNNER_BIN` | kr |
| `ARTEX_JWT_TOOL_BIN` | jwt_tool |
| `ARTEX_TESTSSL_BIN` | testssl.sh |
| `ARTEX_MASSCAN_BIN` | masscan |
| `ARTEX_HYDRA_BIN` | hydra |
| `ARTEX_GHIDRA_ANALYZE` | ghidra-analyze wrapper |
| `ARTEX_MSFCONSOLE_BIN` | msfconsole |
| `ARTEX_ROUTERSPLOIT_BIN` | rsf |
| `ARTEX_SLIVER_BIN` | sliver-client |
| `ARTEX_EMPIRE_BIN` | empire-server |

Precedence: dashboard config → environment variable → `PATH` lookup →
default paths. All are documented in `.env.example` under "Advanced toolchain
(optional)".

---

## 10. Privileges and capabilities

DEVNOX HUNTER does **not** add Linux capabilities for these tools, and the runtime has
no setuid/setgid binaries (stripped after install) and keeps
`no-new-privileges`.

- **masscan** needs `CAP_NET_RAW`. Without it, `scan` is persisted as
  `rejected` with `privilege_required`. Health shows the limitation and
  suggests nmap TCP connect scans as an alternative.
- If your deployment deliberately grants `CAP_NET_RAW`, that is an explicit
  operator decision outside DEVNOX HUNTER's defaults; DEVNOX HUNTER neither requires nor
  recommends weakening the container.
- hydra, nuclei, kiterunner, testssl and the local tools need no elevated
  privilege.
- Ghidra needs only its bundled JDK 25 (installed in the image).

---

## 11. Persistence and upgrade safety

| Data | Location |
|---|---|
| Enable flags + config | PostgreSQL `tool_modules` |
| Run history (including sandbox outputs) | PostgreSQL `tool_runs` |
| Task-scoped working files | Task run directory under `data/` |
| Sliver client profiles | `advtool-sliver` volume |
| JWT/password/token material | unchanged keys handling — do not overwrite |

Upgrades are additive: migration 0013 only creates tables and seeds rows with
`ON CONFLICT DO NOTHING`. No existing table, campaign, task, finding or evidence
is modified. Do not reset PostgreSQL; tool state is designed to survive
restarts, and interrupted runs are swept to `failed` at startup.

---

## 12. Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| Run refused with "the tool is disabled" | Tool switch off | Enable it in Configure |
| Run refused "network operations need a task" | System scope used for a network op | Switch to Task scope |
| Run refused with gate/scope text | Target outside task scope | Add the host to the task scope |
| `rejected` + `privilege_required` | masscan without CAP_NET_RAW | Use nmap connect scans or accept no port scanning |
| 409 on Starkiller launch | GUI build missing/disabled | Check `dist_dir` and Health |
| Health `available: false` | Binary or asset missing | Check image build; set `binary_path`/env |
| `version_source: pinned` only | Binary did not answer `--version` | Usually benign; confirm the binary runs |
| hydra checkbox missing/refused | Operation requires authorization | Tick the authorization checkbox in Task scope |
| Duplicate submit returns 200 | Active identical run | Read the returned run; cancel it to resubmit |
| Cancel leaves `cancelled` but process output later | Expected | Late finish cannot overwrite; row stays `cancelled` |

Logs use the `[advanced-tools]` prefix for admission, start, finish and sweep
events.

---

## 13. Verification status

| Item | Status |
|---|---|
| Page reachable in static export (`/system/advanced-tools`) | PASS |
| Config validation, masking, enable/disable persistence | PASS (server tests) |
| Health probe semantics | PASS (source + tests) |
| Hydra authorization refusal paths | PASS (server + agent tests) |
| Starkiller ticket/session flow | PASS (server test) |
| Cancel/dedup/timeout semantics | PASS (code + tests) |
| Operator walk-through with a live Docker image | **NOT RUN** — Docker unavailable on this host |
| Live hydra/masscan/network run | **NOT RUN** — no Docker, no privileges |

The steps in this guide were verified against source and automated tests. They
have **not** been executed end-to-end against the built image on this machine.

---

## Roman Urdu khulasa

- Advanced Tools page **System → Advanced Tools** par hai; wahan System ya Task
  scope choose hota hai. System scope me local/status cheezein chalti hain,
  network operations ke liye Task zaroori hai taake target gate lage.
- Tamam 14 tools default me enabled hain. Configure dialog sirf allow-listed
  keys dikhata hai; secret values `[stored]` dikhti hain. Disable karne se tool
  install rehta hai, sirf runs refuse hote hain.
- Health se binary, version aur asset directories ka status milta hai.
- Hydra sirf Task scope me, target gate pass hone ke baad aur authorization
  checkbox tick karne par chalta hai; agent ise chala hi nahi sakta.
- Sliver sirf version/config_status dikhata hai (profile names/sizes), koi
  listener ya session nahi. Empire ka api_status operator ke diye hue URL ko
  check karta hai (task egress proxy bypass karta hai).
- Starkiller 90-second ticket aur 2-ghante cookie se khulta hai; URL me token
  nahi rehta.
- masscan ko CAP_NET_RAW chahiye; DEVNOX HUNTER khud koi capability add nahi karta, is
  liye bina raw socket ke scan `privilege_required` ke sath rejected hota hai.
- Tamam steps source aur automated tests se verify hain; Docker na hone ki wajah
  se live image walk-through aur asli network runs **NOT RUN** hain.
