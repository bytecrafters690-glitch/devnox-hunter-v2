# Dependency vulnerability scanning (OSV-Scanner)

DEVNOX HUNTER can scan a checked-out project for known vulnerabilities in its dependency
lockfiles and turn the results into ordinary DEVNOX HUNTER findings. The scanner is
[Google's official OSV-Scanner](https://github.com/google/osv-scanner); DEVNOX HUNTER
never bundles, downloads or installs it.

The integration consists of:

| Component | Location | Purpose |
| --- | --- | --- |
| `depscan` package | `depscan/` | Scanner adapter (`scanner.go`), OSV JSON parser (`osv.go`), SARIF parser (`sarif.go`), CVSS v3 and v4 base-score parsers (`cvss.go`, `cvss_v4.go`), manifest discovery (`manifests.go`). Standard library only. |
| `dependency_scan` tool | `agent/dependency_scan_tool.go` | Runs the scanner, records findings, returns a structured JSON summary. |
| `ingest_sarif` tool | `agent/dependency_scan_tool.go` | Imports an existing SARIF 2.x log (for example `osv-scanner --format sarif`) without re-running a scan. |

Both tools are bound by default to the **worker** and **pentest** agents. They
are also visible in the tool catalog, so they can be bound to other agents in
the UI.

## Install the scanner

The scanner must be a real OSV-Scanner binary on the machine that runs DEVNOX HUNTER
(or inside the container). Install it from an official source:

- **GitHub Releases** — download the archive for your platform from
  <https://github.com/google/osv-scanner/releases>, verify the published
  checksums/signatures for that release, and put the binary somewhere stable.
- **Go toolchain** — v2:
  `go install github.com/google/osv-scanner/v2/cmd/osv-scanner@latest`; v1:
  `go install github.com/google/osv-scanner/cmd/osv-scanner@latest`. A locally
  built binary from the official module is still verified by the version check
  at every scan.

Then point DEVNOX HUNTER at it (either works):

```sh
# explicit path (recommended: does not depend on the service's PATH)
ARTEX_OSV_SCANNER=/usr/local/bin/osv-scanner
# optional per-target timeout (Go duration; default 5m)
ARTEX_OSV_SCANNER_TIMEOUT=5m
# optional integrity pin: refuse to run a binary whose SHA-256 differs
ARTEX_OSV_SCANNER_SHA256=3f2c…64-hex-characters
```

If `ARTEX_OSV_SCANNER` is empty, DEVNOX HUNTER looks for `osv-scanner` on `PATH`. If the
binary is missing, every call returns `scanner_unavailable`; nothing else is
attempted.

The Docker image does not include the scanner. Either bind-mount an official
binary into the container and set `ARTEX_OSV_SCANNER` to that path in your
`.env`, or build a small derived image that `COPY`s the verified binary in.

Before each scan DEVNOX HUNTER runs `osv-scanner --version`, requires exit code 0 and a
parseable version, and uses the major version to choose the correct CLI shape
(v2 uses `scan source -r`, `--offline-vulnerabilities`; v1 uses the older
flat flags). Major versions other than 1 and 2 are refused as unsupported.
When `ARTEX_OSV_SCANNER_SHA256` is set, the binary file is hashed first and a
mismatch returns `scanner_unavailable` without executing it.

## Use it from an agent

The worker/pentest agent calls the tool itself. A human can ask it in plain
language, for example:

> Scan the project in `./repo` for vulnerable dependencies and record the
> scored results. Skip the offline database download.

or the tool can be invoked directly with its parameters:

```json
{
  "path": "repo",
  "offline": true,
  "download_offline_databases": false,
  "record_findings": true,
  "intent_id": 42
}
```

### `dependency_scan` parameters

| Parameter | Type | Default | Meaning |
| --- | --- | --- | --- |
| `path` | string | `"."` | Directory to scan recursively (relative to the run's working directory). |
| `lockfiles` | string[] | none | Explicit lockfiles relative to the working directory. When set, the directory is not scanned; each file is scanned in its own scanner invocation (max 50). Duplicate paths are removed. |
| `offline` | boolean | `false` | Use only the local vulnerability database. |
| `download_offline_databases` | boolean | `false` | Refresh the offline database first (needs network once). |
| `record_findings` | boolean | `true` | Write scored vulnerabilities as DEVNOX HUNTER findings. |
| `intent_id` | integer | none | Link recorded findings to the current intent. |

Paths are confined to the run's working directory. `..`, absolute paths
outside it, symlinks that resolve outside it, a non-directory `path`, and a
non-regular-file lockfile are refused before the scanner runs.

### Status values

`status` is always present and is the only thing callers should trust:

| Status | Meaning | Findings recorded? |
| --- | --- | --- |
| `no_vulnerabilities` | The scan completed and nothing was found. | n/a |
| `vulnerabilities_found` | The scan completed and listed vulnerabilities. | Yes (scored ones) |
| `failed` | The scanner ran but the invocation failed (unexpected exit code, exit 1 with an empty result, or a start error). | No |
| `scanner_unavailable` | Binary missing, not a regular file, modified (integrity pin mismatch), version unreadable, or major version unsupported. | No |
| `invalid_output` | Exit 0/1 but stdout was not valid OSV JSON, or output exceeded the 256 MiB cap. | No |
| `timeout` | The scan exceeded its timeout; the process was terminated. | No |
| `unsupported` | The scanner completed but found nothing it can analyze (no recognized manifest), or an explicitly named file is not a manifest it understands. | No |
| `incomplete` | Some targets completed and others failed or were unsupported. Completed-target results are still returned. | No |

A partial run is never reported as a success: when some lockfiles succeed and
one fails, the overall status is `incomplete`, `partial: true` is set, and
nothing is recorded. A run where every target failed keeps the most severe
failure status. A non-zero exit code other than 1 is a failure even when
stdout looks like valid JSON. In a directory scan, a completed scan that found
zero packages **and** zero recognized manifests is `unsupported`, not
`no_vulnerabilities`.

### Result shape

```json
{
  "status": "vulnerabilities_found",
  "status_reason": "the scan completed and vulnerabilities were found",
  "scanner_version": "2.3.8",
  "duration_ms": 812,
  "packages_scanned": 2,
  "manifests": [
    {"path": "go.mod", "ecosystem": "Go", "lockfile": false},
    {"path": "sub/package-lock.json", "ecosystem": "npm", "lockfile": true}
  ],
  "manifests_found": 2,
  "vulnerabilities_found": 3,
  "severity_counts": {"critical": 1, "high": 1, "medium": 0, "low": 0, "none": 0, "unknown": 1},
  "requests": [
    {"target": "/data/sessions/s1/repo", "status": "vulnerabilities_found", "exit_code": 1, "vulnerabilities": 3, "packages": 2, "duration_ms": 812}
  ],
  "vulnerabilities": [
    {
      "id": "GHSA-aaaa-bbbb-cccc",
      "aliases": ["CVE-2024-12345", "GO-2024-0001"],
      "cves": ["CVE-2024-12345"],
      "ghsas": ["GHSA-aaaa-bbbb-cccc"],
      "summary": "…",
      "severity": {
        "rating": "critical",
        "cvss_score": 9.8,
        "score_known": true,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "cvss_version": "3.1",
        "source": "cvss"
      },
      "packages": [
        {"name": "golang.org/x/text", "version": "0.3.0", "ecosystem": "Go",
         "source": "/data/sessions/s1/repo/go.mod",
         "fixed_versions": ["1.2.4"],
         "affected_ranges": ["SEMVER: >=0, fixed 1.2.4"]}
      ],
      "references": [{"type": "ADVISORY", "url": "https://…"}],
      "sources": ["/data/sessions/s1/repo/go.mod"]
    }
  ],
  "recorded_findings": 2,
  "existing_findings": 1,
  "unscored": ["GHSA-bbbb-cccc-dddd left-pad@1.0.0 (severity unknown)"]
}
```

- Identifiers: the advisory ID plus every CVE/GHSA alias the scanner reports.
- Package: name, ecosystem, installed version, lockfile source.
- Fixed versions and affected ranges come from the matching `affected` entry;
  a range is emitted as one interval per introduced→fixed/last_affected pair.
- `severity_counts` counts every returned vulnerability; unscored ones land in
  `unknown` (an explicit `none` rating lands in `none`).

## How severity is decided

DEVNOX HUNTER never invents a severity.

1. A **CVSS v4.0** vector is scored with the FIRST MacroVector algorithm
   (official lookup, severity-distance and max-composition tables, base
   metrics only). When an advisory carries both v4 and v3, v4 wins because it
   is the current standard; the chosen vector, version and score are always
   kept in the finding evidence.
2. A **CVSS v3.0/v3.1** vector is scored exactly with the FIRST specification
   (base metrics only, official Roundup).
3. With no CVSS vector, a numeric score is used.
4. All scored ratings use the same bands: `critical ≥ 9.0`, `high ≥ 7.0`,
   `medium ≥ 4.0`, `low > 0`, `none = 0`.
5. With no score, the GHSA advisory label (`database_specific.severity`) is
   mapped: `critical`, `high`, `moderate`/`medium` → `medium`, `low`, `none`.
6. A malformed vector is preserved verbatim as unscored (`source`
   `cvss_v4_unscored` / `cvss_v3_unscored`); no number is invented.
7. If none of the above exists the rating is `unknown`.

The v4 computation is verified against the official FIRST reference
implementation on all 104,976 CVSS v4.0 base vectors. The package embeds the
270-entry official lookup table and its tables are attributed in
`depscan/licenses/CVSS-v4-BSD-2-Clause.txt`.

DEVNOX HUNTER findings only accept `critical | high | medium | low`. An `unknown` or
`none` vulnerability is therefore **not written as a finding**; it is listed
under `unscored` in the tool result with a note, so the agent can review it and
report it manually if it matters. Nothing is silently dropped and no severity
is invented.

## Findings integration

Each scored vulnerability × package instance becomes one finding:

- `vulnclass`: `dependency`
- `name`: `Vulnerable dependency: <package>@<version> (<CVE or GHSA id>)`
- `severity`: the computed rating
- `summary`: package, advisory summary, rating and CVSS score
- `evidence`: advisory ID and aliases, package/ecosystem/version, lockfile
  source, fixed versions, affected ranges, CVSS vector and score, summary,
  details (bounded), up to 10 references
- `intent_id`: the supplied intent, else the tool's owning node
- `worker`: the calling agent

Re-running the same scan in the same task checks the exploration graph's
existing finding names and does not duplicate findings; the count is reported
as `existing_findings`. A single call records at most 200 findings; the
remainder is reported in `finding_errors`.

## SARIF import

`ingest_sarif` imports any SARIF 2.x producer, including
`osv-scanner scan source -r repo --format sarif > report.sarif`.

- `path` (required) is relative to the working directory; outside paths,
  symlinks/hard links and files over 256 MiB are refused.
- The rule id (`partialFingerprints`/`ruleId`), message, rule description,
  locations and tags (CVE/GHSA identifiers) are preserved.
- Severity prefers the numeric `security-severity` property (CVSS-style score)
  and falls back to the SARIF level: `error` → high, `warning` → medium,
  `note` → low, `none` → none.
- Results without a rule/result id are skipped and counted in `skipped`.
- Results with no severity are listed under `unscored` and not recorded.
- `status` is `imported` on success. An unreadable or invalid SARIF document
  is returned as a tool error, not as an empty successful import.

SARIF is producer-dependent: package name and fixed versions are only present
when the producer supplies them in rule/result properties. The OSV JSON path
(`dependency_scan`) carries richer metadata, so prefer it when a scan can be
run.

## Supported formats

- **Scanner output:** OSV-Scanner JSON (`--format json`), versions 1.x and 2.x
  CLI shapes. OSV-Scanner decides which lockfiles it understands; that set
  grows with the installed scanner version and is not duplicated in DEVNOX HUNTER.
- **Import:** SARIF 2.1.0 logs from any producer.
- The vendored module has no new dependencies; parsing is `encoding/json`.

## Security properties

- No shell: `exec.CommandContext` with an argv slice only.
- The scanner's environment is a filtered allowlist (PATH, temp/home, proxy
  variables, certificate locations). Unrelated secrets in the DEVNOX HUNTER process
  environment are not inherited.
- stdout and stderr are captured in separate, capped buffers (256 MiB stdout,
  64 KiB stderr). stderr is surfaced only for failed runs, sanitized and
  bounded.
- A per-target timeout applies (default 5 minutes per target, capped at 30
  minutes total); the process is killed on expiry and `cmd.WaitDelay` bounds
  the wait.
- Scan paths are validated against the run's working directory (no traversal,
  no symlink escape) before any process starts.
- The binary is never downloaded, and no install command is executed by the
  model. Version verification happens before every scan, and an optional
  SHA-256 pin refuses a modified binary before it is executed.

## Limitations

- The scanner binary is an external dependency; the Docker image and release
  archives do not include it.
- Manifest discovery is a conservative, fixed name list used for reporting and
  for the `unsupported` status. The scanner remains authoritative: a manifest
  the scanner supports but the list omits is still scanned, and discovery
  cannot itself cause a finding to be missed.
- Unscored/none vulnerabilities are not persisted as findings (see above).
- SARIF results carry less metadata than OSV JSON (package and fixed versions
  only when the producer includes them).
- Explicit lockfiles are scanned one invocation per file; a directory scan is
  a single invocation.
- The path check and the scanner run are two filesystem operations; a local
  attacker who can replace a directory with a symlink between them is outside
  the threat model (the same TOCTOU window as any external scanner
  invocation).
- Directory exclusion rules (`--config`) are not exposed as tool parameters;
  the scanner's default exclusions apply.

## Example workflows

**Scan a checked-out repository, record scored findings:**

```json
{"path": "repo", "offline": false}
```

**Scan only two lockfiles, without recording (review first):**

```json
{"lockfiles": ["repo/package-lock.json", "repo/go.mod"], "record_findings": false}
```

**Produce SARIF in Bash, then import it:**

```sh
osv-scanner scan source -r repo --format sarif > repo/osv.sarif
```

```json
{"path": "repo/osv.sarif", "intent_id": 17}
```

## Verification

```sh
go test ./depscan -v          # parser, CVSS, scanner classification (fake runner)
go test ./agent -run 'TestDependency|TestIngestSARIF|TestResolveDepPath' -count=1
go test ./intercept -count=1  # target gate must not read targets from these tools
go build ./...
```

The scanner tests use an injected fake `Runner`, so they do not need a real
OSV-Scanner binary or network access. To smoke-test with a real binary:

```sh
ARTEX_OSV_SCANNER=/path/to/osv-scanner ./artex   # then call dependency_scan on a small repo
```
