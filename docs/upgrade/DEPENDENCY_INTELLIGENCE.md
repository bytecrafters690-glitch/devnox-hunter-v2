# Dependency intelligence (Phase 3)

Date: 2026-11-21. Scope: `depscan/`, the `dependency_scan` and `ingest_sarif`
agent tools, their tests and documentation.

The Phase 3 goal was to extend the existing OSV-Scanner integration, not to add
a second scanner: verify and extend OSV/SARIF parsing, extract and score CVSS
v3 **and v4**, discover multiple manifests, make every outcome distinct and
honest (clean / found / failure / invalid / unsupported / incomplete), pin the
binary's integrity, and keep execution argv-only with bounded time and output.
No database table, column, migration or finding format was changed.

## 1. Baseline and gaps closed

The package already had: argv-only `exec.CommandContext`, filtered environment,
separate capped stdout/stderr, per-target timeouts, v1/v2 CLI shapes, OSV JSON
and SARIF parsing, CVSS v3.0/v3.1 scoring, and failure statuses that were never
merged into success.

Gaps addressed in this phase:

| Gap | Resolution |
| --- | --- |
| CVSS v4 vectors were preserved but not scored | Faithful port of the FIRST MacroVector algorithm, verified against the official JS on all 104,976 base vectors |
| No manifest discovery | `DiscoverManifests` with a conservative name/ecosystem table, skip rules, caps and truncation flag |
| An empty tree scanned as `no_vulnerabilities` | New `unsupported` status when zero packages and zero manifests were found |
| A mixed multi-target run was reported as a flat failure | New `incomplete` status with `partial: true`, failure-wins when nothing completed |
| A replaced binary would still run | Optional SHA-256 pin checked before execution |
| Unknown scanner majors were called with guessed flags | Only 1.x and 2.x are accepted |

## 2. Files

| File | Change |
| --- | --- |
| `depscan/cvss_v4.go` | New: CVSS v4.0 base scorer (EQ derivation, lookup, severity distance, max compositions) |
| `depscan/cvss_v4_table.go` | New, generated: the 270-entry official MacroVector lookup |
| `depscan/cvss_v4_test.go` | New: fixture test, known examples, malformed vectors |
| `depscan/cvss_v4_oracle_test.go` | New, environment-gated: exhaustive comparison with the official implementation |
| `depscan/testdata/cvss_v4_vectors.json` | New: one vector per reachable base MacroVector with oracle scores |
| `depscan/licenses/CVSS-v4-BSD-2-Clause.txt` | New: upstream license (BSD-2-Clause) |
| `depscan/manifests.go` | New: manifest discovery |
| `depscan/manifests_test.go` | New: discovery, skip, error and name-classification tests |
| `depscan/depscan.go` | Statuses `unsupported`/`incomplete`, `Outcome.Manifests`, docs |
| `depscan/osv.go` | v4 scoring wired into OSV severity; v4 preferred over v3; unparseable vectors preserved |
| `depscan/scanner.go` | Integrity pin, major-version gate, discovery, new aggregation, unknown-lockfile classification |
| `depscan/scanner_test.go` | Tests for unsupported, incomplete, pinning, major version; existing tests updated to include a manifest |
| `depscan/osv_test.go` | v4 fixture now asserted as scored |
| `agent/dependency_scan_tool.go` | `manifests` in output, updated status/Returns description, CVSS version in finding text |
| `agent/dependency_scan_tool_test.go` | Tests for unsupported, manifest listing, incomplete-not-recorded |
| `docs/dependency-scanning.md` | Status model, v4 scoring, integrity pin, limitations |
| `docs/upgrade/SECURITY_HARDENING.md` | Phase 3 hardening summary |
| `.env.example` | `ARTEX_OSV_SCANNER_SHA256` documented |

No existing status string, field, tool parameter or finding field was removed or
renamed. The two new statuses are additive; callers that already treat anything
other than `no_vulnerabilities`/`vulnerabilities_found` as "not a success"
behave correctly without changes (that is exactly what `scanCompleted` does).

## 3. CVSS v4.0 base scoring

### Why a faithful port, not an approximation

CVSS v4.0 has no closed-form formula. FIRST publishes a MacroVector lookup
table and a severity-distance interpolation over published max-composition
tables. Inventing or interpolating a formula would produce scores that disagree
with every calculator in use, so the implementation is a direct port of the
official reference:

1. Derive EQ1–EQ6. For a base vector the specification defaults apply:
   `E=A`, `CR=IR=AR=H`, `MSI=SI`, `MSA=SA`. With `E=A`, EQ5 is always 0; with
   all three security requirements `H`, EQ6 collapses to "any base impact H".
2. Look up the MacroVector score (270 entries).
3. Find the next-lower MacroVector per EQ (EQ3/EQ6 share a step; the `00`
   case has two paths and takes the higher one).
4. Try the published highest-severity compositions in order; reject any
   composition where a selected metric is above the composition's value.
5. Sum severity distances per EQ, normalize by each EQ's published maximum,
   average over the existing lower MacroVectors, subtract, clamp to 0–10 and
   round to one decimal.

Base-only metrics are scored; threat and environmental metrics in an advisory
vector are ignored for the base score, exactly as the specification defines.
A vector that lacks a base metric, carries an invalid value, uses `S` for base
SI/SA, or lacks the `CVSS:4.0/` prefix is rejected (the severity falls back to
an advisory label rather than a fabricated number).

### Verification

The Go scorer was compared with the official `cvss_score.js` /
`cvss_lookup.js` / `max_severity.js` / `max_composed.js` over **all 104,976
CVSS v4.0 base vectors**. Result: **zero mismatches**. The exhaustive harness is
`TestCVSSV4OracleExhaustive`; it skips unless `CVSS_V4_ORACLE` points at the
oracle JSON, so CI does not need Node. The committed
`testdata/cvss_v4_vectors.json` pins one vector per reachable MacroVector
(36) with scores produced by the official implementation, plus four known
reference vectors in `TestCVSSV4KnownExamples` (9.3 critical, 0 none, 1.0 low,
and a vector with threat/environmental metrics proving the base score is
unchanged).

Attribution: the lookup and composition tables are from the FIRST CVSS v4.0
calculator, Copyright (c) 2023 FIRST.ORG, Inc., Red Hat, and contributors,
BSD-2-Clause (`depscan/licenses/CVSS-v4-BSD-2-Clause.txt`). This is compatible
with DEVNOX HUNTER's AGPL-3.0. The generated Go table header names the source.

### Precedence

When an advisory carries both v4 and v3:

1. CVSS v4.0 (scored),
2. CVSS v3.0/v3.1 (scored),
3. a numeric score,
4. the GHSA `database_specific.severity` label,
5. `unknown`.

The chosen vector, version and score are always stored in the finding evidence,
so the decision is auditable. Ratings use the common bands
(`critical ≥ 9.0`, `high ≥ 7.0`, `medium ≥ 4.0`, `low > 0`, `none = 0`), which
both standards share.

## 4. Manifest discovery

`DiscoverManifests(dir)` walks the scan root and returns recognized manifests
and lockfiles relative to that root, slash-separated for stable output.

| Ecosystem | Names |
| --- | --- |
| npm | `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml`, `package.json` |
| Go | `go.mod`, `go.sum` |
| PyPI | `Pipfile`, `Pipfile.lock`, `poetry.lock`, `uv.lock`, `pylock.toml`, `requirements*.txt` |
| RubyGems | `Gemfile`, `Gemfile.lock` |
| crates.io | `Cargo.toml`, `Cargo.lock` |
| Packagist | `composer.json`, `composer.lock` |
| Maven | `pom.xml`, `gradle.lockfile` |
| NuGet | `packages.lock.json`, `packages.config`, `project.assets.json` |
| Pub | `pubspec.yaml`, `pubspec.lock` |
| Hex / SwiftURL / ConanCenter / Hackage | `mix.lock`, `Package.resolved`, `conan.lock`, `cabal.project.freeze`, `stack.yaml.lock` |

Skip rules: `.git`, `.hg`, `.svn`, `node_modules`, `bower_components`, `.venv`,
`venv`, `__pycache__`, `.next`, `.nuxt`, `.cache`, `.gradle`, `.m2`, `vendor`.
Bounds: 200,000 inspected entries and 5,000 results, with `Truncated` set when
either is reached. Unreadable entries are counted in `Skipped`; discovery never
fails the scan.

The scanner remains authoritative. Discovery only decides whether a completed
directory scan with zero packages is `unsupported` (nothing recognized) or
`no_vulnerabilities` (a recognized manifest was scanned and was clean).
Because the conversion requires **both** zero packages and zero discovered
manifests, an incomplete discovery list cannot turn a real clean scan into
`unsupported`. For an explicitly named lockfile, an unrecognized file name
with zero packages is `unsupported` per request. The tool result lists
`manifests`, `manifests_found` and `manifests_truncated` (first 100 shown).

## 5. Status model

| Status | Meaning | Findings recorded |
| --- | --- | --- |
| `no_vulnerabilities` | Completed; nothing found | n/a |
| `vulnerabilities_found` | Completed; vulnerabilities listed | Yes, scored ones |
| `failed` | Invocation failed (bad exit code, exit 1 with no listed vulnerabilities, start error) | No |
| `scanner_unavailable` | Binary missing, modified (pin mismatch), version unreadable, or major version unsupported | No |
| `invalid_output` | Exit 0/1 but stdout was not complete OSV JSON, or output exceeded the cap | No |
| `timeout` | Deadline expired; process terminated | No |
| `unsupported` | Completed but nothing analyzable (no recognized manifest), or the named file is not a manifest | No |
| `incomplete` | Some targets completed, others failed or were unsupported | No (partial results returned) |

Aggregation rules:

- Any failure plus any completed or unsupported target → `incomplete`,
  `partial: true`.
- All targets failed → the most severe failure
  (`scanner_unavailable` > `timeout` > `failed` > `invalid_output`).
- Completed plus unsupported (no failures) → `incomplete`.
- Only unsupported → `unsupported`.
- Only completed → `vulnerabilities_found` if any vulnerabilities, else
  `no_vulnerabilities`.

A run that exits 1 while listing no vulnerabilities is `failed`, never clean.
A directory scan with zero packages and zero manifests is `unsupported`, never
clean. Nothing is recorded unless the overall status is one of the two
completed successes; an `incomplete` run still returns the completed targets'
vulnerabilities for inspection.

## 6. Binary integrity pinning

- `Scanner.SHA256` (from `ARTEX_OSV_SCANNER_SHA256`) accepts 64 hex characters
  with an optional `sha256:` prefix, case-insensitive.
- `Check` hashes the resolved binary before running `--version`; a mismatch or
  malformed pin returns `scanner_unavailable` with both digests and the binary
  is never executed.
- The pin is optional (existing installs keep working), but recommended for
  production; it is documented in `.env.example` and
  `docs/dependency-scanning.md`.
- Major versions other than 1 and 2 are refused as unsupported.

## 7. Tests

`go test ./depscan/ -count=1` → **31 test functions, all pass** (one gated test
skips by default):

- CVSS v4: fixture over all 36 reachable MacroVectors, known examples,
  malformed-vector rejection, exhaustive oracle (skipped unless enabled).
- CVSS v3: existing scoring and malformed-vector tests unchanged.
- Discovery: classification, nested paths, skip directories, sorted output,
  bad roots, name classification (case-insensitive).
- Scanner: argv shape v1/v2, no-vulnerability with discovered manifests,
  unsupported (empty tree and unknown explicit lockfile), incomplete (failure
  mix), incomplete keeping completed-target findings partial, SHA-256 match /
  mismatch / malformed / never executes on mismatch, unsupported major version,
  plus all the pre-existing failure, timeout, truncation and environment tests.
- OSV: v4 fixture scored 9.3 critical with vector and version preserved.
- SARIF and environment tests unchanged.

`go test ./agent/ -run 'TestDependency|TestIngestSARIF|TestResolveDepPath'` →
all pass, including the new unsupported, manifest-listing and
incomplete-not-recorded tests. Recording itself still uses the shared
`RecordFinding` path; it is **not** claimed as verified here because this host
has no PostgreSQL (the existing DB test skips).

## 8. Non-goals and limits

- No scanner download, install or auto-update. The operator supplies the
  binary.
- No second scanner and no re-implementation of OSV's lockfile parsers; the
  discovery list is only for coverage reporting.
- No live vulnerability database fetch by DEVNOX HUNTER itself; OSV-Scanner manages its
  database, and `offline`/`download_offline_databases` keep their meaning.
- Threat and environmental CVSS v4 metrics are not applied to a base score;
  they are preserved only if the advisory vector contains them.
- Discovery cannot see manifests inside archives or outside the scan root, and
  it deliberately skips `vendor` and `node_modules`.
- The database-backed recording path remains unverified on this host.

## 9. Verification commands

```sh
go build ./...
go vet ./depscan ./agent
gofmt -l depscan agent
go test ./depscan/ -count=1 -v
go test ./agent/ -run 'TestDependency|TestIngestSARIF|TestResolveDepPath' -count=1
go test ./intercept -count=1          # target gate unaffected
# exhaustive CVSS v4 oracle (development check, needs Node once to build the JSON):
CVSS_V4_ORACLE=/path/to/cvss_v4_scores.json go test ./depscan/ -run TestCVSSV4OracleExhaustive -v
```
