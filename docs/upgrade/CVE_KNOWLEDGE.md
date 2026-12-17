# Curated CVE knowledge chains (Phase 7)

Phase 7 adds a reviewed, compiled-in vulnerability knowledge layer. It answers
"which known CVEs plausibly apply to what this task has already recorded, and
what is the safe next step" — without downloading anything, executing any
third-party code, or letting the model decide an outcome.

The layer only produces **leads**. A lead becomes a finding only through
`report_finding`, and becomes a verified finding only through `verify_finding`
(the Phase 1 deterministic engine). `cve_lookup` itself sends no traffic,
records no finding and changes no state.

## Components

| File | Role |
| --- | --- |
| `cvekb/corpus.json` | Reviewed corpus: 11 entries, version `2026.11.21-1`, embedded with `//go:embed`. |
| `cvekb/cvekb.go` | Types, strict parse+validation, deterministic `Lookup`, check→`verify_finding` materialization. |
| `cvekb/version.go` | Version comparison and `InRange` (numeric/alpha tokens, trailing zeros, prerelease tags). |
| `db/cve_assets.go` | `AssetStore.CVEMatchInput`: one task's assets + CVE-carrying findings, bounded. |
| `agent/cve_knowledge_tool.go` | The read-only `cve_lookup` tool; loader injection for tests. |

The corpus digest (`SHA256()`), version and entry count are returned with every
lookup, so a result can be tied to the exact knowledge revision that produced
it.

## Corpus format

One JSON object per entry:

```json
{
  "cve": "CVE-2021-41773",
  "title": "Apache HTTP Server path traversal and RCE",
  "severity": "high",
  "product": {"key": "apache_http_server", "name": "Apache HTTP Server",
              "aliases": ["apache http server", "httpd", "apache/"]},
  "affected": [{"introduced": "2.4.49", "fixed": "2.4.50"}],
  "affected_note": "Only 2.4.49 is affected by this CVE; 2.4.50 fixed it incompletely.",
  "related": ["CVE-2021-42013"],
  "check": {
    "probe": "differential", "method": "GET",
    "path": "/cgi-bin/.%2e/.%2e/.%2e/.%2e/etc/passwd",
    "proof_contains": "root:x:0:0", "intrusive": true,
    "expected": "the server returns /etc/passwd contents"
  },
  "remediation": "Upgrade to 2.4.51 or later.",
  "references": ["https://nvd.nist.gov/vuln/detail/CVE-2021-41773", "..."]
}
```

An entry either carries a `check` (an automated safe probe) or a
`manual_review` paragraph explaining why no automated check is offered and what
a human should inspect. `Load()` validates every entry once:

- CVE id matches `^CVE-[0-9]{4}-[0-9]{4,}$`; no duplicate ids.
- Severity is `critical|high|medium|low`; title and remediation non-empty.
- Product key present, at least one alias, aliases are lowercase (matching is
  case-folded ahead of time so the alias list cannot silently never match).
- Each range is non-empty and ordered (`introduced < fixed`).
- `check` is nil **or** has a valid probe kind, an `expected` outcome, a path
  that starts with `/`, a valid method, and `oob` implies the `oob` flag.
- At least one `https://` reference. Unknown fields are rejected
  (`DisallowUnknownFields`), so a typo fails the build's test rather than
  silently dropping a constraint.

## Matching

`Lookup(corpus, assets, findings, filters)` is pure: same input, same sorted
output. Per entry:

1. **Findings first.** A recorded finding whose name contains the CVE id (for
   example an OSV/SARIF dependency finding) counts as evidence for the finding's
   assets (or for an asset-less match when the finding names no asset).
2. **Asset fingerprints.** For each asset, `productSignal` looks, in order, at
   `technologies`, `service_name`, `app_name`, `page_title`. The longest alias
   contained in the signal wins; the version is read from the text adjacent to
   the alias (`Apache/2.4.49 (Unix)` → `2.4.49`).
3. **Range evaluation.** With a numeric range and a readable version,
   `InRange` yields `affected`/`high` or `not_affected`/`high`. With no range
   (advisory fixed-build lists only) the status is `review`/`medium`; with a
   range but no readable version it is `review`/`low`.
4. **Conflict.** If a fingerprint says `not_affected` but a recorded finding
   names the CVE, the match becomes `affected`/`medium` with a reason that
   states the disagreement (different component or stale version string) rather
   than silently trusting either source.

`not_affected` matches are omitted by default (`include_not_affected` shows
them). Results are deduplicated by (CVE, asset), sorted by CVE then asset id,
and capped (default 20, hard cap 50) with a `truncated` flag.

## Handoff to verification

`checkResult` turns an entry's `check` into the exact input `verify_finding`
accepts:

```json
{
  "probe": "differential",
  "baseline": {"method": "GET", "url": "https://web.example/"},
  "test": {"method": "GET", "url": "https://web.example/cgi-bin/.../etc/passwd"},
  "proof_contains": "root:x:0:0"
}
```

- The base URL is the asset's own `http(s)` URL, else `https://<domain>`. A
  match with no usable base (finding-only) carries the template but no
  `verify_finding` input and no `target_url`.
- `requires_approval` is true when the probe is `intrusive` or `oob`. The
  approval flags (`approve_intrusive`, `approve_oob`) are **never** preset: the
  verification engine still refuses until a human approves and the operator
  passes the flag.
- Out-of-band checks carry `{{token}}` in the payload; the engine substitutes
  the per-run token and requires a configured callback endpoint.
- Manual-only entries (Struts2 RCE, Spring4Shell, Confluence OGNL, regreSSHion,
  TeamCity, Citrix, FortiOS, BIG-IP) carry **no payload** — only version and
  deployment-shape guidance, because those checks are destructive or need
  request shapes that cannot be generalized safely.

## Covered entries

| CVE | Product | Check |
| --- | --- | --- |
| CVE-2021-41773 | Apache httpd 2.4.49 | differential file read (intrusive) |
| CVE-2021-42013 | Apache httpd 2.4.50–2.4.51 | differential file read (intrusive) |
| CVE-2021-44228 | Log4j 2.0.0–2.15.0 | OOB JNDI header (oob, intrusive) |
| CVE-2017-5638 | Struts2 | manual only |
| CVE-2022-22965 | Spring Framework | manual only |
| CVE-2022-26134 | Confluence | manual only |
| CVE-2024-6387 | OpenSSH | manual only |
| CVE-2023-42793 | TeamCity | manual only |
| CVE-2019-19781 | Citrix ADC | manual only |
| CVE-2018-13379 | FortiOS SSL-VPN | manual only |
| CVE-2020-5902 | F5 BIG-IP | manual only |

## No-update and supply-chain policy

- The corpus is **compiled into the binary**. There is no fetch, no update
  endpoint, no signature to verify because nothing is downloaded.
- Entries contain no exploit code and no shell; a `check` is declarative
  request fields, rendered and sent by the Phase 1 engine through the target
  gate and egress governor.
- Changing knowledge is a code review: edit `corpus.json`, run the tests
  (`parse` validation runs at load), rebuild. `source` and `version` in the
  file record provenance.
- The model cannot add, edit or fetch entries; it can only query the compiled
  set. `cve_lookup` is read-only and is on the `intercept.noTargetTools`
  allowlist because it names no target of its own (the check it returns is a
  template for `verify_finding`, which is gated on its own).

## Security properties

- **Deterministic matching.** Version comparison is code; the model receives
  `status`, `confidence` and a reason, not the authority to decide them.
- **Leads, not findings.** `cve_lookup` never inserts a finding, changes a
  verification state or writes evidence.
- **No traffic.** No URL is connected to by this tool; the only network path it
  can suggest is re-executed by `verify_finding`, which re-gates every URL.
- **Approval preserved.** Intrusive/OOB templates leave approval to a human;
  the engine's refusal stays intact.
- **No secrets read.** `CVEMatchInput` reads asset fingerprint columns and
  finding id/name/class/asset_ids only.
- **Bounded.** 5,000 assets and 2,000 findings per task; 50 matches per call;
  the corpus is a fixed, small embedded file.
- **Honest gaps.** A `not_affected` verdict is shown only on request; a
  finding/fingerprint disagreement is surfaced, not hidden; "no match" is
  stated to mean "not in the curated set", never "the target is clean".

## Tests

`cvekb` (10 tests, all pass):

| Test | What it proves |
| --- | --- |
| `TestCompareOrdersVersions` | Ordering incl. prerelease, p-levels, trailing zeros. |
| `TestInRange` | Half-open ranges; unknown version/ranges are `known=false`. |
| `TestCorpusLoadsAndValidates` | The embedded corpus parses, has ≥10 entries, a digest, automated+manual entries. |
| `TestApacheVersionRangesAndChecks` | 2.4.49/2.4.50 affected, 2.4.51 not; check is differential with proof and no preset approval. |
| `TestLog4jMatchesWithOOBTemplate` | OOB template, `{{token}}`, domain-derived target. |
| `TestFindingNamesCVEWithoutAsset` | Finding-only match: template, no target/input. |
| `TestVersionUnknownIsReview` | Product present, no version/range → review. |
| `TestTomcatIsNotApacheHTTPD` | Alias precision (Tomcat ≠ httpd). |
| `TestFiltersAndLimit` | CVE/product filters, limit + truncated. |
| `TestLookupIsDeterministic` | Deep-equal runs, sorted output, OpenSSH match. |

`agent` (7 tests, all pass):

| Test | What it proves |
| --- | --- |
| `TestCVELookupSeededForPlanningAgents` | Bound to planner/mainagent/pentest, not worker; seed has desc+schema. |
| `TestCVELookupReturnsMatchesAndCorpus` | Corpus block, counts, Apache check without preset approval, finding-driven Log4j. |
| `TestCVELookupFindingOnlyMatchHasNoTarget` | No asset → no target/input. |
| `TestCVELookupRequiresTask` | Refuses outside a task. |
| `TestCVELookupWithoutStore` | Clear unavailable-store error. |
| `TestCVELookupReportsLoaderFailure` | Loader error is surfaced. |
| `TestCVELookupCVEAndProductFilters` | Filters; not_affected filtered by default. |

## Limitations

- The corpus is intentionally small and fixed: coverage is the 11 reviewed
  entries, not the CVE universe. Absence of a match is not evidence of safety.
- Version extraction relies on how the scanner recorded the fingerprint; an
  unusual string yields `review`, never a false `not_affected`.
- Dependency findings are matched by CVE id in the finding name; a dependency
  scanner that only records package/version without a CVE id will not match
  (that data remains available through the attack graph and fix planner).
- Only two entries offer automated checks (Apache file read, Log4j OOB); the
  rest are manual by design. Expanding automation is a review exercise, not a
  runtime download.
- The corpus is English-language and product-keyed; localized page titles may
  reduce fingerprint hits.
