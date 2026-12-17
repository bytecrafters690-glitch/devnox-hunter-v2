# Phase 2 — Secret intelligence engine

Status: implemented. Package `secretscan/`, tool `secret_scan`, corpus
`secretscan/rules.json` with attribution in `secretscan/RULES_NOTICE.md`.
Additive only: no existing table, column, API or tool was removed or renamed,
and no dependency was added.

## 1. Why

A checked-out project is part of the attack surface: a `.env`, a CI file, a
backup or a key checked into the repository turns a low finding into an
account takeover. The platform previously had no deterministic way to find those
values, and the one thing a scanner must never do is hand a live credential to a
model, a log or a database row.

Phase 2 adds a local scanner whose output is redacted at the point of detection,
plus a tool that records what it found without ever holding the value.

## 2. Rule corpus

| | |
| --- | --- |
| Source | Ghost Security Poltergeist, commit `20d3fa3691e53ee034e9e209fccaa5e9df7916eb` |
| License | Apache-2.0 (compatible with this repository's AGPL-3.0) |
| Imported | 49 patterns from 19 files: pattern data only — no upstream code, no test tokens, no Vectorscan |
| Attribution | [`secretscan/RULES_NOTICE.md`](../../secretscan/RULES_NOTICE.md), full license at `secretscan/licenses/Apache-2.0.txt` |

Coverage: AWS access keys/session tokens/Bedrock/CloudWatch/Mantle, GitHub
(classic and fine-grained PATs, OAuth, app tokens, client secrets), GitLab,
Slack, Stripe, Google Cloud, OpenAI, Anthropic, SendGrid, npm, PyPI, Telegram,
PostgreSQL and MySQL connection strings, Twilio, Mailgun, PEM private keys
(certificate and SSH), and generic token/secret/password/JWT assignments.

The corpus is compiled at load time. A pattern that does not compile under Go's
`regexp` is a startup error, never a silent miss. `RuleCount` pins the expected
size, so a corpus change is deliberate and reviewed.

### Free-spacing conversion

Poltergeist writes most patterns with PCRE's `(?x)` flag, which Go does not
support. Those patterns are normalised by a faithful port of upstream's own
`NormalizeExtendedRegex`: the flag is removed and whitespace and `#` comments
outside character classes are dropped, while escapes and character classes are
preserved. Patterns without the flag are copied byte for byte — the `cert` and
`ssh` rules carry literal spaces (`-----BEGIN PRIVATE KEY-----`), and stripping
them made those rules dead. `TestPrivateKeyRulesMatchPEMHeaders` pins this.

## 3. Pipeline

```text
directory walk
  ├─ VCS/vendor directories skipped (.git, node_modules, .venv, .next, …)
  ├─ non-regular entries skipped (fifos, sockets, symlinks, devices)
  ├─ binary extensions skipped (.png, .zip, .pcap, .exe, …)
  ├─ file > 2 MiB skipped
  ├─ NUL byte in the first 8 KiB → binary, skipped
  └─ read fully into memory (bounded by the size cap)

per file
  ├─ every rule's pattern, at most 200 matches per rule per file
  ├─ capture group 1 is the secret (whole match for a rule without one)
  ├─ Shannon entropy < the rule's threshold → dropped
  ├─ duplicate (rule id + salted value hash) in this file → dropped
  └─ generic rule whose span overlaps a specific rule's span → dropped

bounds
  ├─ 20 000 candidate files per scan (then truncated)
  ├─ 500 findings per scan (then truncated)
  └─ 2 MiB per file
```

The generic-rule suppression matters: `AWS_SECRET_ACCESS_KEY=<value>` matches
both the AWS rule and the generic secret rule. One credential is reported once,
by the rule that names it, so counts and recorded findings stay honest.

## 4. Redaction and de-duplication

Every rule declares `redact: [head, tail]`, the number of leading and trailing
characters that stay visible. The scanner keeps exactly those and replaces the
middle with `…`; the evidence line repeats the same rendering. A value too short
to leave a middle shows at most two leading characters.

The evidence excerpt is rendered after all matches for a file are known: the
line a finding sits on may hold a second credential, so every reported span on
that line is masked — the finding's own span with its redaction, the others with
`…`. Without this, an AWS key's excerpt would have carried a GitHub token that
sits on the same line.

De-duplication uses `sha256("artex-secret:" + value)` — salted so the digest
cannot be looked up in a precomputed table of candidate secrets. The hash lets a
later scan recognise an unchanged value without storing it.

The raw value exists only inside the scan buffer. It is not put in a `Finding`,
not logged, not returned by the tool and not written to the database. The scanned
files are not modified: remediation (removing the value, rotating the credential)
is a human or agent action, not a side effect of scanning.

## 5. Severity and confidence

Upstream rules carry no severity, so the table is DEVNOX HUNTER's and fixed in code:

| Rule | Severity |
| --- | --- |
| `ghost.cert.*`, `ghost.ssh.*` (private keys) | critical |
| name or description names an admin or private credential | critical |
| webhook secret | medium |
| generic token/secret/password/JWT | low |
| every other provider credential | high |

Confidence is static as well: 0.9 for a provider-specific rule, 0.5 for a
generic one. Neither value is produced by an LLM, and nothing in the scan calls
a model.

## 6. The `secret_scan` tool

```json
{
  "path": ".",
  "record_findings": true,
  "intent_id": 0
}
```

- `path` is a directory relative to the run's working directory (default `.`).
  Resolution is the same as `dependency_scan`: lexical confinement through the
  run root, symlinks resolved, then required to stay inside the working
  directory. A symlink inside the tree that points out of it is skipped by the
  walk (it is not a regular entry), and the scan root itself cannot be such a
  link.
- `record_findings` (default true) writes one finding per hit with vulnclass
  `secret`, severity from the table, and evidence containing the rule id and
  source, location, redacted value, salted hash, entropy, confidence and the
  masked line. The name is `Exposed credential: <rule> in <file>:<line>`, so the
  value never reaches a graph node title.
- `intent_id` links the findings to the current intent; the planner is woken the
  same way `dependency_scan` wakes it.
- Recording is idempotent per finding name; a re-run reports
  `existing_findings` instead of duplicating. At most 200 findings are recorded
  per call and 200 are echoed.

Status is `no_secrets` or `secrets_found` — both mean the scan completed. A bad
path is an error result, never a clean scan. `truncated` is set when a cap
stopped the walk.

The tool is registered for the worker and the pentest agent, seeded into the tool
catalog (so an existing database receives the row on startup, first-insert
only), included in the tool-RAG core set, and listed in the target gate's
no-target tools: a path on disk is not a network connection.

## 7. What this phase deliberately does not do

- **No live validation of a found credential.** The scanner does not call AWS,
  GitHub or any provider to prove a key works. That would be an outbound
  connection with a real credential — outside the scope of a local scan. The
  agent may propose validation to the operator with `ask_operator`; it must not
  do so on its own.
- **No AI classification.** Severity is the fixed table above. There is no model
  call, so there is nothing to enable or consent-gate; the plan's "AI
  classification off by default" is satisfied by having none.
- **No rewriting of scanned files and no automatic rotation.**
- **No coverage of binary formats or archives.** A secret inside a `.pcap`,
  `.zip` or a compiled binary is not found; those extensions are skipped.
- **Rule corpus is a curated subset**, not all of Poltergeist. A provider that
  is missing from the table above is not detected by name (a generic assignment
  may still match it).

## 8. Tests

`go test ./secretscan/` (all pass):

| Test | Proves |
| --- | --- |
| `TestCorpusLoads` | 49 unique rules compile, every rule names its upstream file and the pinned commit, license recorded |
| `TestPrivateKeyRulesMatchPEMHeaders` | PKCS#8, RSA and OpenSSH headers match; severity critical; body redacted |
| `TestFindsAWSKeyAndRedacts` | rule id, file, line and column; `[4,4]` head/tail; salted hash; evidence carries the redaction, not the value; severity and entropy |
| `TestEntropyGateRejectsLowEntropyValue` | a low-entropy value is dropped at the rule threshold; a high-entropy one is kept |
| `TestDedupSameRuleAndSecret` | the same value twice is one finding; distinct values are two |
| `TestScanDirSkipsBinaryLargeAndVendorDirs` | vendor dir, binary content and oversized file are skipped and counted; report holds no raw value |
| `TestScanDirRelativePathsRespectSymlinkFreeWalk` | reported paths are relative to the scan root; counters are exact |
| `TestScanDirCancelledContext` | a cancelled scan returns `context.Canceled`, not a clean result |
| `TestMaxFindingsCap` | the finding cap stops the walk and marks the report truncated |
| `TestSeverityTable` | the fixed severity mapping |
| `TestScanFileRejectsNonRegular` | a directory is not scanned as a file |
| `TestEvidenceMasksCoLocatedSecrets` | two credentials on one line: neither excerpt leaks the other |
| `TestNoRawSecretInJSON` | marshalled findings contain neither the value nor an unsalted digest |

`go test ./agent/`:

| Test | Proves |
| --- | --- |
| `TestSecretScanSeededForWorkerAndPentest` | the tool is in the catalog for worker and pentest with a description and schema |
| `TestSecretScanToolReportsRedactedFindings` | end-to-end scan through the tool: status, count, rule, path relative to the working directory, severity; the result text does not contain the value |
| `TestSecretScanToolCleanTree` | a clean tree reports `no_secrets` |
| `TestSecretScanToolRefusesOutsidePath` | `../keys` and an absolute path outside the run are refused |
| `TestSecretFindingTextNeverCarriesTheValue` | finding name, summary and evidence never contain the raw value and do contain the salted hash |

Database-backed finding admission is exercised by the existing
`db.TestRecordFindingDedupAdmission` and is skipped on a host without
PostgreSQL; `secret_scan` uses the same recorder path as `dependency_scan`.

## 9. Limitations

- Entropy thresholds are upstream's and fixed; a deliberately low-entropy secret
  that still meets a provider's format is caught by the provider rule only if the
  provider rule has no entropy gate or a lower one.
- A rule match is a candidate, not proof that the credential is live. Treat every
  hit as "a credential-shaped value is exposed" until the operator confirms it.
- The scan reads whole files up to 2 MiB; a very large repository takes time in
  proportion to the files that pass the filters, and the walk is cancelled by the
  tool context.
- Reported lines are capped at 300 runes and 4 KiB of source, so a minified file
  yields a short excerpt rather than the full line.
