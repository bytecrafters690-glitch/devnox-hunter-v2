# Third-party notice — secret detection rule corpus

`rules.json` in this directory contains 49 detection patterns derived from
**Poltergeist**, the secret scanner by Ghost Security.

| | |
| --- | --- |
| Upstream | https://github.com/ghostsecurity/poltergeist |
| Pinned commit | `20d3fa3691e53ee034e9e209fccaa5e9df7916eb` (2026-10-05) |
| License | Apache License 2.0 |
| Copyright | Copyright 2026 Ghost Security |
| License text | [`licenses/Apache-2.0.txt`](licenses/Apache-2.0.txt), copied verbatim from the upstream `LICENSE` file |

## What was imported

Pattern data only, from 19 files under `pkg/rules/` of the pinned commit:

```
aws github gitlab slack stripe google openai anthropic sendgrid npm
pypi telegram postgres mysql generic cert ssh twilio mailgun
```

For each rule, `rules.json` stores the upstream name, id, description, tags,
regular expression, `redact` bounds, `entropy` threshold and `refs`. The `source`
field of every rule names the upstream file and commit it came from.

## What was not imported

- No upstream Go source code (the loader, engine, CLI, classifier).
- No upstream test fixtures or test tokens. The tests in `secretscan_test.go`
  synthesise their own inputs.
- No Vectorscan / Hyperscan code, binaries or build flags. DEVNOX HUNTER scans with Go's
  `regexp` engine. The upstream `NOTICE` file (reproduced below) covers products
  that link Vectorscan; this repository does not, and no BSD-3-Clause code is
  present here.

Upstream `NOTICE`, for attribution:

```text
Poltergeist
Copyright 2026 Ghost Security

This product includes Vectorscan, a portable fork of Hyperscan:
- Vectorscan (https://github.com/VectorCamp/vectorscan)
  Licensed under the BSD 3-Clause License
  Based on Hyperscan (https://github.com/intel/hyperscan)
  developed by Intel Corporation
```

## Changes made

1. **Encoding.** The YAML files were converted to one JSON document. Fields are
   copied unchanged except as noted below.
2. **Free-spacing conversion.** Poltergeist writes some patterns with PCRE's
   `(?x)` flag, which Go's `regexp` does not support. Those patterns are
   normalised by a faithful port of upstream's own `NormalizeExtendedRegex`
   (`pkg/rule.go`): the flag is removed and whitespace and `#` comments outside
   character classes are dropped, while escapes (`\ `), character classes and
   everything inside them are preserved. Patterns without `(?x)` — the `cert`
   and `ssh` rules — are copied byte for byte, because their spaces are part of
   the PEM header they match.
3. **Severity.** Upstream rules carry no severity. `RuleSeverity` in
   `secretscan.go` is a DEVNOX HUNTER table (certificate and SSH private keys critical,
   admin/private credentials critical, provider credentials high, webhook
   secrets medium, generic variable matches low). It is not upstream data.
4. **No other semantic change** to any pattern, threshold or redaction bound.

## Re-syncing the corpus

`convert_rules.py` regenerates `rules.json` from a local checkout of the pinned
commit (it needs PyYAML and the checkout path at the top of the file). After a
re-sync, `go test ./secretscan/` verifies that every pattern compiles under Go's
`regexp` and that the rule count matches `RuleCount`; update that constant
deliberately when rules are added or removed.

## License compatibility

Apache-2.0 is compatible with this repository's AGPL-3.0 license. The upstream
copyright notice and license text are retained here, the modifications are
described above, and the origin of every rule is recorded in `rules.json`.
