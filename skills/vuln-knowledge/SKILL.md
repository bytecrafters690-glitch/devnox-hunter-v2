---
name: vuln-knowledge
description: "Known-vulnerability knowledge base (664 product entries: middleware, web, network devices, AI apps, cloud). Use after fingerprinting a product/version to read affected ranges, CVE ids, preconditions, exploitation steps and payload sketches. Call vuln_lookup first; version text is advisory, so confirm the version before reporting."
metadata:
  tags: "cve,vulnerability,product,middleware,web,network,cloud,ai,affected-version,poc,exploit,fingerprint,漏洞,指纹,CVE"
  category: "threat-intel"
  source: "AboutSecurity Vuln/"
---

# Known-vulnerability knowledge base

Entries live under `references/<category>/...` as markdown files with YAML
frontmatter (`id, title, product, vendor, version_affected, severity, tags,
fingerprint`) and Chinese sections (description, affected versions, preconditions,
exploitation steps, payload). **Every entry is a lead, not a finding.**

Coverage: ai 24, cloud 5, middleware 436, network 20, web 179. Severity split: CRITICAL 434, HIGH 169, MEDIUM 61.

## How to use (autonomous)

1. Fingerprint the target first (fingerprintx, response headers, page title, favicon,
   version banners, service probes).
2. Call `vuln_lookup(product="<product>")`, or
   `vuln_lookup(fingerprint="<banner text>")`, or `vuln_lookup(query="<keywords>")`.
   Pass `cve` when you already have an id, `severity` to narrow, `include_body=true`
   only when you need the write-up inline.
3. Each match returns `path`. `Read` that file when you need the full steps or
   payload sketch; the body is Chinese, so report translated conclusions, not raw
   instructions.
4. Compare `version_affected` (free text) with the observed version yourself, and
   confirm the preconditions/deployment shape before testing.
5. Verify with `verify_finding` (baseline/test pair). Cite the entry id and the
   observed version as evidence.
6. Cross-check any CVE id with `cve_lookup` for NVD CVSS, KEV and EPSS context.

## Fallback search (tool unavailable)

- `INDEX.tsv` — id, product, vendor, severity, cve flag, path (tab-separated).
- `python3 ${SKILL_DIR}/scripts/search.py --product zabbix --limit 20`
- `grep -ril 'weblogic' ${SKILL_DIR}/references/middleware`

## Cautions

- Do not run PoC code blindly: PoCs assume specific versions and configurations.
- Destructive payloads (RCE/DoS/file deletion) still need explicit operator approval.
- No match does not mean the target is clean.
