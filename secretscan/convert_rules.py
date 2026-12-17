"""Regenerate secretscan/rules.json from the pinned upstream Poltergeist commit.

Converts only pattern data (name, id, description, tags, regex, redact, entropy,
refs); no test tokens, no Go source. The whitespace conversion is a faithful
port of upstream NormalizeExtendedRegex: it applies only to patterns that carry
the (?x) flag and preserves escapes, character classes and # comments.
"""
import json
import os
import sys

import yaml

UPSTREAM = r"C:\path\to\poltergeist"
COMMIT = "20d3fa3691e53ee034e9e209fccaa5e9df7916eb"
FILES = [
    "aws", "github", "gitlab", "slack", "stripe", "google", "openai",
    "anthropic", "sendgrid", "npm", "pypi", "telegram", "postgres", "mysql",
    "generic", "cert", "ssh", "twilio", "mailgun",
]

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "rules.json")


def normalize(pattern: str) -> str:
    if "(?x)" not in pattern:
        return pattern
    pattern = pattern.replace("(?x)", "")
    out = []
    in_class = False
    in_escape = False
    i = 0
    while i < len(pattern):
        ch = pattern[i]
        if in_escape:
            out.append(ch)
            in_escape = False
        elif ch == "\\":
            out.append(ch)
            in_escape = True
        elif ch == "[" and not in_class:
            out.append(ch)
            in_class = True
        elif ch == "]" and in_class:
            out.append(ch)
            in_class = False
        elif in_class:
            out.append(ch)
        elif ch == "#":
            while i + 1 < len(pattern) and pattern[i + 1] not in "\r\n":
                i += 1
        elif ch.isspace():
            pass
        else:
            out.append(ch)
        i += 1
    return "".join(out)


def main() -> int:
    upstream = {}
    for name in FILES:
        path = os.path.join(UPSTREAM, "pkg", "rules", name + ".yaml")
        with open(path, encoding="utf-8") as fh:
            doc = yaml.safe_load(fh)
        for rule in doc["rules"]:
            upstream[rule["id"]] = (name, rule)

    with open(OUT, encoding="utf-8") as fh:
        current = json.load(fh)
    wanted = [r["id"] for r in current["rules"]]

    rules = []
    for rid in wanted:
        if rid not in upstream:
            print("missing upstream rule", rid, file=sys.stderr)
            return 1
        fname, src = upstream[rid]
        pattern = normalize(src["pattern"])
        entry = {
            "name": src["name"],
            "id": src["id"],
            "description": " ".join(str(src.get("description", "")).split()),
            "tags": list(src.get("tags") or []),
            "pattern": pattern,
            "redact": list(src["redact"]),
            "entropy": float(src["entropy"]),
        }
        if src.get("refs"):
            entry["refs"] = list(src["refs"])
        entry["source"] = f"ghostsecurity/poltergeist@{COMMIT} pkg/rules/{fname}.yaml"
        rules.append(entry)

    doc = {
        "upstream": {
            "name": "Ghost Security Poltergeist",
            "repo": "https://github.com/ghostsecurity/poltergeist",
            "commit": COMMIT,
            "license": "Apache-2.0",
            "copyright": "Copyright 2026 Ghost Security",
            "imported": "pattern data only (name/id/description/tags/regex/redact/entropy/refs); no test tokens, no source code, no Vectorscan",
        },
        "conversion": "Patterns carrying the upstream (?x) free-spacing flag are normalised exactly as upstream NormalizeExtendedRegex does: the flag is removed and whitespace and # comments outside character classes are dropped, while escapes and character classes are preserved. Patterns without (?x) are copied verbatim. Every pattern compiles with Go regexp (validated by secretscan tests).",
        "rules": rules,
    }
    with open(OUT, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(doc, fh, indent=2, ensure_ascii=False)
        fh.write("\n")

    same = 0
    free = 0
    for rid, (fname, src) in upstream.items():
        if rid not in wanted:
            continue
        if "(?x)" in src["pattern"]:
            free += 1
        else:
            same += 1
    print(f"wrote {len(rules)} rules ({free} free-spacing, {same} verbatim)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
