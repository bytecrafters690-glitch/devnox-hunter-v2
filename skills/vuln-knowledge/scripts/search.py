#!/usr/bin/env python3
"""Search the vuln-knowledge INDEX.tsv and entry bodies.

Examples:
  search.py --product zabbix
  search.py --cve CVE-2022-23131 --body
  search.py --query "T3 deserialization" --severity CRITICAL
"""
import argparse, csv, os, re

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL = os.path.dirname(HERE)
INDEX = os.path.join(SKILL, "INDEX.tsv")
REFS = os.path.join(SKILL, "references")


def load():
    with open(INDEX, encoding="utf-8") as fh:
        for row in csv.DictReader(fh, delimiter="\t"):
            yield row


def body_hit(row, terms):
    path = os.path.join(REFS, row["path"])
    try:
        body = open(path, encoding="utf-8", errors="replace").read()
    except OSError:
        return False
    low = body.lower()
    return all(t in low for t in terms)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--product")
    ap.add_argument("--cve")
    ap.add_argument("--severity")
    ap.add_argument("--query")
    ap.add_argument("--body", action="store_true", help="also match entry bodies")
    ap.add_argument("--limit", type=int, default=20)
    a = ap.parse_args()
    hay = " ".join(x for x in (a.product, a.query) if x).lower().split()
    out = []
    for row in load():
        if a.cve and a.cve.lower() not in row["id"].lower():
            continue
        if a.severity and a.severity.upper() != row["severity"].upper():
            continue
        fields = " ".join(row[k] for k in ("id", "product", "vendor", "severity", "title")).lower()
        if hay and not all(t in fields for t in hay):
            if not (a.body and body_hit(row, hay)):
                continue
        out.append(row)
    for row in out[: max(1, a.limit)]:
        print(f'{row["severity"]:<8} {row["id"]:<18} {row["product"]:<24} {row["path"]}')
    print(f"-- {min(len(out), max(1, a.limit))}/{len(out)} shown; root: {REFS}")


if __name__ == "__main__":
    main()
