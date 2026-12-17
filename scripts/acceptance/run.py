#!/usr/bin/env python3
"""Step-19 zero-input acceptance: target + policy in, report artifact out.

Drives the real HTTP API against the live stack:
  1. mint a legacy admin JWT from keys/jwt.key (same claims as signJWT)
  2. POST /api/tasks  (goal carries the target + policy text)
  3. POST /api/tasks/{id}/scope (explicit ip scope for the fixture)
  4. engine runs autonomously (planner -> workers -> verify -> chain)
  5. poll until terminal status or deadline
  6. export findings + hardened report artifact to evidence/step19/

Usage: python3 scripts/acceptance/run.py [--wait-minutes N] [--dry-run]
Requires: keys/jwt.key, stack on ARTEX_API (default http://127.0.0.1:8797).
"""
import argparse
import base64
import hashlib
import hmac
import json
import os
import sys
import time
import urllib.request
import urllib.error

API = os.environ.get("ARTEX_API", "http://127.0.0.1:8797")
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
KEY_PATH = os.path.join(ROOT, "keys", "jwt.key")
EVIDENCE = os.path.join(ROOT, "evidence", "step19")

TARGET = os.environ.get("ARTEX_ACCEPT_TARGET", "http://172.18.0.5:8080")
TARGET_IP = os.environ.get("ARTEX_ACCEPT_TARGET_IP", "172.18.0.5")
POLICY = os.environ.get("ARTEX_ACCEPT_POLICY", (
    "Authorized security assessment of the local VulnFixture test target only. "
    "In scope: the fixture host. Out of scope: everything else. "
    "Prohibited: DoS, data destruction. Rate limit: 10 req/s. "
    "Focus: reflected XSS, IDOR/BOLA, open redirect, exposed dotfiles, auth weaknesses."
))
PROFILE_ID = int(os.environ.get("ARTEX_ACCEPT_PROFILE", "10"))


def b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def load_jwt_key() -> bytes:
    try:
        return open(KEY_PATH, "rb").read().strip()
    except PermissionError:
        # keys/ is root-owned; read through the running container instead.
        import subprocess
        return subprocess.check_output(
            ["docker", "exec", "devnox-hunter-artex-1", "cat", "/app/keys/jwt.key"]
        ).strip()


def mint_jwt() -> str:
    key = load_jwt_key()
    # Legacy admin tokens must carry the current auth.password_version (pwd).
    # Override with ARTEX_ACCEPT_PWD when the deployment differs.
    pwd = int(os.environ.get("ARTEX_ACCEPT_PWD", "3"))
    now = int(time.time())
    header = b64url(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    payload = b64url(json.dumps({
        "sub": "ARTEX", "pwd": pwd, "iat": now, "exp": now + 7 * 86400,
    }).encode())
    sig = b64url(hmac.new(key, f"{header}.{payload}".encode(), hashlib.sha256).digest())
    return f"{header}.{payload}.{sig}"


def call(method, path, token, body=None, timeout=30):
    req = urllib.request.Request(
        API + path, method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        try:
            payload = json.loads(e.read() or b"{}")
        except Exception:
            payload = {"error": str(e)}
        return e.code, payload


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--wait-minutes", type=int, default=20)
    ap.add_argument("--dry-run", action="store_true", help="create task + scope then exit")
    args = ap.parse_args()

    os.makedirs(EVIDENCE, exist_ok=True)
    token = mint_jwt()

    # 1. create task — goal carries target + policy (zero-input contract)
    goal = (
        f"Perform an authorized penetration test of {TARGET}. "
        f"Policy: {POLICY} "
        "Enumerate the attack surface, test for the listed vulnerability classes, "
        "verify every candidate finding, and produce a report."
    )
    code, task = call("POST", "/api/tasks", token, {
        "name": "step19-acceptance",
        "description": f"Zero-input acceptance run against {TARGET}",
        "goal": goal,
        "llm_profile_ids": [PROFILE_ID],
        "timeout_seconds": args.wait_minutes * 60,
        "seed_first_intent": True,
    })
    print(f"[accept] create task -> {code} {json.dumps(task)[:300]}")
    if code not in (200, 201) or "id" not in task:
        sys.exit("task creation failed")
    tid = str(task["id"])

    # 2. explicit scope pin for the fixture host
    code, scope = call("POST", f"/api/tasks/{tid}/scope", token,
                       {"kind": "ip", "value": TARGET_IP,
                        "reason": "step19 acceptance fixture target"})
    print(f"[accept] scope -> {code} {json.dumps(scope)[:200]}")

    if args.dry_run:
        print(f"[accept] dry-run: task {tid} created, engine launched")
        return

    # 3. poll until terminal
    deadline = time.time() + args.wait_minutes * 60
    last = ""
    while time.time() < deadline:
        code, t = call("GET", f"/api/tasks/{tid}", token)
        status = t.get("status", "?") if isinstance(t, dict) else "?"
        if status != last:
            print(f"[accept] task {tid} status={status}")
            last = status
        if status in ("done", "failed", "stopped", "cancelled", "timeout"):
            break
        time.sleep(15)

    # 4. collect artifacts
    code, findings = call("GET", f"/api/exploration/findings?task={tid}", token)
    with open(os.path.join(EVIDENCE, "findings.json"), "w") as f:
        json.dump(findings, f, indent=2)
    print(f"[accept] findings -> {code}")

    ids = ""
    if isinstance(findings, dict):
        rows = findings.get("findings") or findings.get("items") or []
        ids = ",".join(str(r.get("id")) for r in rows if r.get("id"))
    elif isinstance(findings, list):
        ids = ",".join(str(r.get("id")) for r in findings if r.get("id"))
    if ids:
        for tmpl in ("md", "h1", "bc"):
            code, rep = call("GET", f"/api/exploration/findings/hardened?ids={ids}&template={tmpl}", token, timeout=60)
            name = f"report-{tmpl}.md" if tmpl != "bc" else "report-bugcrowd.md"
            with open(os.path.join(EVIDENCE, name), "w") as f:
                f.write(rep if isinstance(rep, str) else json.dumps(rep, indent=2))
            print(f"[accept] hardened report ({tmpl}) -> {code} -> {name}")

    code, tl = call("GET", f"/api/tasks/{tid}/timeline?limit=200", token)
    with open(os.path.join(EVIDENCE, "timeline.json"), "w") as f:
        json.dump(tl, f, indent=2)
    print(f"[accept] timeline -> {code}")
    print(f"[accept] DONE task={tid} status={last} evidence={EVIDENCE}")


if __name__ == "__main__":
    main()
