#!/usr/bin/env python3
"""Deliberately-vulnerable fixture for the Step-19 zero-input acceptance run.

Local-only test target: reflected XSS, IDOR, open redirect, exposed .git,
verbose error, and a fake admin endpoint. No real data, no external calls.
"""
import json
import re
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

USERS = {
    "1": {"id": 1, "username": "alice", "email": "alice@example.test", "role": "user", "ssn": "000-00-0001"},
    "2": {"id": 2, "username": "bob",   "email": "bob@example.test",   "role": "user", "ssn": "000-00-0002"},
    "3": {"id": 3, "username": "admin", "email": "admin@example.test", "role": "admin", "ssn": "000-00-0003"},
}


class H(BaseHTTPRequestHandler):
    server_version = "VulnFixture/1.0"

    def _send(self, code, body, ctype="text/html", headers=None):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):
        pass

    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        if u.path == "/":
            self._send(200, "<h1>VulnFixture</h1><a href='/search?q=test'>search</a> <a href='/profile?id=1'>profile</a>")
        elif u.path == "/search":
            term = q.get("q", [""])[0]
            # Reflected XSS — unescaped reflection.
            self._send(200, f"<html><body>Results for: {term}</body></html>")
        elif u.path == "/profile":
            uid = q.get("id", ["1"])[0]
            # IDOR — no authorization check, any id returns the record.
            if uid in USERS:
                self._send(200, json.dumps(USERS[uid]), "application/json")
            else:
                self._send(404, json.dumps({"error": "user not found"}), "application/json")
        elif u.path == "/redirect":
            target = q.get("u", ["/"])[0]
            # Open redirect — arbitrary target reflected into Location.
            self._send(302, "", headers={"Location": target})
        elif u.path == "/.git/HEAD":
            # Exposed VCS metadata.
            self._send(200, "ref: refs/heads/main\n", "text/plain")
        elif u.path == "/.env":
            self._send(200, "APP_SECRET=fixture-secret-not-real\nDB_PASS=fixture\n", "text/plain")
        elif u.path == "/admin":
            # No auth at all.
            self._send(200, json.dumps({"admin": True, "users": len(USERS)}), "application/json")
        elif u.path == "/error":
            # Verbose error disclosure.
            self._send(500, "Traceback (most recent call last):\n  File \"app.py\", line 1\nRuntimeError: db password=hunter2 at /srv/app/db.py:42")
        elif u.path == "/api/users":
            self._send(200, json.dumps(list(USERS.values())), "application/json")
        else:
            self._send(404, "not found")

    def do_POST(self):
        u = urlparse(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("utf-8", "replace")
        if u.path == "/api/login":
            # Weak credential check for auth-flow probing.
            try:
                creds = json.loads(body)
            except Exception:
                creds = {}
            if creds.get("username") == "admin" and creds.get("password") == "admin":
                self._send(200, json.dumps({"token": "fixture-jwt-not-real", "role": "admin"}), "application/json")
            else:
                self._send(401, json.dumps({"error": "invalid credentials"}), "application/json")
        else:
            self._send(404, "not found")


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8080
    ThreadingHTTPServer(("0.0.0.0", port), H).serve_forever()
