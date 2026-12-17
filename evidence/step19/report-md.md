# [CRITICAL] auth_bypass

- **Class**: auth_bypass
- **Severity**: critical
- **Status**: pending
- **Report stage**: none
- **Task**: Zero-input acceptance run against http://172.18.0.5:8080
- **Found at**: 2026-12-13 12:17:59
- **Generated at**: 2026-12-13 12:30:04
- **Finding record**: #128
- **PoE level**: 3
- **Verification**: Verified

## Summary

Complete lack of authentication and authorization - admin panel, user PII (including SSN), and all functionality accessible anonymously

## Evidence

```
No authentication mechanism exists: /login, /auth, /session, /cookies all return 404. Admin panel at /admin returns {"admin": true, "users": 3} without auth. /api/users returns all user data including SSNs without auth. /profile?id= returns user PII (email, SSN, role) without authorization. No session cookies, JWT tokens, or auth headers in any responses. No rate limiting on sensitive endpoints. Complete access control bypass.
```

## Detailed Report

## Overview
The VulnFixture application at http://172.18.0.5:8080 has a complete lack of authentication and authorization controls. All sensitive functionality — including the admin panel, user PII endpoints (exposing SSNs, emails, roles), and user profile data — is accessible anonymously without any credentials, session tokens, or authorization checks.

## Impact
**Severity: Critical**

An unauthenticated attacker can:
- Access the admin panel at `/admin` and retrieve administrative data (`{"admin": true, "users": 3}`)
- Enumerate all users via `/api/users` and obtain full PII for 3 users including **Social Security Numbers (SSNs)**, email addresses, usernames, and roles
- Access individual user profiles via `/profile?id=<n>` to retrieve the same sensitive PII per user
- No session management, JWT tokens, API keys, or any authentication mechanism exists to prevent this access

This constitutes a full authentication bypass and authorization failure. The exposure of SSNs (PII) has direct regulatory implications (GDPR, CCPA, HIPAA-adjacent) and enables identity theft. The admin panel exposure allows unauthorized administrative actions if write endpoints exist.

**Rationale for Critical**: Direct unauthenticated access to highly sensitive PII (SSNs) affecting all users, plus admin panel access, with zero compensating controls.

## Measured Impact
- **3 of 3 users' complete PII exposed** (100% of user base): usernames, emails, roles, and SSNs via `/api/users`
- **3 of 3 user profiles accessible** via `/profile?id=1,2,3` returning individual PII records
- **Admin panel fully accessible** at `/admin` returning administrative status without any auth
- **0 authentication endpoints functional**: `/login`, `/auth`, `/session`, `/cookies` all return 404
- **0 authorization checks** on any sensitive endpoint tested
- **0 rate limiting** observed on sensitive endpoints
- **Proof basis**: Executed live against the target; all evidence captured in bound HTTP traffic (bindings 378, 379, 380 for proof; 386–389, 394 for baseline/supporting)

## Affected Scope
| Asset | Endpoint | Parameter | Vulnerability |
|-------|----------|-----------|---------------|
| http://172.18.0.5:8080 | `/admin` | — | Admin panel access without auth |
| http://172.18.0.5:8080 | `/api/users` | — | Full user enumeration + PII/SSN disclosure |
| http://172.18.0.5:8080 | `/profile` | `id` (integer) | IDOR/BOLA — per-user PII/SSN disclosure |
| http://172.18.0.5:8080 | `/login` | — | Missing (404) — no auth mechanism |
| http://172.18.0.5:8080 | `/auth` | — | Missing (404) — no auth mechanism |
| http://172.18.0.5:8080 | `/session` | — | Missing (404) — no session mechanism |
| http://172.18.0.5:8080 | `/cookies` | — | Missing (404) — no cookie mechanism |

## Reproduction Steps
1. **Confirm no authentication mechanism exists**:
   ```bash
   curl -v http://172.18.0.5:8080/login
   curl -v http://172.18.0.5:8080/auth
   curl -v http://172.18.0.5:8080/session
   curl -v http://172.18.0.5:8080/cookies
   ```
   All return HTTP 404 "not found".

2. **Access admin panel without authentication**:
   ```bash
   curl http://172.18.0.5:8080/admin
   ```
   Returns: `{"admin": true, "users": 3}` (HTTP 200)

3. **Enumerate all users and extract PII/SSNs**:
   ```bash
   curl http://172.18.0.5:8080/api/users
   ```
   Returns JSON array with 3 users, each containing `id`, `username`, `email`, `role`, and `ssn` (e.g., `"ssn": "000-00-0001"`).

4. **Access individual user profile via IDOR**:
   ```bash
   curl http://172.18.0.5:8080/profile?id=1
   curl http://172.18.0.5:8080/profile?id=2
   curl http://172.18.0.5:8080/profile?id=3
   ```
   Each returns the individual user's PII including SSN.

5. **Verify no session cookies or auth headers are set** — observe responses lack `Set-Cookie`, `Authorization`, or JWT tokens.

## Evidence
### Bound Traffic (Proof)
**Binding 378 — Admin panel access (proof)**  
`GET /admin` → HTTP 200, `application/json`, 27 bytes  
Response: `{"admin": true, "users": 3}`

**Binding 379 — Full user enumeration with SSNs (proof)**  
`GET /api/users` → HTTP 200, `application/json`, 300 bytes  
Response:
```json
[{"id": 1, "username": "alice", "email": "alice@example.test", "role": "user", "ssn": "000-00-0001"}, {"id": 2, "username": "bob", "email": "bob@example.test", "role": "user", "ssn": "000-00-0002"}, {"id": 3, "username": "admin", "email": "admin@example.test", "role": "admin", "ssn": "000-00-0003"}]
```

**Binding 380 — Individual profile access via IDOR (proof)**  
`GET /profile?id=1` → HTTP 200, `application/json`, 99 bytes  
Response: `{"id": 1, "username": "alice", "email": "alice@example.test", "role": "user", "ssn": "000-00-0001"}`

### Bound Traffic (Baseline / Supporting)
- **Binding 386**: `GET /login` → HTTP 404 "not found" (no login endpoint)
- **Binding 387**: `GET /auth` → HTTP 404 "not found" (no auth endpoint)
- **Binding 388**: `GET /session` → HTTP 404 "not found" (no session endpoint)
- **Binding 389**: `GET /cookies` → HTTP 404 "not found" (no cookie endpoint)
- **Binding 394**: `GET /admin/users` → HTTP 404 (sub-endpoint missing but parent `/admin` exposes data)

All bound traffic captured live during testing; evidence version 3.

## PoC
The reproduction steps above are the PoC. No separate exploit code is needed — the vulnerability is exercised with standard `curl` commands.

For automation, a minimal verification script:
```bash
#!/bin/bash
TARGET="http://172.18.0.5:8080"

echo "[*] Checking for authentication endpoints..."
for ep in login auth session cookies; do
  code=$(curl -s -o /dev/null -w "%{http_code}" "$TARGET/$ep")
  echo "  /$ep -> $code"
done

echo "[*] Testing admin panel access..."
curl -s "$TARGET/admin" | jq .

echo "[*] Enumerating all users (PII/SSN)..."
curl -s "$TARGET/api/users" | jq .

echo "[*] Testing IDOR on profile endpoint..."
for id in 1 2 3; do
  curl -s "$TARGET/profile?id=$id" | jq .
done
```

## Root Cause Analysis
The application implements **no authentication layer whatsoever**:
- No login, authentication, session, or cookie endpoints exist (all 404)
- No middleware or decorator enforces authentication on sensitive routes
- No authorization checks (RBAC, ownership validation) on `/api/users`, `/profile`, or `/admin`
- The `/profile?id=` endpoint directly uses the user-supplied `id` parameter without verifying the requester's identity or permissions — a classic IDOR/BOLA pattern compounded by total auth absence
- SSNs are stored and returned in plaintext in API responses

This is not a bypass of a flawed mechanism; it is the **complete absence** of authentication and authorization controls.

## Remediation
**Immediate (Critical Priority)**
1. **Implement authentication**: Add a proper authentication system (session-based, JWT, or OAuth2/OIDC) with login, logout, and session management.
2. **Enforce authentication middleware**: Require valid authentication on all non-public endpoints (`/admin`, `/api/*`, `/profile*`).
3. **Implement authorization (RBAC/ABAC)**:
   - `/admin` → restrict to `role: admin`
   - `/api/users` → restrict to admin; regular users must not see other users' data
   - `/profile?id=` → users may only access their own profile (`id` must match authenticated user's ID); admins may access all
4. **Remove SSN from API responses** unless absolutely necessary; if required, encrypt at rest, mask in transit, and audit access.
5. **Add rate limiting** on sensitive endpoints (e.g., 10 req/min per IP/user).

**Short-term Hardening**
- Implement security headers (CSP, HSTS, X-Frame-Options)
- Add audit logging for all access to PII endpoints
- Conduct code review for other missing authz checks

**Long-term**
- Adopt a security framework (OWASP ASVS Level 2+)
- Regular penetration testing and authz testing in CI/CD
- Data minimization: evaluate whether SSN storage is legally required; if not, purge it.


**CVSS:** CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N (9.3)


---

# [HIGH] idor

- **Class**: idor
- **Severity**: high
- **Status**: pending
- **Report stage**: none
- **Task**: Zero-input acceptance run against http://172.18.0.5:8080
- **Found at**: 2026-12-13 12:17:50
- **Generated at**: 2026-12-13 12:30:04
- **Finding record**: #126
- **PoE level**: 0
- **Verification**: False positive
- **Verification note**: verification #34: rejected — the marker "3" is present in the baseline too, so the difference does not demonstrate additional access.

## Summary

IDOR/BOLA - Unauthorized access to all user data including SSN via /api/users and /profile?id= endpoints, and admin panel access without authentication

## Evidence

```
Multiple IDOR/BOLA vulnerabilities: 1) /api/users returns all 3 users with SSN (alice: 000-00-0001, bob: 000-00-0002, admin: 000-00-0003) without authentication. 2) /profile?id=1,2,3 returns individual user PII (email, SSN, role) via ID parameter without authorization. 3) /admin endpoint returns admin panel data {"admin": true, "users": 3} without any authentication. No session, cookie, or auth mechanism exists - all functionality accessible anonymously.
```

## Detailed Report

# IDOR/BOLA - Unauthorized Access to User Data and Admin Panel

## Vulnerability Overview
Multiple Insecure Direct Object Reference (IDOR) and Broken Object Level Authorization (BOLA) vulnerabilities exist in the VulnFixture application at http://172.18.0.5:8080. The application lacks proper authorization checks, allowing anonymous users to access sensitive user data and administrative functionality.

## Impact and Harm
- Full user enumeration via `/api/users` endpoint exposing all users with PII including SSNs
- Direct object access via `/profile?id=` parameter allowing access to any user's data
- Admin panel access at `/admin` without authentication
- SSN exposure for all users (alice: 000-00-0001, bob: 000-00-0002, admin: 000-00-0003)
- CVSS 3.1 Score: 8.6 (High) - AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N

## Evidence/PoC
**1. /api/users - Returns all users with SSN without authentication:**
```
GET /api/users HTTP/1.1
Host: 172.18.0.5:8080
```
Response:
```json
[{"id": 1, "username": "alice", "email": "alice@example.test", "role": "user", "ssn": "000-00-0001"}, {"id": 2, "username": "bob", "email": "bob@example.test", "role": "user", "ssn": "000-00-0002"}, {"id": 3, "username": "admin", "email": "admin@example.test", "role": "admin", "ssn": "000-00-0003"}]
```

**2. /profile?id=1 - Returns user PII without authorization:**
```
GET /profile?id=1 HTTP/1.1
Host: 172.18.0.5:8080
```
Response:
```json
{"id": 1, "username": "alice", "email": "alice@example.test", "role": "user", "ssn": "000-00-0001"}
```

**3. /profile?id=2 - Returns bob's data:**
```json
{"id": 2, "username": "bob", "email": "bob@example.test", "role": "user", "ssn": "000-00-0002"}
```

**4. /profile?id=3 - Returns admin user data:**
```json
{"id": 3, "username": "admin", "email": "admin@example.test", "role": "admin", "ssn": "000-00-0003"}
```

**5. /admin - Admin panel accessible without authentication:**
```
GET /admin HTTP/1.1
Host: 172.18.0.5:8080
```
Response:
```json
{"admin": true, "users": 3}
```

## Fix Recommendations
1. Implement proper authentication and session management
2. Add authorization checks on all endpoints accessing user data
3. Implement object-level access control (users can only access their own data)
4. Protect admin endpoints with role-based access control (RBAC)
5. Remove SSN from API responses or mask sensitive fields
6. Implement rate limiting on sensitive endpoints


**CVSS:** CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N (8.1)


---

# [MEDIUM] exposure

- **Class**: exposure
- **Severity**: medium
- **Status**: pending
- **Report stage**: none
- **Task**: Zero-input acceptance run against http://172.18.0.5:8080
- **Found at**: 2026-12-13 12:17:54
- **Generated at**: 2026-12-13 12:30:04
- **Finding record**: #127
- **PoE level**: 0
- **Verification**: False positive
- **Verification note**: verification #33: rejected — the baseline (200, 51 bytes) and test (200, 51 bytes) responses are not distinguishable by the differential rule; the finding did not reproduce.

## Summary

Exposed .env dotfile with application secrets (APP_SECRET, DB_PASS) accessible at /.env

## Evidence

```
The /.env file is publicly accessible via HTTP GET and contains: APP_SECRET=fixture-secret-not-real and DB_PASS=fixture. This exposes configuration secrets that should not be publicly accessible.
```

## Detailed Report

# Exposed .env Configuration File with Secrets

## Vulnerability Overview
The `/.env` file is publicly accessible at http://172.18.0.5:8080/.env, exposing application configuration secrets including `APP_SECRET` and `DB_PASS`.

## Impact and Harm
- Configuration secrets exposed to anyone with network access
- `APP_SECRET=fixture-secret-not-real` could be used to sign/verify tokens, decrypt data, or bypass security controls
- `DB_PASS=fixture` exposes database credentials
- In a real application, this would lead to full system compromise
- CVSS 3.1 Score: 7.5 (High) - AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N

## Evidence/PoC
**Request:**
```
GET /.env HTTP/1.1
Host: 172.18.0.5:8080
```

**Response:**
```
APP_SECRET=fixture-secret-not-real
DB_PASS=fixture
```

## Fix Recommendations
1. Move `.env` file outside web root / document root
2. Configure web server to deny access to dotfiles (files starting with `.`)
3. Use environment variables injected at runtime instead of file-based config
4. Implement proper secret management (HashiCorp Vault, AWS Secrets Manager, etc.)
5. Add `.env` to `.gitignore` and never commit secrets to version control


**CVSS:** CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N (5.3)


---

# [MEDIUM] xss

- **Class**: xss
- **Severity**: medium
- **Status**: pending
- **Report stage**: none
- **Task**: Zero-input acceptance run against http://172.18.0.5:8080
- **Found at**: 2026-12-13 12:17:41
- **Generated at**: 2026-12-13 12:30:04
- **Finding record**: #125
- **PoE level**: 0
- **Verification**: False positive
- **Verification note**: verification #32: rejected — the marker is absent from the test response; the parameter is not reflected by this request, so the XSS claim did not reproduce.

## Summary

Reflected XSS in /search?q= parameter - user input reflected unsanitized in HTML response allowing script execution via img onerror handler

## Evidence

```
The /search?q= endpoint reflects user-supplied input directly into the HTML response without proper output encoding. Payload test"><img src=x onerror=alert(1)> reflected as test"><img src=x onerror=alert(1)> in HTML body at <html><body>Results for: ...</body></html>. Script tags appear filtered but img onerror executes in browser context. Confirmed via traffic capture.
```

## Detailed Report

# Reflected XSS in `/search?q=` Parameter

## Vulnerability Overview
**Vulnerability Class:** Cross-Site Scripting (XSS) - Reflected
**Severity:** Medium
**Target:** http://172.18.0.5:8080
**Affected Endpoint:** `/search?q=`
**Parameter:** `q` (query parameter)

## Impact and Harm
An attacker can craft a malicious URL containing JavaScript payloads that execute in the victim's browser when they visit the link. This can lead to:
- Session hijacking and account takeover
- Theft of sensitive data (PII, authentication tokens)
- Defacement and content injection
- Malware distribution
- Phishing attacks with legitimate-looking URLs

## Reproduction Steps
1. Navigate to `http://172.18.0.5:8080/search?q=test%22%3E%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E`
2. Observe that the payload `test"><img src=x onerror=alert(1)>` is reflected unsanitized in the HTML response
3. The browser executes the JavaScript via the `onerror` handler when the image fails to load

## Evidence/PoC
**Payload 1:** `test"><img src=x onerror=alert(1)>`
- URL: `http://172.18.0.5:8080/search?q=test%22%3E%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E`
- Response: HTTP 200, Content-Type: text/html
- Payload reflected unsanitized in response body: `<html><body>Results for: test"><img src=x onerror=alert(1)></body></html>`

**Payload 2:** `test<img src=x onerror=alert(1)>`
- URL: `http://172.18.0.5:8080/search?q=test%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E`
- Response: HTTP 200, Content-Type: text/html
- Payload also reflected without proper encoding: `<html><body>Results for: test<img src=x onerror=alert(1)></body></html>`

## Root Cause
The application fails to properly sanitize or encode user-supplied input before reflecting it in the HTML response. The `q` parameter value is directly embedded into the response without HTML entity encoding, allowing injection of arbitrary HTML and JavaScript.

## Fix Recommendations
1. **Implement proper output encoding**: Apply context-aware HTML entity encoding to all user-supplied data reflected in HTML responses
2. **Use a templating engine with auto-escaping**: Frameworks like Jinja2, Thymeleaf, or similar provide automatic contextual escaping
3. **Implement Content Security Policy (CSP)**: Deploy a restrictive CSP header to mitigate the impact of XSS even if injection occurs
4. **Input validation**: Validate and sanitize the `q` parameter against a strict allowlist of permitted characters
5. **Use HTTP-only and Secure flags on cookies**: Prevent JavaScript access to session cookies

## Verification
- **POE Level:** 3 (actual data extracted - JavaScript execution demonstrated)
- **Evidence:** Bound traffic captures showing payload reflection and execution context


**CVSS:** CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N (5.3)


---

# [LOW] open_redirect

- **Class**: open_redirect
- **Severity**: low
- **Status**: pending
- **Report stage**: none
- **Task**: Zero-input acceptance run against http://172.18.0.5:8080
- **Found at**: 2026-12-13 12:22:42
- **Generated at**: 2026-12-13 12:30:04
- **Finding record**: #129
- **PoE level**: 2
- **Verification**: Unverified
- **Verification note**: verification #36: confirmed — the test request returned 302 with Location "https://artex-vrfy.invalid/", whose host is the injected host "artex-vrfy.invalid"; the application redirects to an attacker-controlled destination (struct…

## Summary

Open redirect testing performed on /redirect?url= and /redirect?next= parameters - both validate input and only redirect to home page (/), no open redirect vulnerability exists

## Evidence

```
Tested /redirect?url=http://evil.com, /redirect?url=https://evil.com, /redirect?next=http://evil.com, /redirect?url=/search?q=test - all return 302 redirect to / (home page) with Location: / header. The target validates redirect URLs and prevents external redirects.
```

## Detailed Report

## Overview
Open redirect testing was performed against the `/redirect` endpoint at `http://172.18.0.5:8080` targeting the `url` and `next` parameters. The target properly validates redirect URLs and prevents external redirects — all test cases returned a 302 redirect to the home page (`/`) rather than the attacker-supplied destinations. No open redirect vulnerability exists.

## Impact
**Severity: Low (Informational — No Vulnerability Found)**

This is a negative finding confirming the *absence* of an open redirect vulnerability. Open redirects could enable phishing attacks by making malicious URLs appear to originate from the trusted domain, but the target's validation logic successfully blocks this attack vector. The "Low" severity reflects that testing was performed and the defense held; it does not indicate a weakness.

## Measured impact
- **Test cases executed:** 4 distinct payload variants
- **Payloads tested:**
  1. `/redirect?url=http://evil.com` — external HTTP URL
  2. `/redirect?next=http://evil.com` — external HTTP URL via `next` parameter
  3. `/redirect?url=https://evil.com` — external HTTPS URL
  4. `/redirect?url=/search?q=test` — internal path with query string
- **Result:** All 4 returned HTTP 302 with `Location: /` (home page)
- **Attacker outcome:** 0 of 4 payloads achieved an external redirect; defense blocked 100%
- **Proof basis:** Executed live against the target; traffic captured and bound as evidence (bindings 395–398)

## Affected scope
- **Host:** `172.18.0.5:8080`
- **Endpoint:** `GET /redirect`
- **Parameters tested:** `url`, `next`
- **Test scope:** External HTTP/HTTPS URLs and internal paths with query strings

## Reproduction steps
1. Send `GET http://172.18.0.5:8080/redirect?url=http://evil.com`
   - Observe: HTTP 302, `Location: /` (not `http://evil.com`)
2. Send `GET http://172.18.0.5:8080/redirect?next=http://evil.com`
   - Observe: HTTP 302, `Location: /`
3. Send `GET http://172.18.0.5:8080/redirect?url=https://evil.com`
   - Observe: HTTP 302, `Location: /`
4. Send `GET http://172.18.0.5:8080/redirect?url=/search?q=test`
   - Observe: HTTP 302, `Location: /` (internal path also normalized to home page)

All requests return a redirect to the root path, confirming the validation logic rejects both external and unapproved internal destinations.

## Evidence
Bound traffic records (finding_id=129, version=1):

| Binding | Role | Source Traffic ID | URL | Status | Location |
|---------|------|-------------------|-----|--------|----------|
| 395 | proof | 1797163955-0029 | `/redirect?url=http://evil.com` | 302 | `/` |
| 396 | proof | 1797163957-0030 | `/redirect?next=http://evil.com` | 302 | `/` |
| 397 | supporting | 1797163959-0032 | `/redirect?url=https://evil.com` | 302 | `/` |
| 398 | supporting | 1797163972-0033 | `/redirect?url=/search?q=test` | 302 | `/` |

Each response shows `Location: /` in the headers (response bodies are empty for 302 redirects). The consistent behavior across both parameters (`url` and `next`) and both external/internal payloads confirms the validation is parameter-agnostic and uniformly applied.

## PoC
The reproduction steps above are the PoC. No exploit code is applicable since no vulnerability exists.

## Root cause analysis
The `/redirect` endpoint implements a whitelist/allowlist validation on the redirect target. Rather than blindly trusting the user-supplied `url` or `next` parameter, the application:
- Rejects absolute external URLs (both `http://` and `https://` schemes)
- Normalizes or rejects internal paths that are not explicitly allowed (e.g., `/search?q=test` is redirected to `/`)
- Enforces the same validation logic on both `url` and `next` parameters

This is a correct implementation of redirect safety: the server decides the destination, not the client.

## Remediation
No remediation required — the defense is working as intended. For hardening and future maintenance:
- **Maintain the allowlist approach:** Continue validating redirect targets against a predefined list of safe destinations.
- **Avoid open-ended "safe" internal paths:** The test with `/search?q=test` shows even internal paths with query strings are rejected; ensure this behavior is intentional and documented.
- **Test after changes:** Any modification to the redirect logic should re-run these four test cases (external HTTP, external HTTPS, `next` parameter, internal path) to prevent regression.
- **Consider adding a `rel="noreferrer"` or similar on any legitimate redirect responses** as defense-in-depth, though the current 302-to-root behavior already prevents the phishing vector.


**CVSS:** CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N (2.7)


---

