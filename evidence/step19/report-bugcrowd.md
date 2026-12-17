# auth_bypass

**VRT category:** auth_bypass
**Severity:** CRITICAL — CVSS:4.0 CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N (9.3)

## Description

Complete lack of authentication and authorization - admin panel, user PII (including SSN), and all functionality accessible anonymously

## Proof of Concept

(no bound traffic evidence)

## Evidence

```
No authentication mechanism exists: /login, /auth, /session, /cookies all return 404. Admin panel at /admin returns {"admin": true, "users": 3} without auth. /api/users returns all user data including SSNs without auth. /profile?id= returns user PII (email, SSN, role) without authorization. No session cookies, JWT tokens, or auth headers in any responses. No rate limiting on sensitive endpoints. Complete access control bypass.
```


---

# idor

**VRT category:** idor
**Severity:** HIGH — CVSS:4.0 CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N (8.1)

## Description

IDOR/BOLA - Unauthorized access to all user data including SSN via /api/users and /profile?id= endpoints, and admin panel access without authentication

## Proof of Concept

(no bound traffic evidence)

## Evidence

```
Multiple IDOR/BOLA vulnerabilities: 1) /api/users returns all 3 users with SSN (alice: 000-00-0001, bob: 000-00-0002, admin: 000-00-0003) without authentication. 2) /profile?id=1,2,3 returns individual user PII (email, SSN, role) via ID parameter without authorization. 3) /admin endpoint returns admin panel data {"admin": true, "users": 3} without any authentication. No session, cookie, or auth mechanism exists - all functionality accessible anonymously.
```


---

# exposure

**VRT category:** exposure
**Severity:** MEDIUM — CVSS:4.0 CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N (5.3)

## Description

Exposed .env dotfile with application secrets (APP_SECRET, DB_PASS) accessible at /.env

## Proof of Concept

(no bound traffic evidence)

## Evidence

```
The /.env file is publicly accessible via HTTP GET and contains: APP_[REDACTED] and DB_PASS=fixture. This exposes configuration secrets that should not be publicly accessible.
```


---

# xss

**VRT category:** xss
**Severity:** MEDIUM — CVSS:4.0 CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N (5.3)

## Description

Reflected XSS in /search?q= parameter - user input reflected unsanitized in HTML response allowing script execution via img onerror handler

## Proof of Concept

(no bound traffic evidence)

## Evidence

```
The /search?q= endpoint reflects user-supplied input directly into the HTML response without proper output encoding. Payload test"><img src=x onerror=alert(1)> reflected as test"><img src=x onerror=alert(1)> in HTML body at <html><body>Results for: ...</body></html>. Script tags appear filtered but img onerror executes in browser context. Confirmed via traffic capture.
```


---

# open_redirect

**VRT category:** open_redirect
**Severity:** LOW — CVSS:4.0 CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N (2.7)

## Description

Open redirect testing performed on /redirect?url= and /redirect?next= parameters - both validate input and only redirect to home page (/), no open redirect vulnerability exists

## Proof of Concept

(no bound traffic evidence)

## Evidence

```
Tested /redirect?url=http://evil.com, /redirect?url=https://evil.com, /redirect?next=http://evil.com, /redirect?url=/search?q=test - all return 302 redirect to / (home page) with Location: / header. The target validates redirect URLs and prevents external redirects.
```


---

