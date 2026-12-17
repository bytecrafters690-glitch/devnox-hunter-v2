---
name: wordlist-library
description: "Curated dictionaries for brute force, credential testing and discovery: passwords, usernames, credential pairs, device defaults, 19 service dictionary categories, subdomains, DNS resolvers, web directories, middleware/service panels and webshell names (237 list files). Call wordlist_lookup for a ready 'seclists:aboutsecurity/<path>' value."
metadata:
  tags: "wordlist,dictionary,password,username,credential,brute-force,dir-fuzz,subdomain,dns,port,default-credential,字典,爆破,默认口令"
  category: "recon"
  source: "AboutSecurity Dic/"
---

# Wordlist library

Dictionaries are mounted read-only at `/opt/seclists/aboutsecurity`, so every
advanced tool that accepts a wordlist can use `seclists:aboutsecurity/<path>`:
`hydra` (`userlist`/`passlist`), `kiterunner` (`wordlist`), `kerbrute`, `jwt_tool`
and the seclists list/wordlist operations. Metadata (`usage`/`description`) is
Chinese; file contents are plain lists.

Categories: auth (47), network (4), port (43), regular (29), web (110).

## How to use (autonomous)

1. Pick the input type: usernames/passwords or credential pairs (auth), service
   defaults (port/<service>), directories/params (web), subdomains/DNS (network),
   ports (port/port.txt).
2. Call `wordlist_lookup(category="auth/password", keyword="top")` or
   `wordlist_lookup(category="port/mysql")`. Results include `lines`, `bytes`,
   `seclists` (ready value) and usage notes.
3. Pass the `seclists` value directly to the advanced tool input, for example
   `userlist=seclists:aboutsecurity/port/mysql/user.txt`.
4. If the SecLists root was reconfigured, copy the absolute path into the task
   working directory and pass the relative file name instead.
5. Keep attempts bounded: hydra enforces its own limits; for other tools cap
   concurrency and stop after the configured budget.

## Fallback search (tool unavailable)

- `INDEX.md` — every file with description/usage.
- `ls /opt/seclists/aboutsecurity/port`
- `wc -l /opt/seclists/aboutsecurity/auth/password/*.txt`

## Cautions

- Credential testing is authorization-gated; the autonomous mode auto-authorizes
  in-scope runs, but scope still applies.
- Use small, targeted lists first (top-N) before large lists.
