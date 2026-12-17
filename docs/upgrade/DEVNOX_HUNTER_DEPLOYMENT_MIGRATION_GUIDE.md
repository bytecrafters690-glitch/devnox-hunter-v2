# DEVNOX HUNTER — Deployment and Migration Guide

Date: 2026-11-21
Applies to: existing ARTEX deployments upgrading to the DEVNOX HUNTER branding.
Companion documents: [Rebranding report](DEVNOX_HUNTER_REBRANDING_REPORT.md),
[Validation report](DEVNOX_HUNTER_REBRANDING_VALIDATION.md).

This is a **presentation and naming change**, not a data migration. There is no
new database migration, no schema change and no required data step. Existing
volumes, the PostgreSQL database, keys, users, tasks, findings, evidence and tool
history are used as-is.

---

## 1. What changed for operators

| Item | Before | After | Action needed |
|---|---|---|---|
| Product name (UI, logs, docs) | ARTEX | DEVNOX HUNTER | none |
| Company / copyright | ARTEX authors | DEVNOX SOLUTIONS | none |
| Docker image tag in `docker-compose.yml` | `artex:local` | `devnox-hunter:local` | rebuild once (normal upgrade) |
| Compose service key | `artex` | **`artex` (unchanged)** | none — `docker compose logs/exec artex` still works |
| Container, volume, network names | `artex…`, `pgdata`, `advtool-sliver` | unchanged | none |
| Postgres user / database | `artex` / `artex` | unchanged | none |
| Environment variables | `ARTEX_*` | unchanged | none |
| Cookies / sessions | `artex_token` | unchanged | existing sessions stay signed in |
| Binary / systemd unit / install path | `artex`, `artex.service`, `/opt/artex` | unchanged | none |
| Login username | `ARTEX` | accepts `DEVNOX HUNTER`, `DEVNOX`, legacy `ARTEX` | optional: use the new name |
| Health JSON `service` | `artex` | `devnox-hunter` (+ `product`, `company`) | update probes that compare the literal |
| HAR download filename | `artex-traffic.har`-style | `devnox-hunter-traffic.har` | none (headers and `_artexExchangeId` unchanged) |
| `start.sh` log prefix | `[artex]` | `[devnox-hunter]` | update log filters/alerts |
| Backup file names | `artex-db-*.sql.gz`, `artex-data-*.tar.gz` | unchanged | none |

Deliberately unchanged so that upgrades do not break existing installs: all
`ARTEX_*` variables, the database/user names, volumes, mounts, ports, networks,
capabilities, security options, the binary name, the systemd account, the
`artex_token` cookie, localStorage keys and all wire-level fields.

---

## 2. Docker Compose upgrade (recommended path)

Assumptions: the repository checkout is on the host, `.env` exists, and the
stack currently runs the old image.

```bash
# 1. Stop without touching volumes (down -v would delete data — do NOT use -v)
docker compose down

# 2. Update the checkout to the DEVNOX HUNTER version
git pull            # or copy the new tree over the old one

# 3. Rebuild the image under its new tag
docker compose build artex

# 4. Start again; Postgres data, ./data, ./keys and ./skills are reused
docker compose up -d artex
```

Notes:

- `docker compose up -d` recreates the `artex` service container from
  `devnox-hunter:local`. The service key is still `artex`, so
  `docker compose logs -f artex`, `docker compose exec artex …` and the existing
  network/volume wiring continue to work.
- The old `artex:local` image is left on disk. Remove it only after a successful
  upgrade: `docker image rm artex:local`.
- If an external script or registry mirror still expects `artex:local`, retag
  without rebuilding:
  `docker tag devnox-hunter:local artex:local`.
- `./keys` stays mounted, so JWTs and encrypted values remain valid. Do not
  delete or replace `keys/`.
- No SQL step is required. On start the server applies its idempotent schema as
  before.

### Verification after upgrade

```bash
docker compose ps
docker compose logs --tail=50 artex        # expect "DEVNOX HUNTER <ver> backend listening…"
curl -fsS http://127.0.0.1:8787/api/health # 200
curl -fsS http://127.0.0.1:8787/api/ready  # 200 only when Postgres answers
```

Open the UI: the tab title, login screen and sidebar must read DEVNOX HUNTER.
Log in with the existing password and username `DEVNOX HUNTER` (or `ARTEX`).
Existing tasks, findings, evidence and settings must be present.

---

## 3. Local binary / systemd upgrade

```bash
# same build path as before; the binary is still named "artex"
./build.sh                # or: bash build.sh
# or, for the embedded-UI single binary:
(cd web && npm ci && npm run build:static) && \
  rm -rf server/webui/dist && cp -r web/out server/webui/dist && \
  CGO_ENABLED=0 go build -tags embedui -trimpath -o artex ./cmd/artex

sudo systemctl restart artex   # unit file and ExecStart are unchanged
```

The shipped `docs/examples/artex.service` still uses `User=artex`,
`WorkingDirectory=/opt/artex`, `/opt/artex/keys` and `/opt/artex/artex`; the only
visible change is `Description=DEVNOX HUNTER application`. Existing units need no
edit. `SyslogIdentifier=artex` is kept, so `journalctl -u artex` and any log
filters keep working.

---

## 4. Browser extension

Reload the unpacked extension from `extension/`. The manifest name, popup title
and copy now say DEVNOX HUNTER. Chrome derives the extension ID from the install
path/key, which does not change, so the stored server URL and token are
preserved; the token is still read from the `artex_token` localStorage key.

The popup asks for the "DEVNOX HUNTER URL"; the value is the same
`http://localhost:8787` as before.

---

## 5. Health checks and monitoring

- `GET /api/ready` is unchanged (200 only when Postgres answers).
- `GET /api/health` now returns `"service": "devnox-hunter"` and adds
  `"product": "DEVNOX HUNTER"` and `"company": "DEVNOX SOLUTIONS"`. Any monitor
  that asserted `service == "artex"` must be updated; monitors that only check
  HTTP 200 are unaffected.
- The Docker `HEALTHCHECK` and Compose healthcheck were not changed.
- `start.sh` now prints `[devnox-hunter] …` lines; update alert rules that match
  the old `[artex]` prefix.

---

## 6. Rollback

Rollback is a normal version rollback; data is untouched in both directions.

**Docker:**

```bash
docker compose down                       # keep volumes
git checkout <previous-version>           # old compose references artex:local
docker compose build artex
docker compose up -d artex
```

If the old `artex:local` image is still on disk, `docker compose up -d artex`
with the previous compose file starts it without rebuilding. If you already
removed it, either rebuild from the previous checkout as above or retag the
current image and start the old compose file:

```bash
docker tag devnox-hunter:local artex:local
docker compose up -d artex
```

**Local/systemd:** rebuild the previous commit (binary name unchanged) and
`sudo systemctl restart artex`. The database schema is the same, so no
down-migration is required; older builds ignore the two added health fields.

**Keys and data:** never delete `keys/`, `data/`, the `pgdata` volume or the
database when rolling back. No rebranding state is stored in them; the only
identity values that persist are the pre-existing `ARTEX` account/JWT subject,
which both builds understand.

---

## 7. Security and data-preservation statement

- Database contents, users, tasks, campaigns, findings, evidence, traffic and
  tool history are untouched by this change.
- PostgreSQL is not reset or recreated; no table or column was renamed.
- Historical migrations and their checksums were not modified; no new migration
  was added because no branding is stored in the schema.
- Encryption keys and credentials were not modified. The encrypted envelope key
  `__artex_enc` is unchanged.
- Authentication, authorization, Target Gate, scope/egress rules, approval gates
  and budgets were not altered.
- No feature was removed, no mock was added, and no test result is claimed here
  beyond what the validation report records.
- Docker image build/run was not executed on the authoring host (Docker absent);
  the commands above are the standard, previously documented upgrade path.

---

## Roman Urdu khulasa

- Ye sirf naam aur branding ki tabdeeli hai — database migration ki zaroorat
  nahi. Volumes, `pgdata`, `data/`, `keys/`, users, tasks, findings aur evidence
  sab waisay hi rehte hain.
- Docker me image ka tag `devnox-hunter:local` ho gaya hai, lekin service ka naam
  `artex` hi hai, is liye purane `docker compose logs/exec artex` commands aur
  mounts kaam karte rahenge. Upgrade ke liye `docker compose down` (bina `-v`),
  naya code, `docker compose build artex`, phir `docker compose up -d artex`.
- Tamam `ARTEX_*` environment variables, database/user names, cookies
  (`artex_token`), binary `artex`, systemd unit aur `/opt/artex` paths waisay hi
  hain.
- Login ab `DEVNOX HUNTER`, `DEVNOX` ya purana `ARTEX` — teenon se ho sakta hai;
  purane sessions khatam nahi hote.
- Health check me `service` ki value `devnox-hunter` ho gayi hai aur `product`/
  `company` fields add hue hain; agar kisi monitor ne literal `artex` check kiya
  tha to usay update karein.
- Rollback: purana version checkout karke dobara build/restart; data ya keys ko
  kabhi delete na karein. Docker build is host par test nahi hua (Docker nahi
  hai).
