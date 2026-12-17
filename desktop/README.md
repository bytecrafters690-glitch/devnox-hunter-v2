# DEVNOX HUNTER Desktop (Windows + Linux)

A thin, professional desktop client for your hosted DEVNOX HUNTER backend.

## How it works

- The app is an **Electron shell**. It does not bundle the frontend — it loads the
  interface directly from **your hosted backend**. Install it on any PC, enter your
  backend address once (e.g. `https://hunter.yourcompany.com`), and it connects.
- **Frontend update = backend deploy.** When you update the frontend on the backend,
  every installed app gets it immediately on next load. No app update needed.
- **Shell update = electron-updater.** When you release a new desktop shell version,
  installed apps check the update feed, show an "Update available" dialog with a
  download option, show download progress, and offer restart-to-install — the same
  flow as professional desktop apps.

Electron was chosen because one codebase produces the Windows NSIS installer and the
Linux AppImage/deb, and electron-updater provides the complete update flow (check,
notify, download progress, restart-to-install) on both platforms. Tauri would give a
smaller binary but needs Rust tooling on the build machine and its updater needs a
signed update manifest setup; for a server-loaded frontend the size difference does
not matter, so Electron is the practical default.

## First launch

1. Install the app (Windows `.exe` or Linux `.AppImage` / `.deb`).
2. On first launch the **Server Settings** screen appears. Enter your backend
   address, press **Test connection**, then **Save and connect**.
3. The address is saved on that PC. Change it later from the menu:
   **DEVNOX HUNTER → Server Settings…**

No server address is hardcoded. The update feed baked into the build
(`package.json` → `build.publish`) is a placeholder
(`https://updates.example.com/devnox-hunter/`) — replace it with your own feed
address before distributing, or set it per-PC in Server Settings.

## Building

```bash
cd desktop
npm install
npm run dist:linux   # AppImage + deb  (run on Linux)
npm run dist:win     # NSIS installer  (run on Windows, or use GitHub Actions)
```

Windows installers should be built on Windows. The repository workflow
`.github/workflows/desktop-build.yml` does this on a GitHub Windows runner:
push the code, open the **Actions** tab, run **Build DEVNOX HUNTER Desktop**,
and download the `devnox-hunter-windows` artifact (installer + `latest.yml`).

## Releasing a shell update

1. Bump `version` in `desktop/package.json` (e.g. `1.0.0` → `1.0.1`).
2. Build the installers (locally for Linux, GitHub Actions for Windows).
3. Upload to your update feed folder (plain HTTPS static hosting is enough):
   - Windows: `DEVNOX HUNTER Setup x.y.z.exe`, `latest.yml`, `*.blockmap`
   - Linux: `DEVNOX HUNTER-x.y.z.AppImage`, `latest-linux.yml`
4. Installed apps check on launch and every 6 hours, and show the update dialog.
   Users can also check manually: **DEVNOX HUNTER → Check for Updates…**

Alternative feed: GitHub Releases. Change `build.publish` to
`{ "provider": "github", "owner": "<your-github-user>", "repo": "<your-repo>" }`
and publish releases with the installer files attached; electron-updater reads
them from the release assets. Use a private repo only with a token strategy —
for client distribution a public release repo or your own HTTPS feed is simpler.

Note: Linux `.deb` installs do not self-update through electron-updater
(AppImage does). Offer the AppImage as the auto-updating Linux build.

## Backend hosting requirements

- **HTTPS is required in production** (valid certificate, e.g. Let's Encrypt via
  Caddy/nginx in front of the backend). The app warns on plain HTTP and blocks
  invalid certificates unless the user explicitly overrides.
- The frontend and API must be served from the **same origin** the app connects to
  (the backend already serves the embedded frontend, so this holds). Same-origin
  means no CORS configuration is needed for the desktop app.
- Login cookies: keep them `Secure` + `HttpOnly` behind HTTPS. If the backend is
  behind a reverse proxy, make sure it forwards the real scheme/host so cookies
  and redirects stay on the public HTTPS origin.
- Compatibility: because the frontend always comes from the backend, shell/backend
  version skew is minimal. If you ever change the shell contract (settings, update
  feed), bump the shell version and note the minimum backend version in the
  release notes; the app shows its version on the Server Settings screen.

## Security notes

- `contextIsolation: true`, `nodeIntegration: false`, `sandbox: true`.
- Only the configured backend origin loads inside the app; external links open in
  the system browser.
- Certificate errors block by default with an explicit warning dialog.
- Backend down / offline shows a clear error screen with Retry and Server
  Settings — never a blank page.
