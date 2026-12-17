// DEVNOX HUNTER desktop shell.
// The shell loads the frontend served by YOUR hosted backend, so a frontend
// update deployed on the backend reaches every client immediately.
// The shell itself updates through electron-updater (see README.md).
const { app, BrowserWindow, ipcMain, shell, dialog, Menu, Notification } = require('electron');
const path = require('path');
const fs = require('fs');
const https = require('https');
const http = require('http');

let autoUpdater = null;
try {
  ({ autoUpdater } = require('electron-updater'));
} catch (_) {
  autoUpdater = null;
}

const SETTINGS_FILE = () => path.join(app.getPath('userData'), 'settings.json');
const DEFAULTS = {
  // Placeholder only — set your real backend address on first launch
  // (Settings screen) or edit settings.json in the app data folder.
  backendUrl: '',
  // Generic HTTPS update feed for shell updates. Leave empty to use the
  // publish URL baked in at build time (package.json > build.publish).
  updateFeedUrl: '',
};

let mainWindow = null;
let settings = { ...DEFAULTS };
let updateState = { status: 'idle', version: null, percent: 0, error: null };

function loadSettings() {
  try {
    const raw = fs.readFileSync(SETTINGS_FILE(), 'utf8');
    settings = { ...DEFAULTS, ...JSON.parse(raw) };
  } catch (_) {
    settings = { ...DEFAULTS };
  }
  return settings;
}

function saveSettings(next) {
  settings = { ...settings, ...next };
  fs.mkdirSync(path.dirname(SETTINGS_FILE()), { recursive: true });
  fs.writeFileSync(SETTINGS_FILE(), JSON.stringify(settings, null, 2));
  return settings;
}

function normalizeUrl(input) {
  if (!input) return '';
  let url = String(input).trim();
  if (!/^https?:\/\//i.test(url)) url = 'https://' + url;
  return url.replace(/\/+$/, '');
}

function backendOrigin() {
  try {
    return new URL(normalizeUrl(settings.backendUrl)).origin;
  } catch (_) {
    return null;
  }
}

// Probe the backend root. Any HTTP response (even 401/404) proves the
// server is reachable; only network/TLS failures count as unreachable.
function testConnection(rawUrl) {
  return new Promise((resolve) => {
    const url = normalizeUrl(rawUrl);
    let parsed;
    try {
      parsed = new URL(url);
    } catch (_) {
      return resolve({ ok: false, error: 'Invalid address. Example: https://hunter.yourcompany.com' });
    }
    const lib = parsed.protocol === 'http:' ? http : https;
    const req = lib.get(url, { timeout: 8000 }, (res) => {
      res.resume();
      resolve({
        ok: true,
        status: res.statusCode,
        secure: parsed.protocol === 'https:',
        warning:
          parsed.protocol === 'http:'
            ? 'This address uses plain HTTP. Use HTTPS in production so logins and data stay encrypted.'
            : null,
      });
    });
    req.on('timeout', () => {
      req.destroy();
      resolve({ ok: false, error: 'Connection timed out. Check the address and that the backend is running.' });
    });
    req.on('error', (err) => {
      resolve({ ok: false, error: `Cannot reach server: ${err.message}` });
    });
  });
}

function localPage(name) {
  return path.join(__dirname, 'renderer', name);
}

function showSetup() {
  mainWindow.loadFile(localPage('setup.html'));
}

function showError(message) {
  mainWindow.loadFile(localPage('error.html'), {
    query: { message: message || 'The backend could not be reached.', url: settings.backendUrl || '' },
  });
}

async function connectToBackend() {
  const url = normalizeUrl(settings.backendUrl);
  if (!url) return showSetup();
  const probe = await testConnection(url);
  if (!probe.ok) return showError(probe.error);
  mainWindow.loadURL(url);
}

function isAllowedNavigation(targetUrl) {
  const origin = backendOrigin();
  if (!origin) return false;
  try {
    return new URL(targetUrl).origin === origin;
  } catch (_) {
    return false;
  }
}

function createWindow() {
  mainWindow = new BrowserWindow({
    width: 1400,
    height: 900,
    minWidth: 900,
    minHeight: 600,
    backgroundColor: '#0b1220',
    title: 'DEVNOX HUNTER',
    icon: path.join(__dirname, '..', 'build', 'icon.png'),
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
    },
  });

  // Only the configured backend origin may load inside the app.
  // Everything else opens in the system browser.
  mainWindow.webContents.on('will-navigate', (event, targetUrl) => {
    if (targetUrl.startsWith('file://')) return;
    if (!isAllowedNavigation(targetUrl)) {
      event.preventDefault();
      shell.openExternal(targetUrl);
    }
  });
  mainWindow.webContents.setWindowOpenHandler(({ url }) => {
    if (isAllowedNavigation(url)) return { action: 'allow' };
    shell.openExternal(url);
    return { action: 'deny' };
  });

  mainWindow.webContents.on('did-fail-load', (_e, code, description, validatedUrl, isMainFrame) => {
    if (!isMainFrame) return;
    if (validatedUrl && validatedUrl.startsWith('file://')) return;
    if (code === -3) return; // aborted (redirects)
    showError(`Could not load the backend (${description || code}). It may be offline or restarting.`);
  });

  buildMenu();
  connectToBackend();
}

function buildMenu() {
  const template = [
    {
      label: 'DEVNOX HUNTER',
      submenu: [
        { label: 'Reconnect', accelerator: 'CmdOrCtrl+R', click: () => connectToBackend() },
        { label: 'Server Settings…', click: () => showSetup() },
        { type: 'separator' },
        { label: 'Check for Updates…', click: () => checkForUpdates(true) },
        { type: 'separator' },
        { role: 'quit' },
      ],
    },
    { role: 'editMenu' },
    {
      label: 'View',
      submenu: [
        { role: 'zoomIn' },
        { role: 'zoomOut' },
        { role: 'resetZoom' },
        { type: 'separator' },
        { role: 'togglefullscreen' },
      ],
    },
  ];
  Menu.setApplicationMenu(Menu.buildFromTemplate(template));
}

// ---- Shell auto-update (electron-updater) ----
function emitUpdate() {
  if (mainWindow && !mainWindow.isDestroyed()) {
    mainWindow.webContents.send('update:event', updateState);
  }
}

function setupUpdater() {
  if (!autoUpdater || !app.isPackaged) return;
  autoUpdater.autoDownload = false; // user chooses when to download
  autoUpdater.autoInstallOnAppQuit = true;
  if (settings.updateFeedUrl) {
    autoUpdater.setFeedURL({ provider: 'generic', url: normalizeUrl(settings.updateFeedUrl) + '/' });
  }
  autoUpdater.on('update-available', (info) => {
    updateState = { status: 'available', version: info.version, percent: 0, error: null };
    emitUpdate();
    if (Notification.isSupported()) {
      new Notification({
        title: 'DEVNOX HUNTER update available',
        body: `Version ${info.version} is ready to download. Open the app menu: Check for Updates.`,
      }).show();
    }
    dialog
      .showMessageBox(mainWindow, {
        type: 'info',
        title: 'Update available',
        message: `DEVNOX HUNTER ${info.version} is available.`,
        detail: 'Download it now? The app will restart to install when you are ready.',
        buttons: ['Download update', 'Later'],
        defaultId: 0,
      })
      .then(({ response }) => {
        if (response === 0) downloadUpdate();
      });
  });
  autoUpdater.on('update-not-available', () => {
    updateState = { status: 'up-to-date', version: app.getVersion(), percent: 0, error: null };
    emitUpdate();
  });
  autoUpdater.on('download-progress', (p) => {
    updateState = { ...updateState, status: 'downloading', percent: Math.round(p.percent) };
    emitUpdate();
    if (mainWindow) mainWindow.setProgressBar(p.percent / 100);
  });
  autoUpdater.on('update-downloaded', (info) => {
    updateState = { status: 'downloaded', version: info.version, percent: 100, error: null };
    emitUpdate();
    if (mainWindow) mainWindow.setProgressBar(-1);
    dialog
      .showMessageBox(mainWindow, {
        type: 'info',
        title: 'Update ready',
        message: `DEVNOX HUNTER ${info.version} has been downloaded.`,
        detail: 'Restart now to install, or it will install automatically when you quit.',
        buttons: ['Restart and install', 'Later'],
        defaultId: 0,
      })
      .then(({ response }) => {
        if (response === 0) autoUpdater.quitAndInstall();
      });
  });
  autoUpdater.on('error', (err) => {
    updateState = { ...updateState, status: 'error', error: String(err && err.message ? err.message : err) };
    emitUpdate();
    if (mainWindow) mainWindow.setProgressBar(-1);
  });
}

function checkForUpdates(manual) {
  if (!autoUpdater || !app.isPackaged) {
    if (manual) {
      dialog.showMessageBox(mainWindow, {
        type: 'info',
        title: 'Updates',
        message: 'Update checks run in the installed app.',
        detail: `This is version ${app.getVersion()} (development/unpackaged build).`,
      });
    }
    return Promise.resolve(updateState);
  }
  updateState = { ...updateState, status: 'checking', error: null };
  emitUpdate();
  return autoUpdater
    .checkForUpdates()
    .then(() => updateState)
    .catch((err) => {
      updateState = { ...updateState, status: 'error', error: String(err.message || err) };
      emitUpdate();
      if (manual) {
        dialog.showMessageBox(mainWindow, {
          type: 'warning',
          title: 'Update check failed',
          message: 'Could not check for updates.',
          detail: updateState.error,
        });
      }
      return updateState;
    });
}

function downloadUpdate() {
  if (!autoUpdater) return;
  updateState = { ...updateState, status: 'downloading', percent: 0 };
  emitUpdate();
  autoUpdater.downloadUpdate().catch((err) => {
    updateState = { ...updateState, status: 'error', error: String(err.message || err) };
    emitUpdate();
  });
}

// Certificate problems: never silently accept. Warn and block by default.
app.on('certificate-error', (event, _webContents, url, error, _certificate, callback) => {
  event.preventDefault();
  dialog
    .showMessageBox(mainWindow, {
      type: 'warning',
      title: 'Certificate problem',
      message: 'The server certificate could not be verified.',
      detail: `${url}\n${error}\n\nThis can mean a misconfigured server or an interception attempt. Only continue if you trust this server and know why the certificate is invalid.`,
      buttons: ['Block (recommended)', 'Continue anyway'],
      defaultId: 0,
      cancelId: 0,
    })
    .then(({ response }) => callback(response === 1));
});

ipcMain.handle('settings:get', () => settings);
ipcMain.handle('settings:save', (_e, next) => {
  const clean = {};
  if (typeof next.backendUrl === 'string') clean.backendUrl = normalizeUrl(next.backendUrl);
  if (typeof next.updateFeedUrl === 'string') clean.updateFeedUrl = normalizeUrl(next.updateFeedUrl);
  const saved = saveSettings(clean);
  if (autoUpdater && saved.updateFeedUrl) {
    autoUpdater.setFeedURL({ provider: 'generic', url: saved.updateFeedUrl + '/' });
  }
  return saved;
});
ipcMain.handle('connection:test', (_e, url) => testConnection(url));
ipcMain.handle('app:connect', () => connectToBackend());
ipcMain.handle('app:open-settings', () => showSetup());
ipcMain.handle('app:version', () => app.getVersion());
ipcMain.handle('update:check', () => checkForUpdates(true));
ipcMain.handle('update:download', () => downloadUpdate());
ipcMain.handle('update:install', () => {
  if (autoUpdater) autoUpdater.quitAndInstall();
});

app.whenReady().then(() => {
  loadSettings();
  createWindow();
  setupUpdater();
  // Quiet check shortly after launch, then every 6 hours.
  setTimeout(() => checkForUpdates(false), 15000);
  setInterval(() => checkForUpdates(false), 6 * 60 * 60 * 1000);
  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) createWindow();
  });
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit();
});
