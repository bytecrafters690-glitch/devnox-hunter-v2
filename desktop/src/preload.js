const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('devnox', {
  getSettings: () => ipcRenderer.invoke('settings:get'),
  saveSettings: (s) => ipcRenderer.invoke('settings:save', s),
  testConnection: (url) => ipcRenderer.invoke('connection:test', url),
  connect: () => ipcRenderer.invoke('app:connect'),
  openSettings: () => ipcRenderer.invoke('app:open-settings'),
  checkForUpdates: () => ipcRenderer.invoke('update:check'),
  downloadUpdate: () => ipcRenderer.invoke('update:download'),
  installUpdate: () => ipcRenderer.invoke('update:install'),
  onUpdateEvent: (cb) => ipcRenderer.on('update:event', (_e, data) => cb(data)),
  appVersion: () => ipcRenderer.invoke('app:version'),
});
