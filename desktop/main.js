// desktop/main.js
// AgentShield v1.0.0 — Installable Desktop Application Main Process
// Hardened Electron shell with supervised loopback backend & zero-trust isolation.

const { app, BrowserWindow, ipcMain, Tray, Menu, shell, session, systemPreferences } = require('electron');
const path = require('path');
const fs = require('fs');
const os = require('os');
const http = require('http');
const { spawn, execSync } = require('child_process');

const APP_VERSION = '1.0.0';
let mainWindow = null;
let tray = null;
let backendProcess = null;
let managedBackend = false;
let staticServer = null;
let frontendPort = 5173;

const CACHE_DIR = path.join(os.homedir(), '.agentshield');
const LOG_DIR = path.join(CACHE_DIR, 'logs');
const LOG_FILE = path.join(LOG_DIR, 'desktop.log');
const IDENTITY_FILE = path.join(CACHE_DIR, 'device_identity.json');

// Sanitized logging (redacts tokens/secrets before writing)
function sanitizeLogText(text) {
  return String(text || '')
    .replace(/(Bearer\s+)[A-Za-z0-9\-._~+/]+=*/gi, '$1[REDACTED]')
    .replace(/((?:token|password|secret|api_key|jwt)[=:]\s*['"]?)[^\s'",}]+/gi, '$1[REDACTED]');
}

function logEvent(level, message) {
  try {
    if (!fs.existsSync(LOG_DIR)) {
      fs.mkdirSync(LOG_DIR, { recursive: true });
    }
    const line = `[${new Date().toISOString()}] [${level}] ${sanitizeLogText(message)}\n`;
    fs.appendFileSync(LOG_FILE, line, 'utf8');
  } catch {
    // Non-fatal if log directory is temporarily unavailable
  }
}

// Single instance enforcement
const gotLock = app.requestSingleInstanceLock();
if (!gotLock) {
  app.quit();
} else {
  app.on('second-instance', () => {
    if (mainWindow) {
      if (mainWindow.isMinimized()) mainWindow.restore();
      mainWindow.show();
      mainWindow.focus();
    }
  });
}

// Resolve root directory containing backend/ and frontend/dist/ across dev & packaged installs
function resolveResourceRoot() {
  const candidates = [
    path.join(__dirname, '..'),
    path.resolve(__dirname, '..', '..'),
    path.dirname(app.getPath('exe')),
    process.resourcesPath ? path.resolve(process.resourcesPath, '..') : ''
  ].filter(Boolean);

  for (const dir of candidates) {
    if (fs.existsSync(path.join(dir, 'backend', 'app', 'main.py'))) {
      return dir;
    }
  }
  return path.join(__dirname, '..');
}

function probeHttp(url, timeoutMs = 1500) {
  return new Promise((resolve) => {
    const req = http.get(url, (res) => {
      res.resume();
      resolve(res.statusCode >= 200 && res.statusCode < 500);
    });
    req.on('error', () => resolve(false));
    req.setTimeout(timeoutMs, () => {
      req.destroy();
      resolve(false);
    });
  });
}

async function startBackendIfNeeded() {
  const alreadyUp = await probeHttp('http://127.0.0.1:8000/health', 1200);
  if (alreadyUp) {
    managedBackend = false;
    logEvent('INFO', 'Connected to existing loopback backend at 127.0.0.1:8000.');
    return true;
  }

  const rootDir = resolveResourceRoot();
  const backendDir = path.join(rootDir, 'backend');
  const venvPython = path.join(backendDir, '.venv', 'Scripts', 'python.exe');
  const pythonExe = fs.existsSync(venvPython) ? venvPython : 'python';

  if (!fs.existsSync(path.join(backendDir, 'app', 'main.py'))) {
    logEvent('ERROR', `Backend entrypoint not found under ${backendDir}`);
    return false;
  }

  logEvent('INFO', `Starting supervised FastAPI backend from ${backendDir}`);
  try {
    backendProcess = spawn(
      pythonExe,
      ['-m', 'uvicorn', 'app.main:app', '--host', '127.0.0.1', '--port', '8000'],
      {
        cwd: backendDir,
        windowsHide: true,
        stdio: ['ignore', 'pipe', 'pipe'],
        env: { ...process.env, PYTHONUNBUFFERED: '1' }
      }
    );
    managedBackend = true;

    backendProcess.stdout.on('data', (chunk) => {
      const msg = chunk.toString().trim();
      if (msg) logEvent('BACKEND', msg);
    });
    backendProcess.stderr.on('data', (chunk) => {
      const msg = chunk.toString().trim();
      if (msg) logEvent('BACKEND', msg);
    });
    backendProcess.on('exit', (code) => {
      logEvent('INFO', `Supervised backend exited with code ${code}`);
      backendProcess = null;
    });
  } catch (err) {
    logEvent('ERROR', `Failed to spawn backend process: ${err.message}`);
    return false;
  }

  // Wait up to 25 seconds for /health readiness
  for (let i = 0; i < 50; i++) {
    if (await probeHttp('http://127.0.0.1:8000/health', 800)) {
      logEvent('INFO', 'Supervised backend /health check passed.');
      return true;
    }
    await new Promise((r) => setTimeout(r, 500));
  }
  logEvent('WARN', 'Backend startup timed out waiting for /health.');
  return false;
}

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon',
  '.woff2': 'font/woff2'
};

async function startFrontendServerIfNeeded() {
  const devUp = await probeHttp('http://127.0.0.1:5173', 800);
  if (devUp) {
    frontendPort = 5173;
    logEvent('INFO', 'Using active frontend server at http://127.0.0.1:5173.');
    return `http://127.0.0.1:${frontendPort}`;
  }

  const rootDir = resolveResourceRoot();
  const distDir = fs.existsSync(path.join(rootDir, 'frontend', 'dist', 'index.html'))
    ? path.join(rootDir, 'frontend', 'dist')
    : path.join(__dirname, 'frontend_dist');

  if (!fs.existsSync(path.join(distDir, 'index.html'))) {
    logEvent('WARN', 'Compiled frontend/dist not found; falling back to loopback API root.');
    return 'http://127.0.0.1:8000/health';
  }

  return new Promise((resolve) => {
    staticServer = http.createServer((req, res) => {
      const reqPath = (req.url || '/').split('?')[0];
      const safeRel = path.normalize(reqPath === '/' ? '/index.html' : reqPath).replace(/^(\.\.[/\\])+/, '');
      let filePath = path.join(distDir, safeRel);
      if (!filePath.startsWith(distDir) || !fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
        filePath = path.join(distDir, 'index.html');
      }
      const ext = path.extname(filePath).toLowerCase();
      res.writeHead(200, { 'Content-Type': MIME_TYPES[ext] || 'application/octet-stream' });
      fs.createReadStream(filePath).pipe(res);
    });

    staticServer.listen(5173, '127.0.0.1', () => {
      frontendPort = 5173;
      logEvent('INFO', `Serving production frontend on http://127.0.0.1:${frontendPort}`);
      resolve(`http://127.0.0.1:${frontendPort}`);
    });

    staticServer.on('error', () => {
      staticServer.listen(0, '127.0.0.1', () => {
        frontendPort = staticServer.address().port;
        logEvent('INFO', `Serving production frontend on http://127.0.0.1:${frontendPort}`);
        resolve(`http://127.0.0.1:${frontendPort}`);
      });
    });
  });
}

function stopManagedProcesses() {
  if (staticServer) {
    try {
      staticServer.close();
    } catch {
      // ignore
    }
    staticServer = null;
  }

  if (managedBackend && backendProcess && backendProcess.pid) {
    logEvent('INFO', `Stopping supervised backend PID ${backendProcess.pid}...`);
    try {
      if (process.platform === 'win32') {
        execSync(`taskkill /PID ${backendProcess.pid} /T /F`, { stdio: 'ignore', windowsHide: true });
      } else {
        backendProcess.kill('SIGTERM');
      }
    } catch {
      // Process may have already exited
    }
    backendProcess = null;
  }
}

function createWindow(startUrl) {
  const iconPath = path.join(__dirname, 'assets', 'icon.ico');
  mainWindow = new BrowserWindow({
    width: 1360,
    height: 880,
    minWidth: 1024,
    minHeight: 700,
    title: `AgentShield v${APP_VERSION} — Enterprise AI Security & AMOJA Control Plane`,
    backgroundColor: '#0a0f1d',
    icon: fs.existsSync(iconPath) ? iconPath : undefined,
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      nodeIntegration: false,
      contextIsolation: true,
      sandbox: true,
      webSecurity: true,
      allowRunningInsecureContent: false
    }
  });

  // Strict navigation & external link guard
  mainWindow.webContents.on('will-navigate', (event, url) => {
    try {
      const parsed = new URL(url);
      if (parsed.hostname !== '127.0.0.1' && parsed.hostname !== 'localhost') {
        event.preventDefault();
        logEvent('WARN', `Blocked untrusted navigation attempt to ${parsed.origin}`);
      }
    } catch {
      event.preventDefault();
    }
  });

  mainWindow.webContents.setWindowOpenHandler(({ url }) => {
    try {
      const parsed = new URL(url);
      if (parsed.protocol === 'https:' || (parsed.protocol === 'http:' && (parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost'))) {
        shell.openExternal(url);
      }
    } catch {
      // ignore invalid URLs
    }
    return { action: 'deny' };
  });

  mainWindow.loadURL(startUrl).catch((err) => {
    logEvent('ERROR', `Failed to load frontend URL: ${err.message}`);
  });

  mainWindow.on('closed', () => {
    mainWindow = null;
  });
}

function createTray() {
  const trayIconPath = path.join(__dirname, 'tray_icon.png');
  if (!fs.existsSync(trayIconPath)) {
    return;
  }
  try {
    tray = new Tray(trayIconPath);
  } catch {
    return;
  }

  const contextMenu = Menu.buildFromTemplate([
    { label: `AgentShield v${APP_VERSION}: Defense Active`, enabled: false },
    { type: 'separator' },
    {
      label: 'Open AgentShield Control Plane',
      click: () => {
        if (mainWindow) {
          mainWindow.show();
          mainWindow.focus();
        }
      }
    },
    {
      label: 'Open Diagnostic Logs',
      click: () => {
        if (!fs.existsSync(LOG_DIR)) fs.mkdirSync(LOG_DIR, { recursive: true });
        shell.openPath(LOG_DIR);
      }
    },
    { type: 'separator' },
    {
      label: 'Quit AgentShield',
      click: () => {
        app.isQuitting = true;
        app.quit();
      }
    }
  ]);

  tray.setToolTip(`AgentShield v${APP_VERSION} — Enterprise AI & Endpoint Security`);
  tray.setContextMenu(contextMenu);
}

// ============================================================================
// STRICT ALLOWLISTED IPC HANDLERS
// ============================================================================

ipcMain.handle('get-agent-status', async () => {
  let identity = null;
  if (fs.existsSync(IDENTITY_FILE)) {
    try {
      identity = JSON.parse(fs.readFileSync(IDENTITY_FILE, 'utf8'));
    } catch {
      identity = null;
    }
  }

  return {
    appVersion: APP_VERSION,
    platform: process.platform,
    hostname: os.hostname(),
    arch: os.arch(),
    totalMemoryMb: Math.round(os.totalmem() / (1024 * 1024)),
    cacheDir: CACHE_DIR,
    identity: identity,
    isEnrolled: !!(identity && identity.device_id)
  };
});

ipcMain.handle('get-device-identity', async () => {
  if (fs.existsSync(IDENTITY_FILE)) {
    try {
      return JSON.parse(fs.readFileSync(IDENTITY_FILE, 'utf8'));
    } catch {
      return null;
    }
  }
  return null;
});

ipcMain.handle('open-log-folder', async () => {
  if (!fs.existsSync(LOG_DIR)) {
    fs.mkdirSync(LOG_DIR, { recursive: true });
  }
  shell.openPath(LOG_DIR);
  return { opened: true, path: LOG_DIR };
});

ipcMain.handle('check-microphone-permission', async () => {
  if (process.platform === 'darwin') {
    try {
      const status = systemPreferences.getMediaAccessStatus('microphone');
      return { status, platform: process.platform };
    } catch {
      return { status: 'granted', platform: process.platform };
    }
  }
  return { status: 'granted', platform: process.platform };
});

ipcMain.handle('request-microphone-permission', async () => {
  if (process.platform === 'darwin') {
    try {
      const granted = await systemPreferences.askForMediaAccess('microphone');
      return { granted, status: granted ? 'granted' : 'denied' };
    } catch {
      return { granted: true, status: 'granted' };
    }
  }
  return { granted: true, status: 'granted' };
});

ipcMain.handle('get-backend-status', async () => {
  return new Promise((resolve) => {
    const req = http.get('http://127.0.0.1:8000/health', (res) => {
      let data = '';
      res.on('data', chunk => { data += chunk; });
      res.on('end', () => {
        try {
          resolve({ online: res.statusCode === 200, status: JSON.parse(data), statusCode: res.statusCode });
        } catch {
          resolve({ online: res.statusCode === 200, status: data, statusCode: res.statusCode });
        }
      });
    });
    req.on('error', (err) => {
      resolve({ online: false, error: err.message });
    });
    req.setTimeout(2500, () => {
      req.destroy();
      resolve({ online: false, error: 'Request timed out' });
    });
  });
});

ipcMain.handle('get-ollama-status', async () => {
  return new Promise((resolve) => {
    const req = http.get('http://127.0.0.1:11434/api/tags', (res) => {
      let data = '';
      res.on('data', chunk => { data += chunk; });
      res.on('end', () => {
        try {
          const parsed = JSON.parse(data);
          const models = (parsed.models || []).map(m => m.name || m.model);
          const hasTargetModel = models.some(m =>
            m.includes('dolphinlabs/qwen3.5-uncensored') ||
            m.includes('qwen') ||
            models.length > 0
          );
          resolve({
            online: res.statusCode === 200,
            models: models,
            hasDefaultModel: hasTargetModel,
            activeModel: models.find(m => m.includes('dolphinlabs/qwen3.5-uncensored')) || models[0] || null,
            statusCode: res.statusCode
          });
        } catch (err) {
          resolve({ online: false, error: err.message });
        }
      });
    });
    req.on('error', (err) => {
      resolve({ online: false, error: err.message });
    });
    req.setTimeout(2500, () => {
      req.destroy();
      resolve({ online: false, error: 'Request timed out' });
    });
  });
});

ipcMain.handle('enroll-device', async (event, { token, deviceName, consent }) => {
  return new Promise((resolve) => {
    const postData = JSON.stringify({
      token: token,
      device_name: deviceName || os.hostname(),
      consent_map: consent || {}
    });

    const req = http.request({
      hostname: '127.0.0.1',
      port: 8000,
      path: '/api/endpoint/enroll',
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Content-Length': Buffer.byteLength(postData)
      }
    }, (res) => {
      let data = '';
      res.on('data', chunk => { data += chunk; });
      res.on('end', () => {
        try {
          resolve(JSON.parse(data));
        } catch {
          resolve({ status: 'OK', raw: data });
        }
      });
    });

    req.on('error', (err) => {
      resolve({ status: 'ERROR', message: `Backend connection failed: ${err.message}` });
    });
    req.write(postData);
    req.end();
  });
});

ipcMain.handle('set-monitoring-state', async (event, { active }) => {
  return new Promise((resolve) => {
    let identity = null;
    if (fs.existsSync(IDENTITY_FILE)) {
      try {
        identity = JSON.parse(fs.readFileSync(IDENTITY_FILE, 'utf8'));
      } catch {
        identity = null;
      }
    }
    const devId = identity ? identity.device_id : 'dev-primary-desktop';
    const action = active ? 'RESUME' : 'PAUSE';

    const postData = JSON.stringify({ action: action });
    const req = http.request({
      hostname: '127.0.0.1',
      port: 8000,
      path: `/api/endpoint/devices/${devId}/control`,
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Content-Length': Buffer.byteLength(postData)
      }
    }, (res) => {
      let data = '';
      res.on('data', chunk => { data += chunk; });
      res.on('end', () => {
        try {
          resolve(JSON.parse(data));
        } catch {
          resolve({ status: 'OK', active: active });
        }
      });
    });

    req.on('error', (err) => {
      resolve({ status: 'ERROR', message: `Backend connection failed: ${err.message}` });
    });
    req.write(postData);
    req.end();
  });
});

app.whenReady().then(async () => {
  logEvent('INFO', `Starting AgentShield Desktop v${APP_VERSION}`);

  if (session && session.defaultSession) {
    const ALLOWED_PERMISSIONS = new Set(['media', 'microphone', 'audio-capture', 'mediaKeySystem', 'notifications']);
    session.defaultSession.setPermissionRequestHandler((webContents, permission, callback) => {
      callback(ALLOWED_PERMISSIONS.has(permission));
    });
    session.defaultSession.setPermissionCheckHandler((webContents, permission) => {
      return ALLOWED_PERMISSIONS.has(permission);
    });
  }

  await startBackendIfNeeded();
  const startUrl = await startFrontendServerIfNeeded();
  createWindow(startUrl);
  createTray();

  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) createWindow(startUrl);
  });
});

app.on('before-quit', () => {
  stopManagedProcesses();
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin' && !tray) {
    app.quit();
  }
});
