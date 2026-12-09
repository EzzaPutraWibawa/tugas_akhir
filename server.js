const express = require('express');
const http = require('node:http');
const path = require('node:path');
const fs = require('node:fs');

// Load .env early when available (Node 24 native loader)
const envFilePath = path.join(__dirname, '.env');
if (fs.existsSync(envFilePath) && typeof process.loadEnvFile === 'function') {
  try { process.loadEnvFile(envFilePath); } catch (_) {}
}

const DB = require('./repositories');
const ProberService = require('./services/prober');
const TailscaleBridge = require('./services/tailscale_bridge');
const TelegramBot = require('./services/telegram_bot');
const { seedInitialData } = require('./services/fleetService');
const { startBackgroundObserver } = require('./services/ddosMonitorService');
const { startSshMonitor } = require('./services/sshMonitorService');
const { createCorsMiddleware, errorMiddleware } = require('./shared/middleware/errorMiddleware');
const { createWafMiddleware } = require('./shared/middleware/wafGuard');
const { initWebSocketServer, broadcast } = require('./shared/ws/broadcaster');
const publicRoutes = require('./routes/public');
const adminRoutes = require('./routes/admin');

const isServerless = Boolean(
  process.env.NETLIFY ||
  process.env.AWS_LAMBDA_FUNCTION_NAME ||
  process.env.DISABLE_AUTO_START === 'true'
);

const app = express();
app.set('trust proxy', 1);
const server = http.createServer(app);
initWebSocketServer(server, isServerless);

process.on('uncaughtException', (err) => {
  console.error('[Process] Uncaught Exception ditangani secara aman:', err && err.message ? err.message : err);
});

process.on('unhandledRejection', (reason) => {
  console.error('[Process] Unhandled Rejection ditangani secara aman:', reason && reason.message ? reason.message : reason);
});

app.use(createCorsMiddleware());
app.use(express.json({ limit: '512kb' }));
app.use(createWafMiddleware());

// Serve Vite production bundle in dist/ when built; fallback to legacy public/
const distDir = path.join(__dirname, 'dist');
const legacyPublicDir = path.join(__dirname, 'public');
const staticDir = fs.existsSync(path.join(distDir, 'index.html')) ? distDir : legacyPublicDir;
app.use(express.static(staticDir));

// Modular Public & Admin API Routes
app.use(publicRoutes);
app.use(adminRoutes);

// SPA fallback for React client-side navigation (/login, /admin/*)
app.get('*', (req, res, next) => {
  if (req.path.startsWith('/api/') || req.path.startsWith('/agent/')) return next();
  const indexHtml = path.join(staticDir, 'index.html');
  if (fs.existsSync(indexHtml)) return res.sendFile(indexHtml);
  next();
});

app.use('/api', (req, res) => {
  res.status(404).json({
    success: false,
    error: `Endpoint API ${req.method} ${req.originalUrl} tidak ditemukan.`
  });
});

app.use(errorMiddleware);

const prober = new ProberService(broadcast);
let appInitPromise = null;

function initApp() {
  if (!appInitPromise) {
    appInitPromise = (async () => {
      await DB.init();
      await seedInitialData();
    })().catch((err) => {
      appInitPromise = null;
      throw err;
    });
  }
  return appInitPromise;
}

const PORT = process.env.PORT || 3000;

async function startServer() {
  await initApp();

  if (process.env.ENABLE_BACKGROUND_WORKERS !== 'false') {
    prober.start(5000);
    startBackgroundObserver();
    startSshMonitor(30000);
    TelegramBot.startBot().catch(() => {});
  }

  const listenArgs = process.env.HOST ? [PORT, process.env.HOST] : [PORT];
  await new Promise((resolve) => {
    server.listen(...listenArgs, () => {
      const dbInfo = DB.getConnectionInfo();
      console.log('====================================================');
      console.log('[READY] ServerPulse Modern Cyber-SOC Dashboard Aktif');
      console.log(`Dashboard UI : http://localhost:${PORT}`);
      console.log(`WebSocket API: ws://localhost:${PORT}/ws`);
      console.log(`Database Mode: ${dbInfo.mode}`);
      console.log('Target Netdata: http://localhost:19999');
      console.log('====================================================');

      if (process.env.ENABLE_TAILSCALE_BRIDGE !== 'false') {
        TailscaleBridge.startBridge(80, 80);
      }
      resolve();
    });
  });
}

let ready = Promise.resolve();
if (!isServerless) {
  ready = startServer().catch((err) => {
    console.error('[Startup Error] Gagal menginisialisasi ServerPulse:', err);
    process.exit(1);
  });
}

module.exports = { app, server, initApp, startServer, ready };
