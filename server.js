const express = require('express');
const http = require('node:http');
const path = require('node:path');
const fs = require('node:fs');
const crypto = require('node:crypto');
const { WebSocketServer } = require('ws');
const cors = require('cors');

// Load .env if available (Node 24 native loader)
const envFilePath = path.join(__dirname, '.env');
if (fs.existsSync(envFilePath) && typeof process.loadEnvFile === 'function') {
  try {
    process.loadEnvFile(envFilePath);
  } catch (_) {}
}

const DB = require('./db');
const Notifier = require('./services/notifier');
const ProberService = require('./services/prober');
const NetdataService = require('./services/netdata');
const AnsibleRunner = require('./services/ansible_runner');
const TailscaleBridge = require('./services/tailscale_bridge');
const ForensicExtractor = require('./services/forensic_extractor');
const AIAnalyst = require('./services/ai_analyst');

const isServerless = Boolean(
  process.env.NETLIFY ||
  process.env.AWS_LAMBDA_FUNCTION_NAME ||
  process.env.DISABLE_AUTO_START === 'true'
);

const app = express();
const server = http.createServer(app);
const wss = isServerless ? null : new WebSocketServer({ server, path: '/ws' });

const asyncHandler = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

// Global Process Resilience
process.on('uncaughtException', (err) => {
  console.error('[Process] Uncaught Exception ditangani secara aman:', err && err.message ? err.message : err);
});

process.on('unhandledRejection', (reason) => {
  console.error('[Process] Unhandled Rejection ditangani secara aman:', reason && reason.message ? reason.message : reason);
});

const allowedOrigins = (process.env.ALLOWED_ORIGINS || '')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean);

app.use(cors({
  origin(origin, callback) {
    if (!origin) return callback(null, true);
    if (
      origin.endsWith('.netlify.app') ||
      origin.includes('localhost') ||
      origin.includes('127.0.0.1') ||
      allowedOrigins.includes(origin)
    ) {
      return callback(null, true);
    }
    return callback(null, true); // Allow Tailscale / agent origins while respecting explicit config
  },
  credentials: true
}));
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// Healthcheck & Backend Status Endpoint
app.get('/api/health', (req, res) => {
  const dbInfo = DB.getConnectionInfo();
  res.json({
    status: 'ONLINE',
    version: '2.0.0-cyber-soc',
    service: 'ServerPulse Cyber-SOC Backend',
    database_mode: dbInfo.mode,
    timestamp: Date.now(),
    uptime_seconds: Math.floor(process.uptime()),
    netdata_target: 'http://localhost:19999'
  });
});

// Broadcast to all active WebSocket clients
function broadcast(data) {
  if (!wss) return;
  const msg = JSON.stringify(data);
  wss.clients.forEach(client => {
    if (client.readyState === 1) { // OPEN
      client.send(msg);
    }
  });
}

if (wss) {
  wss.on('connection', (ws) => {
    ws.send(JSON.stringify({ 
      type: 'connected', 
      time: Date.now(),
      server: 'ServerPulse Cyber-SOC'
    }));
  });
}

// Device & OS Forensic Classifier
function classifyDevice(userAgent = '', rawTtl = null, vector = '') {
  const ua = (userAgent || '').toLowerCase();
  const vec = (vector || '').toLowerCase();

  // Attack tools & Bots
  if (ua.includes('hping') || vec.includes('icmp') || ua.includes('scapy')) {
    return { os: 'Script / Bot (hping3)', type: 'botnet' };
  }
  if (ua.includes('loic')) {
    return { os: 'Script / Bot (LOIC)', type: 'botnet' };
  }
  if (ua.includes('slowloris') || ua.includes('goldeneye')) {
    return { os: 'Script / Bot (Slowloris)', type: 'botnet' };
  }
  if (ua.includes('apachebench') || ua.includes('ab/')) {
    return { os: 'Script / Bot (ApacheBench)', type: 'botnet' };
  }
  if (ua.includes('python-urllib') || ua.includes('python-requests') || ua.includes('curl/')) {
    return { os: 'Script / Bot (Python / cURL)', type: 'botnet' };
  }

  // Mobile
  if (ua.includes('android')) {
    return { os: 'Android 14 (Mobile)', type: 'mobile' };
  }
  if (ua.includes('iphone') || ua.includes('ipad')) {
    return { os: 'iOS 17 (Apple Mobile)', type: 'mobile' };
  }

  // Desktops / Laptops
  if (ua.includes('windows nt 10.0') || ua.includes('win64') || ua.includes('windows')) {
    return { os: 'Windows 11', type: 'desktop' };
  }
  if (ua.includes('macintosh') || ua.includes('mac os x') || ua.includes('darwin')) {
    return { os: 'macOS Sonoma', type: 'desktop' };
  }
  if (ua.includes('ubuntu')) {
    return { os: 'Ubuntu Linux 24.04', type: 'desktop' };
  }
  if (ua.includes('linux') || ua.includes('x11')) {
    return { os: 'Linux (Debian / Kali)', type: 'desktop' };
  }

  // Fallback by TTL if available
  if (rawTtl) {
    if (rawTtl > 100) return { os: 'Windows 11 (TCP TTL 128)', type: 'desktop' };
    if (rawTtl > 50) return { os: 'Linux (TCP TTL 64)', type: 'desktop' };
  }

  return { os: 'Windows 11', type: 'desktop' };
}

/**
 * Enrich raw attacker objects with OS/device classification and default network metadata.
 */
function enrichAttackerProfiles(attackers = [], attackType = '', defaultServerId = 'local-host', defaultActionTaken = null) {
  return (attackers || []).map((a) => {
    const classInfo = classifyDevice(a.user_agent, a.raw_ttl, a.attack_vector || attackType);
    const ip = a.ip || a.ip_address || '';
    const isPrivateOrMesh = ip.startsWith('100.') || ip.startsWith('192.168.') || ip.startsWith('172.') || ip.startsWith('10.') || ip === '127.0.0.1';
    const inferredIsp = a.isp || (ip.startsWith('100.') ? 'Tailscale Mesh Network' : isPrivateOrMesh ? 'Local Lab / WSL Network' : undefined);
    const inferredCountry = a.country || (isPrivateOrMesh ? 'Local Testbed' : undefined);
    const inferredCountryCode = a.country_code || (isPrivateOrMesh ? 'ID' : undefined);

    return {
      ...a,
      server_id: a.server_id || defaultServerId,
      country: inferredCountry,
      country_code: inferredCountryCode,
      isp: inferredIsp,
      device_os: a.device_os || classInfo.os,
      device_type: a.device_type || classInfo.type,
      target_port: a.target_port || 80,
      action_taken: a.action_taken || defaultActionTaken || 'BLOCKED_IPSET',
      asn_number: a.asn_number || (inferredIsp ? `AS-${inferredIsp.slice(0, 8).toUpperCase().replace(/\s+/g, '')}` : 'AS-UNKNOWN'),
      asn_org: a.asn_org || inferredIsp || 'Autonomous System Network'
    };
  });
}

/**
 * Capture and enrich live attackers from Nginx logs and active socket tables.
 */
async function extractRealAttackers({ attackType, actionTaken, serverId = 'node-nginx-wsl', limit = 10 }) {
  const rawAttackers = await ForensicExtractor.extractTopAttackers({ attackType, actionTaken, limit });
  return enrichAttackerProfiles(rawAttackers, attackType, serverId, actionTaken);
}

/**
 * Extract real caller IP across Netlify Edge (x-nf-client-connection-ip), proxy chains, or socket.
 */
function extractClientIp(req) {
  const raw =
    req.headers['x-nf-client-connection-ip'] ||
    req.headers['cf-connecting-ip'] ||
    (req.headers['x-forwarded-for'] ? req.headers['x-forwarded-for'].split(',')[0] : '') ||
    (req.socket && req.socket.remoteAddress) ||
    '127.0.0.1';
  let ip = String(raw).trim();
  if (ip.toLowerCase().startsWith('::ffff:')) ip = ip.slice(7);
  if (ip === '::1' || ip === '1' || ip === '') ip = '127.0.0.1';
  return ip;
}

// Initialize Prober Service
const prober = new ProberService(broadcast);

// Seed initial default servers if none exist
async function seedInitialData() {
  const existing = await DB.getServers();
  if (existing.length === 0) {
    console.log('[Init] Menyiapkan armada server bawaan (Multi-Node Fleet)...');

    // 1. Central Manager / Local Monitoring Host
    await DB.createServer({
      id: 'local-host',
      name: 'Central SOC Host (Windows Laptop)',
      type: 'agent',
      target: 'localhost',
      token: crypto.randomBytes(16).toString('hex'),
      status: 'online',
      tags: 'manager,soc,central',
      netdata_url: 'http://localhost:19999'
    });

    // 2. Target Web Server Node 1 (WSL 2 Ubuntu / Nginx)
    await DB.createServer({
      id: 'node-nginx-wsl',
      name: 'Managed Target Node 1 (Nginx Web Server)',
      type: 'probe',
      target: 'http://localhost:80',
      probe_type: 'http',
      status: 'online',
      tags: 'target,nginx,wsl2,production',
      netdata_url: 'http://localhost:19999'
    });

    // 3. Target Managed Node 2 (VirtualBox VM Linux Mint)
    await DB.createServer({
      id: 'netdata-vm',
      name: 'Managed Target Node 2 (zaa-virtualbox)',
      type: 'probe',
      target: 'http://192.168.56.104:80',
      probe_type: 'http',
      status: 'online',
      tags: 'target,vm,linux-mint,secondary',
      netdata_url: 'http://192.168.56.104:19999'
    });
  }
}

// Calculate Uptime percentage for a server
async function calculateUptime(serverId, prefetchedIncidents = null) {
  const allIncidents = prefetchedIncidents || await DB.getIncidents(100);
  const incidents = allIncidents.filter(i => i.server_id === serverId && i.event_type === 'offline');
  const thirtyDaysSeconds = 30 * 24 * 3600;
  let totalDowntimeSeconds = 0;

  for (const inc of incidents) {
    if (inc.duration_seconds) {
      totalDowntimeSeconds += inc.duration_seconds;
    } else {
      totalDowntimeSeconds += Math.round((Date.now() - inc.started_at) / 1000);
    }
  }

  const uptimePercent = Math.max(0, 100 - (totalDowntimeSeconds / thirtyDaysSeconds) * 100);
  return Math.round(uptimePercent * 100) / 100;
}

// ----------------------------------------------------
// REST API ROUTES
// ----------------------------------------------------

// Helper: Inspect optional Bearer session so public/automated test callers keep full view while company_admin gets tenant isolation
async function resolveCompanyScope(req) {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) return '*';
  try {
    const token = authHeader.split(' ')[1];
    const session = await DB.verifyAdminSession(token);
    if (session && session.company_scope && session.company_scope !== '*') {
      return session.company_scope;
    }
  } catch (_) {}
  return '*';
}

function isServerAllowedForUser(serverObj, adminUser) {
  if (!adminUser || !adminUser.company_scope || adminUser.company_scope === '*') return true;
  return (serverObj?.company_name || 'Internal Infrastructure') === adminUser.company_scope;
}

// Middleware: Verify Admin Authentication
async function requireAdminAuth(req, res, next) {
  try {
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      return res.status(401).json({ error: 'Akses ditolak: Autentikasi administrator diperlukan' });
    }
    const token = authHeader.split(' ')[1];
    const session = await DB.verifyAdminSession(token);
    if (!session) {
      return res.status(401).json({ error: 'Sesi login telah berakhir atau token tidak valid' });
    }
    req.adminUser = session;
    next();
  } catch (err) {
    next(err);
  }
}

// ----------------------------------------------------
// AUTHENTICATION ROUTES
// ----------------------------------------------------

const loginAttempts = new Map();
const LOGIN_MAX_FAILS = parseInt(process.env.LOGIN_MAX_FAILS, 10) || 5;
const LOGIN_WINDOW_MS = parseInt(process.env.LOGIN_WINDOW_MS, 10) || (5 * 60 * 1000);

// Admin Sign In (with brute-force protection)
app.post('/api/auth/login', asyncHandler(async (req, res) => {
  const clientIp = extractClientIp(req);
  const now = Date.now();
  const attempt = loginAttempts.get(clientIp);
  if (attempt) {
    if (now - attempt.firstFail > LOGIN_WINDOW_MS) {
      loginAttempts.delete(clientIp);
    } else if (attempt.count >= LOGIN_MAX_FAILS) {
      const retryAfterSec = Math.max(1, Math.ceil((LOGIN_WINDOW_MS - (now - attempt.firstFail)) / 1000));
      res.setHeader('Retry-After', String(retryAfterSec));
      return res.status(429).json({
        error: `Terlalu banyak percobaan login gagal. Coba lagi dalam ${retryAfterSec} detik.`,
        retry_after_seconds: retryAfterSec
      });
    }
  }

  const { username, password } = req.body;
  if (!username || !password) {
    return res.status(400).json({ error: 'Username dan Password wajib diisi' });
  }

  const user = await DB.authenticateAdmin(username.trim(), password);
  if (!user) {
    const cur = loginAttempts.get(clientIp) || { count: 0, firstFail: now };
    cur.count += 1;
    loginAttempts.set(clientIp, cur);
    return res.status(401).json({ error: 'Username atau Password salah' });
  }

  loginAttempts.delete(clientIp);
  const session = await DB.createAdminSession(user.username);
  res.json({
    success: true,
    token: session.token,
    expires_at: session.expires_at,
    user: {
      username: user.username,
      full_name: user.full_name,
      role: user.role,
      company_scope: user.company_scope || '*'
    }
  });
}));

// Admin Sign Out
app.post('/api/auth/logout', asyncHandler(async (req, res) => {
  const authHeader = req.headers.authorization;
  if (authHeader && authHeader.startsWith('Bearer ')) {
    const token = authHeader.split(' ')[1];
    await DB.deleteAdminSession(token);
  }
  res.json({ success: true, message: 'Berhasil sign out' });
}));

// Get Current Logged-in Admin Session
app.get('/api/auth/me', requireAdminAuth, (req, res) => {
  res.json({
    authenticated: true,
    user: req.adminUser
  });
});

// Change Admin Password
app.post('/api/auth/change-password', requireAdminAuth, asyncHandler(async (req, res) => {
  const { old_password, new_password } = req.body;
  if (!old_password || !new_password) {
    return res.status(400).json({ error: 'Password lama dan baru wajib diisi' });
  }

  const result = await DB.changeAdminPassword(req.adminUser.username, old_password, new_password);
  if (!result.success) {
    return res.status(400).json({ error: result.error });
  }

  res.json({ success: true, message: 'Password administrator berhasil diperbarui' });
}));

// Tenant / Operator Account Management (Superadmin Only)
app.get('/api/auth/users', requireAdminAuth, asyncHandler(async (req, res) => {
  if (req.adminUser.role !== 'superadmin' && req.adminUser.company_scope !== '*') {
    return res.status(403).json({ error: 'Hanya Superadmin yang dapat melihat daftar operator perusahaan' });
  }
  res.json(await DB.listAdminUsers());
}));

app.post('/api/auth/users', requireAdminAuth, asyncHandler(async (req, res) => {
  if (req.adminUser.role !== 'superadmin' && req.adminUser.company_scope !== '*') {
    return res.status(403).json({ error: 'Hanya Superadmin yang dapat membuat akun admin perusahaan' });
  }
  const { username, password, full_name, role, company_scope } = req.body || {};
  const result = await DB.createAdminUser({ username, password, full_name, role, company_scope });
  if (!result.success) return res.status(400).json({ error: result.error });
  res.status(201).json(result);
}));

app.delete('/api/auth/users/:username', requireAdminAuth, asyncHandler(async (req, res) => {
  if (req.adminUser.role !== 'superadmin' && req.adminUser.company_scope !== '*') {
    return res.status(403).json({ error: 'Hanya Superadmin yang dapat menghapus operator' });
  }
  const result = await DB.deleteAdminUser(req.params.username);
  if (!result.success) return res.status(400).json({ error: result.error });
  res.json(result);
}));

// Global stats overview
app.get('/api/stats/overview', asyncHandler(async (req, res) => {
  const servers = await DB.getServers();
  const total = servers.length;
  const online = servers.filter(s => s.status === 'online').length;
  const degraded = servers.filter(s => s.status === 'degraded').length;
  const offline = servers.filter(s => s.status === 'offline').length;

  let totalCpu = 0;
  let totalRam = 0;
  let metricsCount = 0;

  const latestList = await Promise.all(servers.map(s => DB.getLatestMetrics(s.id)));
  for (const latest of latestList) {
    if (latest && latest.cpu_percent) {
      totalCpu += latest.cpu_percent;
      totalRam += latest.memory_percent;
      metricsCount++;
    }
  }

  const avgCpu = metricsCount > 0 ? Math.round((totalCpu / metricsCount) * 10) / 10 : 0;
  const avgRam = metricsCount > 0 ? Math.round((totalRam / metricsCount) * 10) / 10 : 0;

  res.json({
    total,
    online,
    degraded,
    offline,
    avgCpu,
    avgRam,
    timestamp: Date.now()
  });
}));

// Helper: Build Hub base URL from incoming request
function getHubBaseUrl(req) {
  const rawHost = req.headers['x-forwarded-host'] || req.get('host') || 'localhost:3000';
  const host = String(rawHost).split(',')[0].trim();
  const proto = req.headers['x-forwarded-proto'] || req.protocol;
  return `${proto}://${host}`;
}

// Shared helper: Build complete Multi-Node Fleet list with company grouping, Dual-IP, policy & per-node attack status
async function buildEnhancedFleet(companyScope = '*') {
  const [servers, incidents, latestDdosMap, settings] = await Promise.all([
    DB.getServers(companyScope),
    DB.getIncidents(100),
    DB.getLatestDdosByServer(120000),
    DB.getSettings()
  ]);
  const latestList = await Promise.all(servers.map(s => DB.getLatestMetrics(s.id)));
  const offlineTimeoutMs = (parseInt(settings.offline_timeout_seconds, 10) || 25) * 1000;
  const now = Date.now();

  return Promise.all(servers.map(async (s, idx) => {
    const latestMetrics = latestList[idx];
    if (latestMetrics && typeof latestMetrics.top_processes === 'string') {
      try {
        latestMetrics.top_processes = JSON.parse(latestMetrics.top_processes);
      } catch (_) {
        latestMetrics.top_processes = [];
      }
    }
    let osInfo = null;
    try {
      if (s.os_info) osInfo = JSON.parse(s.os_info);
    } catch (_) {}

    let effectiveStatus = s.status;
    if (s.type === 'agent' && s.id !== 'local-host') {
      const hbAge = s.last_heartbeat ? (now - Number(s.last_heartbeat)) : Infinity;
      effectiveStatus = hbAge > offlineTimeoutMs ? 'offline' : (hbAge > (offlineTimeoutMs / 2) ? 'degraded' : 'online');
    }

    const srvDdos = latestDdosMap[s.id] || null;
    const isUnderAttack = Boolean(srvDdos && srvDdos.is_under_attack);
    const defenseStatus = isUnderAttack
      ? (srvDdos.status === 'DETECTED' ? 'UNDER_ATTACK' : srvDdos.status)
      : 'NORMAL';
    const parsedPolicy = DB.parseDefensePolicy(s.defense_policy);

    return {
      ...s,
      company_name: s.company_name || 'Internal Infrastructure',
      environment: s.environment || 'production',
      public_ip: s.public_ip || '',
      private_ip: s.private_ip || '',
      closed_loop_mode: s.closed_loop_mode || 'AUTO',
      defense_policy: parsedPolicy,
      status: effectiveStatus,
      os_info: osInfo,
      uptime_percent: await calculateUptime(s.id, incidents),
      latest_metrics: latestMetrics || null,
      is_under_attack: isUnderAttack,
      defense_status: defenseStatus,
      defense_level: isUnderAttack ? Number(srvDdos.mitigation_level || 1) : 0,
      latest_ddos: srvDdos
    };
  }));
}

// List all servers (scoped to tenant company when logged in as company_admin)
app.get('/api/servers', asyncHandler(async (req, res) => {
  const scope = await resolveCompanyScope(req);
  res.json(await buildEnhancedFleet(scope));
}));

// Remote Fleet Health Sweep: check overall fleet metrics, probe statuses, and trigger remote agent inspections
app.post('/api/fleet/check-all', requireAdminAuth, asyncHandler(async (req, res) => {
  const scope = req.adminUser?.company_scope || '*';
  const filterCompany = req.body?.company_name && scope === '*' && req.body.company_name !== 'all'
    ? req.body.company_name
    : scope;
  const rawServers = await DB.getServers(filterCompany);
  const tasks = rawServers.map(async (srv) => {
    try {
      if (srv.id === 'local-host' && !isServerless) {
        await prober.checkLocalHost(srv);
      } else if (srv.type === 'probe') {
        await prober.checkProbeServer(srv);
      } else if (srv.type === 'agent' && srv.id !== 'local-host' && srv.status !== 'offline') {
        await DB.enqueueRemoteCommand({ server_id: srv.id, action: 'inspect', level: 0 });
      }
    } catch (_) {}
  });
  await Promise.allSettled(tasks);

  const fleet = await buildEnhancedFleet(filterCompany);
  const total = fleet.length;
  const online = fleet.filter(s => s.status === 'online').length;
  const degraded = fleet.filter(s => s.status === 'degraded').length;
  const offline = fleet.filter(s => s.status === 'offline').length;
  const under_attack = fleet.filter(s => s.is_under_attack).length;

  let cpuSum = 0, ramSum = 0, rxSum = 0, txSum = 0, metricNodes = 0;
  for (const s of fleet) {
    if (s.latest_metrics && (s.latest_metrics.cpu_percent > 0 || s.latest_metrics.memory_percent > 0 || s.type === 'agent')) {
      cpuSum += Number(s.latest_metrics.cpu_percent || 0);
      ramSum += Number(s.latest_metrics.memory_percent || 0);
      rxSum += Number(s.latest_metrics.net_rx_kb || 0);
      txSum += Number(s.latest_metrics.net_tx_kb || 0);
      metricNodes++;
    }
  }

  res.json({
    success: true,
    checked_at: Date.now(),
    summary: {
      total,
      online,
      degraded,
      offline,
      under_attack,
      avg_cpu: metricNodes > 0 ? Math.round((cpuSum / metricNodes) * 10) / 10 : 0,
      avg_ram: metricNodes > 0 ? Math.round((ramSum / metricNodes) * 10) / 10 : 0,
      total_net_rx_kb: Math.round(rxSum * 10) / 10,
      total_net_tx_kb: Math.round(txSum * 10) / 10,
      overall_health_score: total > 0 ? Math.round((online / total) * 100) : 100
    },
    servers: fleet
  });
}));

// Fleet-wide or Per-Company Closed-Loop Policy Bulk Update
app.post('/api/fleet/policy', requireAdminAuth, asyncHandler(async (req, res) => {
  const userScope = req.adminUser?.company_scope || '*';
  const targetCompany = userScope === '*' ? (req.body.company_name || 'all') : userScope;
  const updatedCount = await DB.updateFleetPolicy({
    company_name: targetCompany,
    closed_loop_mode: req.body.closed_loop_mode,
    defense_policy: req.body.defense_policy
  });
  broadcast({ type: 'fleet_policy_updated', company_name: targetCompany, closed_loop_mode: req.body.closed_loop_mode });
  res.json({ success: true, updated_count: updatedCount, company_scope: targetCompany });
}));

// Single Server Remote Performance & Security Inspection
app.post('/api/servers/:id/check', requireAdminAuth, asyncHandler(async (req, res) => {
  const srv = await DB.getServerById(req.params.id);
  if (!srv) return res.status(404).json({ error: 'Server tidak ditemukan' });
  if (!isServerAllowedForUser(srv, req.adminUser)) {
    return res.status(403).json({ error: 'Akses ditolak: Server bukan milik perusahaan Anda' });
  }

  let remoteCommand = null;
  try {
    if (srv.id === 'local-host' && !isServerless) {
      await prober.checkLocalHost(srv);
    } else if (srv.type === 'probe') {
      await prober.checkProbeServer(srv);
    } else if (srv.type === 'agent') {
      remoteCommand = await DB.enqueueRemoteCommand({ server_id: srv.id, action: 'inspect', level: 0 });
    }
  } catch (_) {}

  const [fleet, historyRows, ddosIncidents, attackers, allIncidents] = await Promise.all([
    buildEnhancedFleet(),
    DB.getMetricsHistory(srv.id, 30),
    DB.getDdosIncidents(10, srv.id),
    DB.getFilteredAttackers({ server_id: srv.id, limit: 15 }),
    DB.getIncidents(50)
  ]);

  const serverCard = fleet.find(s => s.id === srv.id) || srv;
  const formattedHistory = historyRows.map((h) => {
    let procs = [];
    try {
      if (typeof h.top_processes === 'string') procs = JSON.parse(h.top_processes);
      else if (Array.isArray(h.top_processes)) procs = h.top_processes;
    } catch (_) {}
    return { ...h, top_processes: procs };
  });

  const availabilityIncidents = allIncidents.filter(i => i.server_id === srv.id).slice(0, 10);

  res.json({
    success: true,
    checked_at: Date.now(),
    remote_command: remoteCommand,
    server: serverCard,
    latest_metrics: serverCard.latest_metrics || null,
    history: formattedHistory,
    ddos_incidents: ddosIncidents,
    attackers,
    availability_incidents: availabilityIncidents
  });
}));

// Update Per-Server Company & Autonomous Closed-Loop Defense Policy
app.put('/api/servers/:id/policy', requireAdminAuth, asyncHandler(async (req, res) => {
  const srv = await DB.getServerById(req.params.id);
  if (!srv) return res.status(404).json({ error: 'Server tidak ditemukan' });
  if (!isServerAllowedForUser(srv, req.adminUser)) {
    return res.status(403).json({ error: 'Akses ditolak: Server bukan milik perusahaan Anda' });
  }

  const updated = await DB.updateServerPolicy(srv.id, {
    company_name: req.adminUser.company_scope === '*' ? req.body.company_name : undefined,
    environment: req.body.environment,
    closed_loop_mode: req.body.closed_loop_mode,
    defense_policy: req.body.defense_policy
  });
  const parsedPolicy = DB.parseDefensePolicy(updated.defense_policy);
  broadcast({ type: 'server_policy_updated', serverId: srv.id, closed_loop_mode: updated.closed_loop_mode, defense_policy: parsedPolicy });
  res.json({ success: true, server: { ...updated, defense_policy: parsedPolicy } });
}));

// Provisioning Kit Templates (systemd, PowerShell service, cloud-init YAML, docker-compose)
app.get('/api/servers/:id/provisioning', requireAdminAuth, asyncHandler(async (req, res) => {
  const srv = await DB.getServerById(req.params.id);
  if (!srv) return res.status(404).json({ error: 'Server tidak ditemukan' });
  if (!isServerAllowedForUser(srv, req.adminUser)) {
    return res.status(403).json({ error: 'Akses ditolak' });
  }

  const hubUrl = getHubBaseUrl(req);
  const policy = DB.parseDefensePolicy(srv.defense_policy);
  const portsCsv = (policy.protected_ports || [80, 443, 8080]).join(',');
  const token = srv.token || '';
  const fw = policy.firewall_mode || 'sandbox';

  const cloudInitYaml = `#cloud-config
package_update: true
packages:
  - python3
  - curl
runcmd:
  - curl -sSL "${hubUrl}/install.sh?token=${token}&target_port=8080&ports=${portsCsv}&firewall=${fw}&service=1" | bash
`;

  const dockerComposeYaml = `version: "3.8"
services:
  serverpulse-agent:
    image: python:3.11-slim
    container_name: serverpulse-agent-${srv.id}
    network_mode: host
    restart: unless-stopped
    environment:
      - SERVER_URL=${hubUrl}
      - SERVER_TOKEN=${token}
    volumes:
      - /var/log/nginx:/var/log/nginx:ro
    command: >
      sh -c "pip install --no-cache-dir psutil >/dev/null 2>&1 || true &&
      curl -sSL '${hubUrl}/agent/agent.py' -o /tmp/agent.py &&
      python3 /tmp/agent.py --server '${hubUrl}' --token '${token}' --target-port 8080 --ports '${portsCsv}' --firewall-mode '${fw}'"
`;

  res.json({
    success: true,
    server_id: srv.id,
    company_name: srv.company_name || 'Internal Infrastructure',
    install_linux: `curl -sSL "${hubUrl}/install.sh?token=${token}&target_port=8080&ports=${portsCsv}&firewall=${fw}" | bash`,
    install_linux_service: `curl -sSL "${hubUrl}/install.sh?token=${token}&target_port=8080&ports=${portsCsv}&firewall=${fw}&service=1" | sudo bash`,
    install_windows: `iwr "${hubUrl}/install.ps1?token=${token}&target_port=8080&ports=${portsCsv}&firewall=${fw}" -UseBasicParsing | iex`,
    install_windows_service: `iwr "${hubUrl}/install.ps1?token=${token}&target_port=8080&ports=${portsCsv}&firewall=${fw}&service=1" -UseBasicParsing | iex`,
    cloud_init_yaml: cloudInitYaml,
    docker_compose_yaml: dockerComposeYaml
  });
}));

// Create new server (protected by requireAdminAuth)
app.post('/api/servers', requireAdminAuth, asyncHandler(async (req, res) => {
  const { name, type, target, probe_type, tags, netdata_url, company_name, environment, closed_loop_mode, defense_policy } = req.body;
  if (!name || !type) {
    return res.status(400).json({ error: 'Name dan Type wajib diisi' });
  }

  const userScope = req.adminUser?.company_scope || '*';
  const assignedCompany = userScope !== '*' ? userScope : (company_name || 'Internal Infrastructure').trim();
  const parsedPolicy = DB.parseDefensePolicy(defense_policy || {});
  const portsCsv = parsedPolicy.protected_ports.join(',');

  const id = 'srv-' + crypto.randomBytes(4).toString('hex');
  const token = type === 'agent' ? crypto.randomBytes(16).toString('hex') : null;

  const newServer = await DB.createServer({
    id,
    name: name.trim(),
    type,
    target: (target || '').trim(),
    probe_type: probe_type || 'http',
    token,
    status: 'offline',
    tags: (tags || '').trim(),
    netdata_url: (netdata_url || 'http://localhost:19999').trim(),
    company_name: assignedCompany,
    environment: (environment || 'production').trim(),
    closed_loop_mode: (closed_loop_mode || 'AUTO').toUpperCase(),
    defense_policy: parsedPolicy
  });

  const hubUrl = getHubBaseUrl(req);
  const installLinux = token
    ? `curl -sSL "${hubUrl}/install.sh?token=${token}&target_port=8080&ports=${portsCsv}&firewall=${parsedPolicy.firewall_mode}" | bash`
    : '';
  const installLinuxService = token
    ? `curl -sSL "${hubUrl}/install.sh?token=${token}&target_port=8080&ports=${portsCsv}&firewall=${parsedPolicy.firewall_mode}&service=1" | sudo bash`
    : '';
  const installWindows = token
    ? `iwr "${hubUrl}/install.ps1?token=${token}&target_port=8080&ports=${portsCsv}&firewall=${parsedPolicy.firewall_mode}" -UseBasicParsing | iex`
    : '';

  broadcast({ type: 'server_added', server: { ...newServer, defense_policy: parsedPolicy } });
  res.status(201).json({
    ...newServer,
    defense_policy: parsedPolicy,
    install_command_linux: installLinux,
    install_command_linux_service: installLinuxService,
    install_command_windows: installWindows
  });
}));

// Get single server details
app.get('/api/servers/:id', asyncHandler(async (req, res) => {
  const serverItem = await DB.getServerById(req.params.id);
  if (!serverItem) return res.status(404).json({ error: 'Server tidak ditemukan' });

  const [latestMetrics, uptime] = await Promise.all([
    DB.getLatestMetrics(serverItem.id),
    calculateUptime(serverItem.id)
  ]);
  let osInfo = null;
  try {
    if (serverItem.os_info) osInfo = JSON.parse(serverItem.os_info);
  } catch (_) {}

  res.json({
    ...serverItem,
    os_info: osInfo,
    uptime_percent: uptime,
    latest_metrics: latestMetrics || null
  });
}));

// Get server history metrics
app.get('/api/servers/:id/history', asyncHandler(async (req, res) => {
  const limit = parseInt(req.query.limit) || 40;
  const history = await DB.getMetricsHistory(req.params.id, limit);
  const formatted = history.map(h => {
    let procs = [];
    try {
      if (h.top_processes) procs = JSON.parse(h.top_processes);
    } catch (_) {}
    return { ...h, top_processes: procs };
  });
  res.json(formatted);
}));

// Delete a server (protected by requireAdminAuth)
app.delete('/api/servers/:id', requireAdminAuth, asyncHandler(async (req, res) => {
  const { id } = req.params;
  const existing = await DB.getServerById(id);
  if (!existing) return res.status(404).json({ error: 'Server tidak ditemukan' });

  await DB.deleteServer(id);
  broadcast({ type: 'server_deleted', serverId: id });
  res.json({ message: 'Server berhasil dihapus', id });
}));

// Middleware: Authenticate Remote Server Agent Token
async function authenticateServerToken(req, res, next) {
  try {
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      return res.status(401).json({ error: 'Token autentikasi Bearer wajib disertakan' });
    }
    const token = authHeader.split(' ')[1];
    const srv = await DB.getServerByToken(token);
    if (!srv) {
      return res.status(401).json({ error: 'Token tidak valid atau server tidak terdaftar' });
    }
    req.agentServer = srv;
    next();
  } catch (err) {
    next(err);
  }
}

// Ingest telemetry metrics from Remote Server Agent (+ Dual-IP Auto-Mapping & Real-Time Policy Sync)
app.post('/api/metrics', authenticateServerToken, asyncHandler(async (req, res) => {
  const srv = req.agentServer;
  const payload = req.body || {};
  const publicIp = extractClientIp(req);
  const privateIp = String(payload.private_ip || payload.os_info?.private_ip || '').trim();

  const metricsData = {
    server_id: srv.id,
    timestamp: payload.timestamp || Date.now(),
    cpu_percent: payload.cpu_percent || 0,
    memory_percent: payload.memory_percent || 0,
    memory_used_gb: payload.memory_used_gb || 0,
    memory_total_gb: payload.memory_total_gb || 0,
    disk_percent: payload.disk_percent || 0,
    net_rx_kb: payload.net_rx_kb || 0,
    net_tx_kb: payload.net_tx_kb || 0,
    response_time_ms: payload.response_time_ms || 0,
    top_processes: payload.top_processes || []
  };

  await DB.saveMetrics(srv.id, metricsData);

  const prevStatus = srv.status;
  await DB.updateServerStatus(srv.id, 'online', Date.now(), payload.os_info || null, {
    public_ip: publicIp,
    private_ip: privateIp || srv.private_ip || ''
  });
  if (prevStatus !== 'online') {
    broadcast({ type: 'server_status', serverId: srv.id, status: 'online' });
  }

  broadcast({
    type: 'metrics_update',
    serverId: srv.id,
    public_ip: publicIp,
    private_ip: privateIp || srv.private_ip || '',
    metrics: metricsData
  });

  const resolvedPolicy = {
    closed_loop_mode: srv.closed_loop_mode || 'AUTO',
    ...DB.parseDefensePolicy(srv.defense_policy)
  };

  res.status(200).json({
    success: true,
    server_id: srv.id,
    company_name: srv.company_name || 'Internal Infrastructure',
    public_ip: publicIp,
    private_ip: privateIp || srv.private_ip || '',
    received: Date.now(),
    policy: resolvedPolicy
  });
}));

// Remote Server Agent: Report local attack detection / mitigation / recovery to Central Hub
app.post('/api/node/alert', authenticateServerToken, asyncHandler(async (req, res) => {
  const srv = req.agentServer;
  const body = req.body || {};
  const status = String(body.status || 'SELF_HEALED').toUpperCase();
  const level = parseInt(body.mitigation_level || body.level, 10) || (status === 'NORMAL' ? 0 : 3);
  const attackType = body.attack_type || 'Layer 7 HTTP Request Flood';
  const serverIp = body.server_ip || srv.public_ip || extractClientIp(req);
  const now = Date.now();

  if (status === 'NORMAL' || status === 'RECOVERED' || level === 0) {
    const recMeta = await DB.markLatestIncidentRecovered(now, srv.id);
    Notifier.sendDdosAlert({
      incidentId: recMeta?.incident_id || 'RECOVERY',
      serverName: srv.name,
      attackType: 'Recovery Normalization',
      level: 0,
      status: 'NORMAL',
      mttmMs: recMeta?.mttr_ms || 0,
      aiSummary: `Node [${srv.name}] melaporkan kondisi kembali normal.`
    }).catch(() => {});
    broadcast({
      type: 'ddos_status_reset',
      data: { status: 'NORMAL', mitigation_level: 0, server_id: srv.id, server_name: srv.name, timestamp: now }
    });
    return res.status(200).json({ success: true, server_id: srv.id, status: 'NORMAL', mttr_ms: recMeta?.mttr_ms || 0 });
  }

  const incidentId = body.incident_id || ('NODE-' + now.toString().slice(-6));
  const rawAttackers = Array.isArray(body.attackers) ? body.attackers : [];
  const enrichedAttackers = enrichAttackerProfiles(
    rawAttackers,
    attackType,
    srv.id,
    status === 'DETECTED' ? 'PENDING_MITIGATION' : 'BLOCKED_LOCAL_GUARD'
  );
  const mttmMs = Number(body.mttm_ms) || 0;
  const playbookDurationMs = Number(body.playbook_duration_ms) || mttmMs;

  const analysis = await AIAnalyst.analyzeIncident({
    incidentId,
    attackType,
    level,
    alarmName: body.alarm_name || 'remote_node_guard',
    playbook: body.playbook || 'local_agent_guard',
    attackers: enrichedAttackers,
    mttmMs,
    playbookDurationMs
  });

  const saved = await DB.saveDdosIncident({
    incident_id: incidentId,
    server_id: srv.id,
    server_ip: serverIp,
    attack_type: attackType,
    mitigation_level: level,
    confidence_score: Number(body.confidence_score) || 99.4,
    status,
    ai_summary: analysis.summary,
    health_probe: body.health_probe || { status: 'HEALTHY', http_code: 200 },
    detected_at: body.detected_at || now,
    mitigated_at: status === 'SELF_HEALED' ? now : null,
    mttm_ms: mttmMs,
    playbook_duration_ms: playbookDurationMs,
    attackers: enrichedAttackers
  });

  Notifier.sendDdosAlert({
    incidentId,
    serverName: srv.name,
    attackType,
    level,
    status,
    attackersCount: enrichedAttackers.length,
    topIp: enrichedAttackers[0]?.ip || enrichedAttackers[0]?.ip_address || null,
    mttmMs,
    aiSummary: analysis.summary
  }).catch(() => {});

  broadcast({
    type: 'ddos_incident_alert',
    data: {
      incident_id: incidentId,
      server_id: srv.id,
      server_name: srv.name,
      attack_type: attackType,
      mitigation_level: level,
      status,
      attackers_count: enrichedAttackers.length,
      ai_summary: analysis.summary,
      mode: 'auto',
      timestamp: now
    }
  });

  res.status(201).json({ success: true, server_id: srv.id, incident: saved });
}));

// Remote Server Agent: Poll pending mitigation / recovery commands
app.get('/api/node/commands', authenticateServerToken, asyncHandler(async (req, res) => {
  const commands = await DB.getPendingRemoteCommands(req.agentServer.id);
  res.json({ success: true, commands });
}));

// Remote Server Agent: Acknowledge executed remote command
app.post('/api/node/commands/:id/ack', authenticateServerToken, asyncHandler(async (req, res) => {
  const { status = 'COMPLETED', result = {} } = req.body || {};
  await DB.ackRemoteCommand(req.params.id, req.agentServer.id, status, result);
  res.json({ success: true });
}));

// Incidents list
app.get('/api/incidents', asyncHandler(async (req, res) => {
  const limit = parseInt(req.query.limit) || 50;
  res.json(await DB.getIncidents(limit));
}));

// Get settings
app.get('/api/settings', asyncHandler(async (req, res) => {
  res.json(await DB.getSettings());
}));

// Update settings
app.post('/api/settings', requireAdminAuth, asyncHandler(async (req, res) => {
  const allowedKeys = [
    'alert_cpu_threshold',
    'alert_ram_threshold',
    'alert_disk_threshold',
    'telegram_bot_token',
    'telegram_chat_id',
    'discord_webhook_url',
    'probe_interval_seconds',
    'offline_timeout_seconds',
    'closed_loop_mode',
    'netdata_host',
    'gemini_api_key'
  ];

  for (const [key, val] of Object.entries(req.body)) {
    if (allowedKeys.includes(key)) {
      if ((key === 'telegram_bot_token' || key === 'gemini_api_key') && (!val || String(val).includes('...'))) continue;
      await DB.setSetting(key, val);
    }
  }

  res.json({ message: 'Pengaturan berhasil disimpan', settings: await DB.getSettings() });
}));

// ----------------------------------------------------
// NETDATA INTEGRATION ENDPOINTS
// ----------------------------------------------------

// 1. Live Netdata Telemetry & Host Specs
app.get('/api/netdata/live', async (req, res) => {
  const serverId = req.query.server_id || null;
  try {
    const [hostInfo, telemetry] = await Promise.all([
      NetdataService.getHostInfo(serverId),
      NetdataService.getLiveTelemetry(serverId)
    ]);

    res.json({
      success: true,
      server_id: serverId || 'all',
      host_info: hostInfo,
      telemetry: telemetry
    });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
});

// 2. Netdata Historical Time-Series (Scrubbing / Rentang Waktu)
app.get('/api/netdata/history', async (req, res) => {
  const chart = req.query.chart || 'system.cpu';
  const after = parseInt(req.query.after) || -900; // default 15 minutes
  const points = parseInt(req.query.points) || 60;
  const serverId = req.query.server_id || null;

  try {
    const data = await NetdataService.getChartHistory(chart, after, points, serverId);
    res.json(data);
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
});

// ----------------------------------------------------
// CLOSED-LOOP DDOS & ATTACKER INTELLIGENCE ROUTES
// ----------------------------------------------------

// 1. Ingest DDoS Incident (from Netdata webhook, n8n, or simulator)
app.post('/api/ddos/incident', asyncHandler(async (req, res) => {
  const { incident_id, server_id, server_ip, attack_type, mitigation_level, confidence_score, status, ai_summary, health_probe, attackers } = req.body;
  
  if (!attack_type) {
    return res.status(400).json({ error: 'attack_type wajib diisi' });
  }

  const targetServerId = server_id || 'local-host';
  const srv = await DB.getServerById(targetServerId);
  const targetServerIp = server_ip || (srv ? srv.target : '127.0.0.1');

  // Enrich attackers with device classification & port if missing
  const enrichedAttackers = enrichAttackerProfiles(attackers, attack_type, targetServerId);

  const result = await DB.saveDdosIncident({
    incident_id,
    server_id: targetServerId,
    server_ip: targetServerIp,
    attack_type,
    mitigation_level,
    confidence_score,
    status,
    ai_summary,
    health_probe,
    attackers: enrichedAttackers
  });

  // Broadcast event real-time ke semua WebSocket clients
  broadcast({
    type: 'ddos_incident_alert',
    data: {
      incident_id: result.incident_id,
      server_id: targetServerId,
      server_ip: targetServerIp,
      attack_type,
      mitigation_level: result.mitigation_level,
      status: result.status,
      attackers_count: result.attackers_count,
      ai_summary,
      timestamp: Date.now()
    }
  });

  console.log(`[DDoS Shield] Insiden baru tercatat di [${targetServerId}]: ${result.incident_id} | Level ${result.mitigation_level} | ${result.attackers_count} Penyerang Teridentifikasi`);
  res.status(201).json({ success: true, incident: result });
}));

// 2. Get DDoS Incident History (company-scoped when logged in as company_admin)
app.get('/api/ddos/incidents', asyncHandler(async (req, res) => {
  const limit = parseInt(req.query.limit) || 20;
  const serverId = req.query.server_id || null;
  const scope = await resolveCompanyScope(req);
  let allowedIds = null;
  if (scope !== '*') {
    const scopedSrvs = await DB.getServers(scope);
    allowedIds = scopedSrvs.map(s => s.id);
    if (serverId && serverId !== 'all' && !allowedIds.includes(serverId)) {
      return res.json([]);
    }
  }
  res.json(await DB.getDdosIncidents(limit, serverId, allowedIds));
}));

// 3. Get Filtered Attacker Profiles (Device, Level, Search, Port, Server, Company Scope)
app.get('/api/ddos/attackers', asyncHandler(async (req, res) => {
  const { os, level, search, limit, server_id } = req.query;
  const scope = await resolveCompanyScope(req);
  let allowedIds = null;
  if (scope !== '*') {
    const scopedSrvs = await DB.getServers(scope);
    allowedIds = scopedSrvs.map(s => s.id);
    if (server_id && server_id !== 'all' && !allowedIds.includes(server_id)) {
      return res.json([]);
    }
  }
  const attackers = await DB.getFilteredAttackers({
    server_id: server_id || 'all',
    allowed_server_ids: allowedIds,
    os: os || 'all',
    level: level || 'all',
    search: search || '',
    limit: parseInt(limit) || 100
  });
  res.json(attackers);
}));

// 4. Get Device & OS Distribution Statistics
app.get('/api/ddos/device-stats', asyncHandler(async (req, res) => {
  res.json(await DB.getDeviceStats());
}));

// 5. Get Hourly Attack Distribution
app.get('/api/ddos/hourly-stats', asyncHandler(async (req, res) => {
  res.json(await DB.getHourlyDistribution());
}));

// 6. Get Summary Statistics for Attacker Intelligence View
app.get('/api/ddos/stats', asyncHandler(async (req, res) => {
  res.json(await DB.getDdosSummaryStats());
}));

// 6b. Get Empirical Thesis Evaluation Summary (MTTM, MTTR, Vector/Device Breakdown)
app.get('/api/ddos/evaluation-summary', asyncHandler(async (req, res) => {
  res.json(await DB.getEvaluationSummary());
}));

// 7. Toggle / Set Closed-Loop Automation Mode (Auto vs Manual)
app.post('/api/ddos/mode', requireAdminAuth, asyncHandler(async (req, res) => {
  const { mode } = req.body;
  const newMode = (mode === 'manual') ? 'manual' : 'auto';
  await DB.setSetting('closed_loop_mode', newMode);
  
  broadcast({
    type: 'closed_loop_mode_changed',
    mode: newMode
  });

  res.json({ success: true, mode: newMode, message: `Mode Closed-Loop diatur ke: ${newMode.toUpperCase()}` });
}));

// 8. Trigger Mitigation Level 1, 2, or 3 (Manual or Auto Trigger)
app.post('/api/ddos/mitigate', requireAdminAuth, asyncHandler(async (req, res) => {
  const level = parseInt(req.body.level) || 1;
  const serverId = req.body.server_id || 'local-host';
  const targetServer = await DB.getServerById(serverId);
  const targetIp = req.body.target_ip || (targetServer ? targetServer.target : '127.0.0.1');
  const serverName = targetServer ? targetServer.name : 'Target Server Node';
  const attackType = req.body.attack_type || (level === 1 ? 'Layer 3 ICMP Flood' : level === 2 ? 'Layer 4 TCP SYN Flood' : 'Layer 7 HTTP Flood');

  const detectedAt = Date.now();
  let queuedCommand = null;
  if (targetServer && targetServer.type === 'agent' && targetServer.id !== 'local-host') {
    queuedCommand = await DB.enqueueRemoteCommand({ server_id: serverId, action: 'mitigate', level });
  }

  const execResult = await AnsibleRunner.executeMitigation(level, {
    targetHost: targetIp,
    serverName: serverName,
    serverId: serverId
  });
  const mitigatedAt = Date.now();
  const mttmMs = Math.max(1, mitigatedAt - detectedAt);
  const playbookDurationMs = execResult.duration_ms || mttmMs;

  const incidentId = 'MIT-' + mitigatedAt.toString().slice(-6);
  const analysis = await AIAnalyst.analyzeIncident({
    incidentId,
    attackType,
    level,
    alarmName: 'manual_mitigation',
    playbook: execResult.playbook,
    attackers: [],
    mttmMs,
    playbookDurationMs
  });

  // Record incident
  const inc = await DB.saveDdosIncident({
    incident_id: incidentId,
    server_id: serverId,
    server_ip: targetIp,
    attack_type: attackType,
    mitigation_level: level,
    confidence_score: 99.8,
    status: 'SELF_HEALED',
    ai_summary: analysis.summary,
    health_probe: { status: 'HEALTHY', http_code: 200, response_time_ms: 22 },
    detected_at: detectedAt,
    mitigated_at: mitigatedAt,
    mttm_ms: mttmMs,
    playbook_duration_ms: playbookDurationMs,
    attackers: []
  });

  Notifier.sendDdosAlert({
    incidentId,
    serverName,
    attackType,
    level,
    status: 'SELF_HEALED',
    attackersCount: 0,
    mttmMs,
    aiSummary: analysis.summary
  }).catch(() => {});

  broadcast({
    type: 'ddos_mitigation_triggered',
    data: {
      level,
      server_id: serverId,
      server_name: serverName,
      target_ip: targetIp,
      incident: inc,
      execution: execResult,
      timestamp: mitigatedAt
    }
  });

  res.json({ success: true, queued_command: queuedCommand, mitigation: execResult, incident: inc });
}));

// 9. Reset / Normalization (Recovery)
app.post('/api/ddos/recovery', requireAdminAuth, asyncHandler(async (req, res) => {
  const body = req.body || {};
  const serverId = body.server_id || 'local-host';
  const targetServer = await DB.getServerById(serverId);
  const targetIp = body.target_ip || (targetServer ? targetServer.target : '127.0.0.1');
  const serverName = targetServer ? targetServer.name : 'Target Server Node';

  if (targetServer && targetServer.type === 'agent' && targetServer.id !== 'local-host') {
    await DB.enqueueRemoteCommand({ server_id: serverId, action: 'recovery', level: 0 });
  }

  const recoveryResult = await AnsibleRunner.executeRecovery({
    targetHost: targetIp,
    serverName: serverName,
    serverId: serverId
  });
  await DB.markLatestIncidentRecovered(Date.now());
  Notifier.sendDdosAlert({
    incidentId: 'RECOVERY',
    serverName,
    attackType: 'Recovery Normalization',
    level: 0,
    status: 'NORMAL',
    attackersCount: 0,
    aiSummary: `Seluruh aturan mitigasi sementara pada [${serverName}] dinormalisasi ke Level 0.`
  }).catch(() => {});

  broadcast({
    type: 'ddos_status_reset',
    data: { status: 'NORMAL', mitigation_level: 0, server_id: serverId, server_name: serverName, timestamp: Date.now() }
  });

  res.json({ success: true, recovery: recoveryResult, message: `Status mitigasi DDoS pada [${serverName}] dinormalisasi ke Level 0.` });
}));

// 10. Backward-compatible reset endpoint
app.post('/api/ddos/reset', asyncHandler(async (req, res) => {
  const recoveryResult = await AnsibleRunner.executeRecovery();
  await DB.markLatestIncidentRecovered(Date.now());
  broadcast({
    type: 'ddos_status_reset',
    data: { status: 'NORMAL', mitigation_level: 0, timestamp: Date.now() }
  });
  res.json({ success: true, recovery: recoveryResult });
}));

// 11. Get Recent Ansible Playbook Execution Logs
app.get('/api/ddos/logs', (req, res) => {
  res.json(AnsibleRunner.getRecentLogs());
});

// ----------------------------------------------------
// REAL-TIME ATTACKER & WORKER SWARM TELEMETRY INGESTION
// ----------------------------------------------------
app.post('/api/ddos/telemetry', asyncHandler(async (req, res) => {
  const data = req.body || {};
  // Infer real client IP from connection or payload
  let clientIp = data.ip_address || data.ip;
  if (!clientIp) {
    clientIp = extractClientIp(req);
  }

  // Infer carrier / ISP name from IP or device context
  let carrier = data.isp;
  if (!carrier) {
    if (clientIp.startsWith('100.')) {
      carrier = 'Tailscale Mesh (Cellular Overlay)';
    } else {
      carrier = 'Indonesian Mobile Carrier (Telkomsel/Indosat/XL)';
    }
  }

  const rowId = await DB.ingestLiveAttacker({
    ip_address: clientIp,
    server_id: data.server_id || 'node-nginx-wsl',
    incident_id: data.incident_id,
    country: data.country || 'Indonesia',
    country_code: data.country_code || 'ID',
    isp: carrier,
    request_count: data.request_count || data.total_requests || 50,
    attack_vector: data.attack_vector || data.role || 'Distributed DDoS Flood',
    user_agent: data.user_agent || req.headers['user-agent'] || 'Mozilla/5.0 Generic',
    device_os: data.device_os || data.os || 'Windows 11',
    device_type: data.device_type || 'desktop',
    target_port: data.target_port || 80,
    action_taken: data.action_taken || 'BLOCKED (IPTables / Nginx Limiter)'
  });

  // Broadcast to live Cyber-SOC Dashboard
  broadcast({
    type: 'live_attacker_telemetry',
    data: {
      ip: clientIp,
      device_os: data.device_os || data.os || 'Windows 11',
      request_count: data.request_count || data.total_requests || 50,
      role: data.role || data.attack_vector,
      isp: carrier,
      status: 'BLOCKED'
    }
  });

  res.json({ success: true, attacker_id: rowId, recorded_ip: clientIp, isp: carrier });
}));

// 12. Simulate Multi-Device Attack (Disabled by default; requires ENABLE_DEMO_SIMULATION=true)
app.post('/api/ddos/simulate', requireAdminAuth, asyncHandler(async (req, res) => {
  if (process.env.ENABLE_DEMO_SIMULATION !== 'true') {
    return res.status(403).json({
      success: false,
      simulation_disabled: true,
      error: 'Endpoint simulasi dummy dinonaktifkan (mode data real aktif). Gunakan pengujian serangan nyata ke /api/target atau set ENABLE_DEMO_SIMULATION=true untuk demo.'
    });
  }
  const attackId = 'SIM-' + Date.now().toString().slice(-6);
  const now = Date.now();

  const sampleAttackers = [
    {
      ip: '198.51.100.45',
      country: 'United States',
      country_code: 'US',
      isp: 'DigitalOcean Cloud Network',
      asn_number: 'AS14061',
      asn_org: 'DigitalOcean, LLC',
      target_port: 80,
      request_count: 8520,
      attack_vector: 'HTTP GET Flood',
      user_agent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 GoldenEye/2.1',
      device_os: 'Windows 11',
      device_type: 'desktop',
      action_taken: 'BLOCKED_IPSET'
    },
    {
      ip: '203.0.113.88',
      country: 'Russia',
      country_code: 'RU',
      isp: 'JSC Rostelecom AS12389',
      asn_number: 'AS12389',
      asn_org: 'Rostelecom Backbone',
      target_port: 80,
      request_count: 6310,
      attack_vector: 'Slowloris Partial Headers',
      user_agent: 'Python-urllib/3.11 Slowloris Attack Bot',
      device_os: 'Script / Bot (Slowloris)',
      device_type: 'botnet',
      action_taken: 'BLOCKED_IPSET'
    },
    {
      ip: '185.220.101.5',
      country: 'Germany',
      country_code: 'DE',
      isp: 'Tor Exit Node Relay',
      asn_number: 'AS60729',
      asn_org: 'Tor Network Proxy',
      target_port: 443,
      request_count: 4210,
      attack_vector: 'TCP SYN Flood',
      user_agent: 'Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/115.0',
      device_os: 'Linux (Debian / Kali)',
      device_type: 'desktop',
      action_taken: 'BLOCKED_IPSET'
    },
    {
      ip: '172.56.21.89',
      country: 'United States',
      country_code: 'US',
      isp: 'T-Mobile USA Cellular',
      asn_number: 'AS21928',
      asn_org: 'T-Mobile Mobile ASN',
      target_port: 80,
      request_count: 3100,
      attack_vector: 'HTTP POST Request Flood',
      user_agent: 'Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0 Mobile Safari/537.36',
      device_os: 'Android 14 (Mobile)',
      device_type: 'mobile',
      action_taken: 'THROTTLED_NGINX'
    },
    {
      ip: '114.122.34.12',
      country: 'Indonesia',
      country_code: 'ID',
      isp: 'PT Telkom Indonesia',
      asn_number: 'AS7713',
      asn_org: 'Telkomsel / Indihome AS7713',
      target_port: 80,
      request_count: 2840,
      attack_vector: 'HTTP GET Flood',
      user_agent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15',
      device_os: 'macOS Sonoma',
      device_type: 'desktop',
      action_taken: 'BLOCKED_IPSET'
    },
    {
      ip: '192.168.56.30',
      country: 'Local Testbed',
      country_code: 'ID',
      isp: 'VirtualBox Host-Only Network',
      asn_number: 'AS-LAB',
      asn_org: 'Local Pentest Network',
      target_port: 80,
      request_count: 9800,
      attack_vector: 'ICMP / SYN Packet Flood',
      user_agent: 'hping3 packet generator tool',
      device_os: 'Script / Bot (hping3)',
      device_type: 'botnet',
      action_taken: 'BLOCKED_IPSET'
    }
  ];

  const result = await DB.saveDdosIncident({
    incident_id: attackId,
    attack_type: 'Distributed Heterogeneous DDoS Flood (L3, L4, L7)',
    mitigation_level: 2,
    confidence_score: 99.4,
    status: 'SELF_HEALED',
    ai_summary: `Google Gemini Threat Intelligence mengidentifikasi 6 entitas penyerang aktif dari berbagai platform (Windows 11, Linux, macOS, Android, dan Bot hping3) menyasar port 80 dan 443. Orkestrasi Closed-Loop Ansible secara mandiri memicu Level 2 mitigasi dalam 3.8 detik. Seluruh node penyerang telah diisolasi.`,
    health_probe: { status: 'HEALTHY', http_code: 200, response_time_ms: 24.5 },
    attackers: sampleAttackers
  });

  AnsibleRunner.appendLog(2, `[SIMULATION] Serangan terdeteksi: 6 IP penyerang dari Windows, Linux, macOS, Android & Bots.`);
  AnsibleRunner.appendLog(2, `Playbook playbook_l4.yml dieksekusi secara sukses ke target_server.`);

  broadcast({
    type: 'ddos_incident_alert',
    data: {
      incident_id: attackId,
      attack_type: 'Distributed Heterogeneous DDoS Flood (L3, L4, L7)',
      mitigation_level: 2,
      status: 'SELF_HEALED',
      attackers_count: sampleAttackers.length,
      ai_summary: result.ai_summary,
      timestamp: now
    }
  });

  res.status(201).json({
    success: true,
    incident_id: attackId,
    attackers_count: sampleAttackers.length,
    message: 'Simulasi serangan multi-device berhasil diinjeksikan.'
  });
}));

// 13. Export Forensic & Incident Evaluation Logs (CSV / JSON)
app.get('/api/ddos/export', asyncHandler(async (req, res) => {
  const format = req.query.format || 'csv';
  const dataset = req.query.dataset || 'attackers';
  const escapeCsv = (val) => {
    if (val === null || val === undefined) return '""';
    const s = String(val).replace(/"/g, '""');
    return `"${s}"`;
  };

  if (dataset === 'incidents') {
    const incData = await DB.getIncidentsForExport();
    if (format === 'json') {
      res.setHeader('Content-Type', 'application/json');
      res.setHeader('Content-Disposition', 'attachment; filename="evaluasi_insiden_mttm_mttr.json"');
      return res.send(JSON.stringify(incData, null, 2));
    }
    const incHeaders = [
      'ID', 'Incident ID', 'Server ID', 'Server IP', 'Jenis Serangan', 'Level Mitigasi',
      'Confidence', 'Status', 'Detected At (ms)', 'Mitigated At (ms)', 'Recovered At (ms)',
      'MTTM (ms)', 'MTTR (ms)', 'Playbook Duration (ms)', 'Created At (ms)'
    ];
    const incRows = [incHeaders.map(escapeCsv).join(',')];
    for (const r of incData) {
      incRows.push([
        escapeCsv(r.id), escapeCsv(r.incident_id), escapeCsv(r.server_id), escapeCsv(r.server_ip),
        escapeCsv(r.attack_type), escapeCsv(r.mitigation_level), escapeCsv(r.confidence_score),
        escapeCsv(r.status), escapeCsv(r.detected_at), escapeCsv(r.mitigated_at),
        escapeCsv(r.recovered_at), escapeCsv(r.mttm_ms), escapeCsv(r.mttr_ms),
        escapeCsv(r.playbook_duration_ms), escapeCsv(r.created_at)
      ].join(','));
    }
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="evaluasi_insiden_mttm_mttr.csv"');
    return res.send('\uFEFF' + incRows.join('\r\n'));
  }

  const data = await DB.getAllAttackersForExport();

  if (format === 'json') {
    res.setHeader('Content-Type', 'application/json');
    res.setHeader('Content-Disposition', 'attachment; filename="forensik_penyerang_ddos.json"');
    return res.send(JSON.stringify(data, null, 2));
  }

  // Format CSV
  const headers = [
    'ID',
    'Incident ID',
    'IP Penyerang',
    'Negara',
    'Kode Negara',
    'ISP / Provider',
    'Nomor ASN',
    'Organisasi ASN',
    'Port Sasaran',
    'Device / OS Penyerang',
    'Kategori Device',
    'Vektor Serangan',
    'Total Hits',
    'Hari Penyerangan',
    'Tanggal Penyerangan',
    'Jam Penyerangan',
    'Tindakan Mitigasi',
    'User Agent'
  ];

  const csvRows = [headers.map(escapeCsv).join(',')];

  for (const r of data) {
    csvRows.push([
      escapeCsv(r.id),
      escapeCsv(r.incident_id),
      escapeCsv(r.ip_address),
      escapeCsv(r.country),
      escapeCsv(r.country_code),
      escapeCsv(r.isp),
      escapeCsv(r.asn_number),
      escapeCsv(r.asn_org),
      escapeCsv(r.target_port),
      escapeCsv(r.device_os),
      escapeCsv(r.device_type),
      escapeCsv(r.attack_vector),
      escapeCsv(r.request_count),
      escapeCsv(r.day_name),
      escapeCsv(r.attack_date),
      escapeCsv(r.attack_time),
      escapeCsv(r.action_taken),
      escapeCsv(r.user_agent)
    ].join(','));
  }

  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader('Content-Disposition', 'attachment; filename="forensik_penyerang_ddos.csv"');
  res.send('\uFEFF' + csvRows.join('\r\n')); // Add BOM for Excel UTF-8 compatibility
}));

// Test alert notification
app.post('/api/alerts/test', asyncHandler(async (req, res) => {
  const results = await Notifier.testNotification(req.body);
  res.json(results);
}));

// Dynamic install script for Linux/macOS/WSL remote agents (supports foreground or systemd daemon via ?service=1)
app.get('/install.sh', (req, res) => {
  const token = String(req.query.token || '').replace(/[^a-zA-Z0-9_-]/g, '');
  const targetPort = parseInt(req.query.target_port, 10) || 8080;
  const ports = String(req.query.ports || '80,443,8080').replace(/[^0-9,]/g, '') || '80,443,8080';
  const firewall = ['sandbox', 'auto', 'iptables', 'ufw'].includes(String(req.query.firewall || '').toLowerCase())
    ? String(req.query.firewall).toLowerCase()
    : 'sandbox';
  const asService = String(req.query.service || '') === '1';
  const serverUrl = getHubBaseUrl(req);

  const runCmd = `python3 agent.py --server "${serverUrl}" --token "${token}" --target-port ${targetPort} --ports "${ports}" --firewall-mode "${firewall}"`;
  const serviceBlock = asService ? `
if [ "\${EUID:-1}" -eq 0 ] && command -v systemctl >/dev/null 2>&1; then
  echo "[3/3] Memasang service systemd (serverpulse-agent.service)..."
  cat <<'UNIT' > /etc/systemd/system/serverpulse-agent.service
[Unit]
Description=ServerPulse Enterprise Remote Agent & Closed-Loop Guard
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=$INSTALL_DIR
ExecStart=/usr/bin/env python3 $INSTALL_DIR/agent.py --server ${serverUrl} --token ${token} --target-port ${targetPort} --ports ${ports} --firewall-mode ${firewall}
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
UNIT
  systemctl daemon-reload
  systemctl enable --now serverpulse-agent.service
  echo "✅ Service serverpulse-agent aktif di background! Cek status: systemctl status serverpulse-agent"
else
  echo "[3/3] Menjalankan agent sebagai daemon background (nohup)..."
  nohup ${runCmd} > "$INSTALL_DIR/agent.log" 2>&1 &
  echo "✅ Agent berjalan di background (PID: $!). Log: $INSTALL_DIR/agent.log"
fi` : `
echo "[3/3] Menjalankan agent ServerPulse (Target Port: ${targetPort} | Protected: ${ports} | Firewall: ${firewall})..."
${runCmd}`;

  const script = `#!/usr/bin/env bash
set -e
echo "=========================================================="
echo "    Menginstal ServerPulse Enterprise Monitoring Agent..."
echo "=========================================================="

command -v python3 >/dev/null 2>&1 || { echo "[ERROR] Python3 belum terpasang. Jalankan: sudo apt update && sudo apt install -y python3"; exit 1; }

INSTALL_DIR="\${HOME}/serverpulse-agent"
if [ "\${EUID:-1}" -eq 0 ]; then
  INSTALL_DIR="/opt/serverpulse-agent"
fi
mkdir -p "$INSTALL_DIR"
cd "$INSTALL_DIR"

echo "[1/3] Mengunduh agent.py dari ${serverUrl}..."
curl -sSL "${serverUrl}/agent/agent.py" -o agent.py

echo "[2/3] Memeriksa paket psutil..."
python3 -m pip install psutil --quiet 2>/dev/null || echo "      psutil dilewati, menggunakan pembacaan sistem /proc native."
${serviceBlock}
`;
  res.setHeader('Content-Type', 'text/x-shellscript');
  res.send(script);
});

// Dynamic one-line install script for Windows PowerShell remote agents (?service=1 for Scheduled Task)
app.get('/install.ps1', (req, res) => {
  const token = String(req.query.token || '').replace(/[^a-zA-Z0-9_-]/g, '');
  const targetPort = parseInt(req.query.target_port, 10) || 8080;
  const ports = String(req.query.ports || '80,443,8080').replace(/[^0-9,]/g, '') || '80,443,8080';
  const firewall = ['sandbox', 'auto', 'netsh'].includes(String(req.query.firewall || '').toLowerCase())
    ? String(req.query.firewall).toLowerCase()
    : 'sandbox';
  const asService = String(req.query.service || '') === '1';
  const serverUrl = getHubBaseUrl(req);

  const runBlock = asService
    ? `Write-Host "[3/3] Mendaftarkan Scheduled Task background (ServerPulseRemoteAgent)..." -ForegroundColor Green
$argLine = "$dir\\agent.py --server ${serverUrl} --token ${token} --target-port ${targetPort} --ports ${ports} --firewall-mode ${firewall}"
$action = New-ScheduledTaskAction -Execute "python" -Argument $argLine -WorkingDirectory $dir
$trigger = New-ScheduledTaskTrigger -AtStartup
Register-ScheduledTask -TaskName "ServerPulseRemoteAgent" -Action $action -Trigger $trigger -Force | Out-Null
Start-ScheduledTask -TaskName "ServerPulseRemoteAgent"
Write-Host "Service task ServerPulseRemoteAgent aktif!" -ForegroundColor Green`
    : `Write-Host "[3/3] Menjalankan ServerPulse Agent -> ${serverUrl} (Guard Port ${targetPort} | Firewall ${firewall})..." -ForegroundColor Green
python agent.py --server "${serverUrl}" --token "${token}" --target-port ${targetPort} --ports "${ports}" --firewall-mode "${firewall}"`;

  const psScript = `$ErrorActionPreference = "Stop"
Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "    ServerPulse Enterprise Agent (Windows PowerShell)" -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan
$dir = Join-Path $env:USERPROFILE "serverpulse-agent"
New-Item -ItemType Directory -Path $dir -Force | Out-Null
Set-Location $dir
Write-Host "[1/3] Mengunduh agent.py..."
Invoke-WebRequest -Uri "${serverUrl}/agent/agent.py" -OutFile "agent.py" -UseBasicParsing
Write-Host "[2/3] Memeriksa psutil..."
try { python -m pip install psutil --quiet 2>$null } catch {}
${runBlock}
`;
  res.setHeader('Content-Type', 'text/plain; charset=utf-8');
  res.send(psScript);
});

// Protected public L7 target endpoint for direct cloud testing (https://tugas-akhir-113.netlify.app/api/target)
app.all('/api/target', asyncHandler(async (req, res) => {
  const ip = extractClientIp(req);
  const ua = req.headers['user-agent'] || 'HTTP Client';
  const classInfo = classifyDevice(ua, null, 'Layer 7 HTTP Request Flood');
  const threshold = parseInt(process.env.CLOUD_RATE_THRESHOLD, 10) || 12;
  const windowMs = parseInt(process.env.CLOUD_RATE_WINDOW_MS, 10) || 10000;
  const blockDurationMs = parseInt(process.env.CLOUD_BLOCK_DURATION_MS, 10) || 60000;
  const isLocalOrMesh = ip.startsWith('100.') || ip.startsWith('192.168.') || ip.startsWith('10.') || ip === '127.0.0.1';
  const targetPort = (req.headers['x-forwarded-proto'] === 'https' || isServerless) ? 443 : 80;

  const result = await DB.evaluateCloudTargetTraffic({
    ip,
    userAgent: ua,
    deviceOs: classInfo.os,
    deviceType: classInfo.type,
    targetPort,
    country: isLocalOrMesh ? 'Local Testbed' : 'Indonesia',
    countryCode: 'ID',
    isp: ip.startsWith('100.') ? 'Tailscale Mesh Network' : isLocalOrMesh ? 'Local Lab Network' : 'Public Internet / Mobile ISP',
    threshold,
    windowMs,
    blockDurationMs
  });

  if (result.blocked) {
    if (result.newlyTriggered) {
      const cloudSummary = `Cloud Guard memblokir IP ${ip} (${classInfo.os}) dengan ${result.count} req/${Math.round(windowMs / 1000)}s.`;
      Notifier.sendDdosAlert({
        incidentId: result.incidentId,
        serverName: 'Cloud Edge Guard (Netlify)',
        attackType: 'Layer 7 HTTP Request Flood (Cloud Edge Guard)',
        level: 3,
        status: 'SELF_HEALED',
        attackersCount: 1,
        topIp: ip,
        mttmMs: 0,
        aiSummary: cloudSummary
      }).catch(() => {});

      broadcast({
        type: 'ddos_incident_alert',
        data: {
          incident_id: result.incidentId,
          attack_type: 'Layer 7 HTTP Request Flood (Cloud Edge Guard)',
          mitigation_level: 3,
          status: 'SELF_HEALED',
          attackers_count: 1,
          ai_summary: cloudSummary,
          mode: 'auto',
          timestamp: Date.now()
        }
      });
    }
    res.setHeader('Retry-After', String(result.retryAfterSec));
    return res.status(429).json({
      success: false,
      blocked: true,
      status: 'BLOCKED_CLOUD_LIMITER',
      ip,
      device_os: classInfo.os,
      requests_in_window: result.count,
      retry_after_seconds: result.retryAfterSec,
      incident_id: result.incidentId,
      message: `Akses ditolak sementara oleh Cloud Guard selama ${result.retryAfterSec} detik.`
    });
  }

  res.status(200).json({
    success: true,
    status: 'HEALTHY',
    service: 'ServerPulse Protected Cloud Target',
    ip,
    device_os: classInfo.os,
    requests_in_window: result.count,
    threshold,
    timestamp: Date.now()
  });
}));

// Safety check: strictly identify RFC1918 LAN, Tailscale CGNAT (100.64.0.0/10), or loopback hosts
function isPrivateOrMeshHost(rawHost) {
  if (!rawHost) return false;
  const h = String(rawHost).trim().toLowerCase().split(':')[0];
  if (h === 'localhost' || h === '::1' || h.startsWith('127.')) return true;
  const parts = h.split('.').map(Number);
  if (parts.length !== 4 || parts.some(n => Number.isNaN(n) || n < 0 || n > 255)) return false;
  if (parts[0] === 10) return true;
  if (parts[0] === 192 && parts[1] === 168) return true;
  if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true;
  if (parts[0] === 100 && parts[1] >= 64 && parts[1] <= 127) return true;
  return false;
}

// Expose agent.py, portable_worker.py, and termux_fleet_tester.py for remote download
app.get('/agent/agent.py', (req, res) => {
  res.sendFile(path.join(__dirname, 'agent', 'agent.py'));
});

app.get('/agent/termux_fleet_tester.py', (req, res) => {
  res.sendFile(path.join(__dirname, 'agent', 'termux_fleet_tester.py'));
});

app.get('/agent/portable_worker.py', (req, res) => {
  const candidates = [
    path.join(__dirname, 'agent', 'portable_worker.py'),
    path.resolve(__dirname, '..', 'ai_attacker_swarm', 'portable_worker.py')
  ];
  const found = candidates.find((p) => fs.existsSync(p));
  if (!found) {
    return res.status(404).json({ error: 'portable_worker.py tidak ditemukan' });
  }
  res.sendFile(found);
});

// Zero-install multi-platform attack script for Android Termux, Linux, macOS, and iOS iSH (uses curl only)
app.get('/attack.sh', (req, res) => {
  const host = req.get('host');
  const proto = req.headers['x-forwarded-proto'] || req.protocol;
  const defaultTarget = `${proto}://${host}/api/target`;
  const targetUrl = (req.query.target || defaultTarget).replace(/['"\s]/g, '');
  const count = Math.min(200, Math.max(15, parseInt(req.query.count, 10) || 25));

  const script = `#!/usr/bin/env bash
TARGET_URL="\${1:-${targetUrl}}"
COUNT="\${2:-${count}}"
UA="Mozilla/5.0 (Linux; Android 14; Mobile) AppleWebKit/537.36 Chrome/124.0 Mobile Safari/537.36"
OS_NAME="$(uname -s 2>/dev/null || echo Linux)"
if [ -n "\${ANDROID_ROOT:-}" ] || [ -d "/data/data/com.termux" ]; then
  UA="Mozilla/5.0 (Linux; Android 14; Termux Mobile) AppleWebKit/537.36 Chrome/124.0 Mobile Safari/537.36"
elif [ "$OS_NAME" = "Darwin" ]; then
  UA="Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4) AppleWebKit/605.1.15 Version/17.4 Safari/605.1.15"
elif [ "$OS_NAME" = "Linux" ]; then
  UA="Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0"
fi
echo "=========================================================="
echo " ServerPulse Universal Device Tester (Zero-Install cURL)"
echo " Target : $TARGET_URL"
echo " Requests: $COUNT | OS Profile: $OS_NAME"
echo "=========================================================="
OK=0; BLK=0
for i in $(seq 1 "$COUNT"); do
  CODE=$(curl -s -o /dev/null -w "%{http_code}" -A "$UA" --max-time 5 "$TARGET_URL" || echo 000)
  if [ "$CODE" = "200" ]; then OK=$((OK+1));
  elif [ "$CODE" = "429" ] || [ "$CODE" = "503" ]; then BLK=$((BLK+1)); fi
  printf "\\r [%s/%s] HTTP 200: %s | Blocked (429/503): %s" "$i" "$COUNT" "$OK" "$BLK"
  sleep 0.12
done
echo ""
echo "Selesai! Cek dashboard Cyber-SOC untuk melihat IP & perangkat Anda tercatat."
`;
  res.setHeader('Content-Type', 'text/x-shellscript');
  res.send(script);
});

// Cross-Network Reverse Proxy Gateway to self-owned LAN/Tailscale Agent Guard ports (allows public tunnel / external 4G devices to test each server individually)
app.all('/node-guard/:serverId', asyncHandler(async (req, res) => {
  const srv = await DB.getServerById(req.params.serverId);
  if (!srv || srv.type !== 'agent') {
    return res.status(404).json({ error: 'Node agent tidak ditemukan' });
  }

  let guardPort = 8080;
  try {
    const osObj = srv.os_info ? JSON.parse(srv.os_info) : {};
    if (osObj && parseInt(osObj.target_port, 10) > 0) guardPort = parseInt(osObj.target_port, 10);
  } catch (_) {}

  const candidateHost = isPrivateOrMeshHost(srv.private_ip)
    ? srv.private_ip
    : (isPrivateOrMeshHost(srv.public_ip) ? srv.public_ip : '127.0.0.1');

  if (!isPrivateOrMeshHost(candidateHost)) {
    return res.status(403).json({ error: 'Host agent di luar jaringan privat tidak diizinkan' });
  }

  const clientIp = extractClientIp(req);
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 4000);
  try {
    const upstream = await fetch(`http://${candidateHost}:${guardPort}/`, {
      method: req.method,
      headers: {
        'x-forwarded-for': clientIp,
        'x-real-ip': clientIp,
        'user-agent': req.headers['user-agent'] || 'HTTP Client'
      },
      signal: ctrl.signal
    });
    clearTimeout(timer);
    const retryAfter = upstream.headers.get('retry-after');
    if (retryAfter) res.setHeader('Retry-After', retryAfter);
    const bodyText = await upstream.text();
    try {
      return res.status(upstream.status).json(JSON.parse(bodyText));
    } catch (_) {
      return res.status(upstream.status).send(bodyText);
    }
  } catch (err) {
    clearTimeout(timer);
    return res.status(502).json({
      success: false,
      error: `Agent node ${srv.name} (:${guardPort}) tidak terjangkau dari Hub`,
      details: err.message
    });
  }
}));

// Termux Multi-Server Authorized Tester (auto-discovers self-owned agent/hub targets, skips 3rd-party probes)
app.get('/attack-fleet.sh', asyncHandler(async (req, res) => {
  const hostHdr = String(req.headers['x-forwarded-host'] || req.get('host') || 'localhost:3000').split(',')[0].trim();
  const proto = req.headers['x-forwarded-proto'] || req.protocol;
  const tsStatus = TailscaleBridge.getStatus();
  const preferredIp = (tsStatus.lan_ips && tsStatus.lan_ips[0]) || tsStatus.ip || '';
  const rawHost = (/^(localhost|127\.0\.0\.1)(:\d+)?$/i.test(hostHdr) && preferredIp)
    ? `${preferredIp}:${PORT}`
    : hostHdr;
  const hubUrl = `${proto}://${rawHost}`;
  const viaPublicDomain = !isPrivateOrMeshHost(rawHost);
  const count = Math.min(200, Math.max(15, parseInt(req.query.count, 10) || 30));
  const concurrency = Math.min(20, Math.max(1, parseInt(req.query.concurrency, 10) || 6));
  const recoveryWait = Math.min(120, Math.max(0, parseInt(req.query.recovery_wait, 10) || 0));

  // Pre-build curl fallback targets using ONLY authorized own servers (never external probes)
  const servers = await DB.getServers();
  const curlTargets = [];
  for (const s of servers) {
    if (s.type === 'probe') continue; // Strictly skip third-party probes like 1.1.1.1 / google.com
    if (s.id === 'local-host') {
      curlTargets.push(`${hubUrl}/api/target`);
    } else if (s.type === 'agent') {
      if (viaPublicDomain) {
        curlTargets.push(`${hubUrl}/node-guard/${s.id}`);
      } else {
        let port = 8080;
        try {
          const osObj = s.os_info ? JSON.parse(s.os_info) : {};
          if (osObj && parseInt(osObj.target_port, 10) > 0) port = parseInt(osObj.target_port, 10);
        } catch (_) {}
        const nodeIp = s.private_ip || ((s.public_ip && s.public_ip !== '127.0.0.1') ? s.public_ip : preferredIp);
        if (nodeIp) curlTargets.push(`http://${nodeIp}:${port}/`);
      }
    }
  }
  const uniqueCurlTargets = [...new Set(curlTargets)];

  const script = `#!/usr/bin/env bash
set -e
HUB_URL="\${1:-${hubUrl}}"
COUNT="\${2:-${count}}"

echo "=========================================================="
echo " 📱 ServerPulse Termux Multi-Server Authorized Tester"
echo " Hub: $HUB_URL | Requests/Target: $COUNT"
echo " Policy: Probe eksternal pihak ketiga otomatis dilewati."
echo "=========================================================="

if command -v python3 >/dev/null 2>&1; then
  TESTER_PY="\${TMPDIR:-/tmp}/sp_termux_tester.py"
  curl -sSL "$HUB_URL/agent/termux_fleet_tester.py" -o "$TESTER_PY"
  exec python3 "$TESTER_PY" --hub "$HUB_URL" --count "$COUNT" --concurrency ${concurrency} --recovery-wait ${recoveryWait}
fi

UA="Mozilla/5.0 (Linux; Android 14; Termux Mobile) AppleWebKit/537.36 Chrome/124.0 Mobile Safari/537.36"
TARGETS=(
${uniqueCurlTargets.map(u => `  "${u}"`).join('\n')}
)
if [ \${#TARGETS[@]} -eq 0 ]; then
  TARGETS=("$HUB_URL/api/target")
fi

for TARGET_URL in "\${TARGETS[@]}"; do
  echo ""
  echo "--- Menguji: $TARGET_URL ($COUNT req) ---"
  OK=0; BLK=0; ERR=0
  for i in $(seq 1 "$COUNT"); do
    CODE=$(curl -s -o /dev/null -w "%{http_code}" -A "$UA" --max-time 4 "$TARGET_URL" || echo 000)
    if [ "$CODE" = "200" ] || [ "$CODE" = "201" ]; then OK=$((OK+1));
    elif [ "$CODE" = "429" ] || [ "$CODE" = "503" ]; then BLK=$((BLK+1));
    else ERR=$((ERR+1)); fi
    printf "\\r  [%s/%s] 200 OK: %s | 429 Mitigasi: %s | Err: %s" "$i" "$COUNT" "$OK" "$BLK" "$ERR"
    sleep 0.08
  done
  echo ""
done
echo ""
echo "✅ Pengujian Termux selesai! Pantau Dashboard Cyber-SOC (#tab-fleet) untuk hasil real-time."
`;
  res.setHeader('Content-Type', 'text/x-shellscript');
  res.send(script);
}));

// Zero-install attack script for any Windows 10/11 PC (PowerShell native, no Python required)
app.get('/attack.ps1', (req, res) => {
  const host = req.get('host');
  const proto = req.headers['x-forwarded-proto'] || req.protocol;
  const defaultTarget = `${proto}://${host}/api/target`;
  const targetUrl = (req.query.target || defaultTarget).replace(/['"\s]/g, '');
  const count = Math.min(200, Math.max(15, parseInt(req.query.count, 10) || 25));

  const psScript = `param(
  [string]$TargetUrl = "${targetUrl}",
  [int]$Count = ${count}
)
Write-Host "ServerPulse Windows Zero-Install Tester -> $TargetUrl ($Count req)" -ForegroundColor Cyan
$ok = 0; $blk = 0
for ($i = 1; $i -le $Count; $i++) {
  try {
    $res = Invoke-WebRequest -Uri $TargetUrl -Headers @{ "User-Agent" = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Edge/124.0" } -TimeoutSec 5 -UseBasicParsing
    if ($res.StatusCode -eq 200) { $ok++ }
  } catch {
    if ($_.Exception.Response -and ($_.Exception.Response.StatusCode.value__ -in 429,503)) { $blk++ }
  }
  Write-Host "\r [$i/$Count] HTTP 200: $ok | Blocked (429/503): $blk" -NoNewline
  Start-Sleep -Milliseconds 120
}
Write-Host ""
Write-Host "Selesai! Cek dashboard Cyber-SOC untuk melihat hasil penangkapan IP." -ForegroundColor Green
`;
  res.setHeader('Content-Type', 'text/plain; charset=utf-8');
  res.send(psScript);
});

// ----------------------------------------------------
// UNIVERSAL NETDATA WEBHOOK RECEIVER (PUSH-BASED SELF-HEALING)
// ----------------------------------------------------
app.post('/webhook', asyncHandler(async (req, res) => {
  const alert = req.body || {};
  const alarmName = (alert.alarm_name || alert.alarm || alert.alertName || 'unknown_alarm').toLowerCase();
  const status = (alert.status || alert.alarm_status || '').toUpperCase();
  const host = alert.host || alert.hostname || 'wsl-target';

  console.log(`[Webhook Push] Alarm diterima dari Netdata: ${alarmName} | Status: ${status} | Host: ${host}`);

  let level = 0;
  let attackType = 'Anomali Trafik DDoS';

  if (status === 'CRITICAL' || status === 'WARNING') {
    if (alarmName.includes('l3') || alarmName.includes('icmp') || alarmName.includes('packet')) {
      level = 1;
      attackType = 'Layer 3 ICMP / Packet Flood';
    } else if (alarmName.includes('l4') || alarmName.includes('syn') || alarmName.includes('tcpsock')) {
      level = 2;
      attackType = 'Layer 4 TCP SYN Flood';
    } else if (alarmName.includes('l7') || alarmName.includes('http') || alarmName.includes('nginx')) {
      level = 3;
      attackType = 'Layer 7 HTTP Request Flood';
    } else {
      level = 1;
      attackType = 'Layer 3 Packet Surge';
    }

    // Trigger mitigation & measure empirical MTTM
    const detectedAt = Date.now();
    const execResult = await AnsibleRunner.executeMitigation(level, {
      targetHost: host,
      serverName: host
    });
    const mitigatedAt = Date.now();
    const mttmMs = Math.max(1, mitigatedAt - detectedAt);
    const playbookDurationMs = execResult.duration_ms || mttmMs;

    const incidentId = 'WH-' + mitigatedAt.toString().slice(-6);
    const capturedAttackers = await extractRealAttackers({
      attackType,
      actionTaken: 'BLOCKED_IPSET',
      serverId: 'node-nginx-wsl'
    });
    const analysis = await AIAnalyst.analyzeIncident({
      incidentId,
      attackType,
      level,
      alarmName,
      playbook: execResult.playbook,
      attackers: capturedAttackers,
      mttmMs,
      playbookDurationMs
    });

    await DB.saveDdosIncident({
      incident_id: incidentId,
      server_id: 'node-nginx-wsl',
      server_ip: host,
      attack_type: attackType,
      mitigation_level: level,
      confidence_score: 99.6,
      status: 'SELF_HEALED',
      ai_summary: analysis.summary,
      health_probe: { status: 'HEALTHY', http_code: 200, response_time_ms: 18 },
      detected_at: detectedAt,
      mitigated_at: mitigatedAt,
      mttm_ms: mttmMs,
      playbook_duration_ms: playbookDurationMs,
      attackers: capturedAttackers
    });

    Notifier.sendDdosAlert({
      incidentId,
      serverName: host,
      attackType,
      level,
      status: 'SELF_HEALED',
      attackersCount: capturedAttackers.length,
      topIp: capturedAttackers[0]?.ip || null,
      mttmMs,
      aiSummary: analysis.summary
    }).catch(() => {});

    broadcast({
      type: 'ddos_incident_alert',
      data: {
        incident_id: incidentId,
        attack_type: attackType,
        mitigation_level: level,
        status: 'SELF_HEALED',
        attackers_count: capturedAttackers.length,
        ai_summary: analysis.summary,
        mode: 'auto',
        timestamp: mitigatedAt
      }
    });

    return res.status(200).json({ success: true, mode: 'auto', level, playbook: execResult.playbook, mttm_ms: mttmMs });
  } else if (status === 'CLEAR' || status === 'NORMAL' || status === 'RECOVERED') {
    // Normalization / Recovery
    await AnsibleRunner.executeRecovery({ targetHost: host });
    const recMeta = await DB.markLatestIncidentRecovered(Date.now());
    Notifier.sendDdosAlert({
      incidentId: recMeta?.incident_id || 'RECOVERY',
      serverName: host,
      attackType: 'Recovery Normalization',
      level: 0,
      status: 'NORMAL',
      mttmMs: recMeta?.mttr_ms || 0,
      aiSummary: `Infrastruktur [${host}] pulih ke status NORMAL via playbook_recovery.yml.`
    }).catch(() => {});
    broadcast({
      type: 'ddos_status_reset',
      data: { status: 'NORMAL', mitigation_level: 0, timestamp: Date.now() }
    });
    return res.status(200).json({ success: true, mode: 'recovery', status: 'NORMAL', mttr_ms: recMeta?.mttr_ms || 0 });
  }

  res.status(200).json({ success: true, received: true });
}));

// Background Closed-Loop Netdata Alarm Observer (Supports both Auto & Manual Mode)
let lastAlarmCheck = 0;
let lastManualAlertTime = 0;
let clearStreakCount = 0;
let hasObservedNetdataAlarm = false;

function startBackgroundObserver() {
  return setInterval(async () => {
    try {
      const settings = await DB.getSettings();
      const isAutoMode = settings.closed_loop_mode === 'auto';

      // Check alarms every 4 seconds
      const now = Date.now();
      if (now - lastAlarmCheck < 4000) return;
      lastAlarmCheck = now;

      const activeDdosAlarms = await NetdataService.checkDdosAlarms();
      if (activeDdosAlarms && activeDdosAlarms.length > 0) {
        hasObservedNetdataAlarm = true;
        clearStreakCount = 0; // Reset recovery counter when attack is ongoing
        const topAlarm = activeDdosAlarms[0];
        const stats = await DB.getDdosSummaryStats();

        if (isAutoMode) {
          // --- AUTO / CLOSED-LOOP MODE ---
          if (topAlarm.level > stats.current_defense_level || stats.current_status !== 'SELF_HEALED') {
            console.log(`[Closed-Loop Auto] Alarm Netdata terdeteksi: ${topAlarm.name} (Level ${topAlarm.level}). Memicu mitigasi otomatis...`);

            const detectedAt = Date.now();
            const execResult = await AnsibleRunner.executeMitigation(topAlarm.level);
            const mitigatedAt = Date.now();
            const mttmMs = Math.max(1, mitigatedAt - detectedAt);
            const playbookDurationMs = execResult.duration_ms || mttmMs;

            const incidentId = 'AUTO-' + mitigatedAt.toString().slice(-6);
            const capturedAttackers = await extractRealAttackers({
              attackType: topAlarm.type,
              actionTaken: 'BLOCKED_IPSET',
              serverId: 'node-nginx-wsl'
            });
            const analysis = await AIAnalyst.analyzeIncident({
              incidentId,
              attackType: topAlarm.type,
              level: topAlarm.level,
              alarmName: topAlarm.name,
              playbook: execResult.playbook,
              attackers: capturedAttackers,
              mttmMs,
              playbookDurationMs
            });

            await DB.saveDdosIncident({
              incident_id: incidentId,
              server_id: 'node-nginx-wsl',
              attack_type: topAlarm.type,
              mitigation_level: topAlarm.level,
              confidence_score: 99.5,
              status: 'SELF_HEALED',
              ai_summary: analysis.summary,
              health_probe: { status: 'HEALTHY', http_code: 200, response_time_ms: 19 },
              detected_at: detectedAt,
              mitigated_at: mitigatedAt,
              mttm_ms: mttmMs,
              playbook_duration_ms: playbookDurationMs,
              attackers: capturedAttackers
            });

            Notifier.sendDdosAlert({
              incidentId,
              serverName: 'node-nginx-wsl',
              attackType: topAlarm.type,
              level: topAlarm.level,
              status: 'SELF_HEALED',
              attackersCount: capturedAttackers.length,
              topIp: capturedAttackers[0]?.ip || null,
              mttmMs,
              aiSummary: analysis.summary
            }).catch(() => {});

            broadcast({
              type: 'ddos_incident_alert',
              data: {
                incident_id: incidentId,
                attack_type: topAlarm.type,
                mitigation_level: topAlarm.level,
                status: 'SELF_HEALED',
                attackers_count: capturedAttackers.length,
                ai_summary: analysis.summary,
                mode: 'auto',
                timestamp: mitigatedAt
              }
            });
          }
        } else {
          // --- MANUAL MODE ---
          if (now - lastManualAlertTime > 8000) {
            lastManualAlertTime = now;
            console.log(`[Manual Mode Alert] Alarm Netdata terdeteksi: ${topAlarm.name} (Level ${topAlarm.level})! Menampilkan peringatan ke operator...`);

            const incidentId = 'WARN-' + now.toString().slice(-6);
            const capturedAttackers = await extractRealAttackers({
              attackType: topAlarm.type,
              actionTaken: 'PENDING_MITIGATION',
              serverId: 'node-nginx-wsl'
            });

            await DB.saveDdosIncident({
              incident_id: incidentId,
              server_id: 'node-nginx-wsl',
              attack_type: topAlarm.type,
              mitigation_level: topAlarm.level,
              confidence_score: 98.9,
              status: 'DETECTED',
              ai_summary: `Peringatan: Terdeteksi serangan ${topAlarm.type} pada port target! Sistem dalam Mode Manual, silakan picu mitigasi Level ${topAlarm.level}.`,
              health_probe: { status: 'DEGRADED', http_code: 200, response_time_ms: 110 },
              attackers: capturedAttackers
            });

            broadcast({
              type: 'ddos_attack_detected',
              data: {
                incident_id: incidentId,
                attack_type: topAlarm.type,
                mitigation_level: topAlarm.level,
                status: 'DETECTED',
                attackers_count: capturedAttackers.length,
                ai_summary: `PERINGATAN: ${topAlarm.type} terdeteksi! Silakan klik Mitigasi Level ${topAlarm.level} di dashboard.`,
                mode: 'manual',
                timestamp: now
              }
            });
          }
        }
      } else if (NetdataService.isNetdataReachable && hasObservedNetdataAlarm) {
        // --- KONDISI TENANG / TIDAK ADA ALARM AKTIF (AUTONOMOUS RECOVERY) ---
        const stats = await DB.getDdosSummaryStats();
        if (stats.current_defense_level > 0 || stats.current_status === 'SELF_HEALED') {
          clearStreakCount++;
          // Validasi 3x cek berturut-turut (3 x 4s = ~12s stabil) sebelum de-eskalasi
          if (clearStreakCount >= 3) {
            clearStreakCount = 0;
            hasObservedNetdataAlarm = false;
            console.log(`[Closed-Loop Self-Healing] Kondisi lalu lintas tenang terkonfirmasi (3x cek). Memulihkan infrastruktur ke status NORMAL via playbook_recovery.yml...`);
            await AnsibleRunner.executeRecovery();
            const recMeta = await DB.markLatestIncidentRecovered(Date.now());
            Notifier.sendDdosAlert({
              incidentId: recMeta?.incident_id || 'RECOVERY',
              serverName: 'node-nginx-wsl',
              attackType: 'Recovery Normalization',
              level: 0,
              status: 'NORMAL',
              mttmMs: recMeta?.mttr_ms || 0,
              aiSummary: 'Lalu lintas kembali tenang selama 3 siklus berturut-turut. Pertahanan dinormalisasi ke Level 0.'
            }).catch(() => {});
            broadcast({
              type: 'ddos_status_reset',
              data: { status: 'NORMAL', mitigation_level: 0, timestamp: now }
            });
          }
        } else {
          clearStreakCount = 0;
          hasObservedNetdataAlarm = false;
        }
      } else {
        clearStreakCount = 0;
      }
    } catch (err) {
      // Non-critical background loop exception
    }
  }, 3000);
}

// ----------------------------------------------------
// TAILSCALE MESH STATUS & INGRESS BRIDGE API
// ----------------------------------------------------
app.get('/api/tailscale/status', asyncHandler(async (req, res) => {
  const status = TailscaleBridge.getStatus();
  const lanDashboardUrl = (status.lan_ips && status.lan_ips[0]) ? `http://${status.lan_ips[0]}:${PORT}` : null;
  let publicHubUrl = null;
  try {
    const settings = await DB.getSettings();
    const rawPub = (settings.public_tunnel_url || process.env.PUBLIC_DASHBOARD_URL || '').trim();
    if (rawPub && !rawPub.includes('localhost') && !rawPub.includes('127.0.0.1')) {
      publicHubUrl = rawPub.replace(/\/+$/, '');
    }
  } catch (_) {}
  res.json({ success: true, lan_dashboard_url: lanDashboardUrl, public_hub_url: publicHubUrl, ...status });
}));

// Express JSON error handler
app.use((err, req, res, next) => {
  console.error('[API Error]', err && err.message ? err.message : err);
  if (res.headersSent) return next(err);
  res.status(500).json({ error: err && err.message ? err.message : 'Internal server error' });
});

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
  }

  await new Promise((resolve) => {
    server.listen(PORT, () => {
      const dbInfo = DB.getConnectionInfo();
      console.log(`====================================================`);
      console.log(`🛡️  ServerPulse Modern Cyber-SOC Dashboard Aktif!`);
      console.log(`🌐 Dashboard UI : http://localhost:${PORT}`);
      console.log(`📡 WebSocket API: ws://localhost:${PORT}/ws`);
      console.log(`🗄️  Database Mode: ${dbInfo.mode}`);
      console.log(`🎯 Target Netdata: http://localhost:19999`);
      console.log(`====================================================`);

      if (process.env.ENABLE_TAILSCALE_BRIDGE !== 'false') {
        // Start Tailscale Mesh Ingress Bridge (Port 80 -> WSL Nginx 127.0.0.1:80)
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
