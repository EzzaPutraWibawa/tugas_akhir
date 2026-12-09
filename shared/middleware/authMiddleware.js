const DB = require('../../repositories');

const loginAttempts = new Map();
const LOGIN_MAX_FAILS = parseInt(process.env.LOGIN_MAX_FAILS, 10) || 5;
const LOGIN_WINDOW_MS = parseInt(process.env.LOGIN_WINDOW_MS, 10) || (5 * 60 * 1000);

function checkLoginRateLimit(clientIp) {
  const now = Date.now();
  const attempt = loginAttempts.get(clientIp);
  if (!attempt) return { blocked: false, retryAfterSec: 0 };

  if (now - attempt.firstFail > LOGIN_WINDOW_MS) {
    loginAttempts.delete(clientIp);
    return { blocked: false, retryAfterSec: 0 };
  }
  if (attempt.count >= LOGIN_MAX_FAILS) {
    const retryAfterSec = Math.max(1, Math.ceil((LOGIN_WINDOW_MS - (now - attempt.firstFail)) / 1000));
    return { blocked: true, retryAfterSec };
  }
  return { blocked: false, retryAfterSec: 0 };
}

function recordLoginFailure(clientIp) {
  const now = Date.now();
  const cur = loginAttempts.get(clientIp) || { count: 0, firstFail: now };
  cur.count += 1;
  loginAttempts.set(clientIp, cur);
}

function clearLoginFailures(clientIp) {
  loginAttempts.delete(clientIp);
}

async function resolveAdminSession(req) {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) return null;
  try {
    const token = authHeader.split(' ')[1];
    return await DB.verifyAdminSession(token);
  } catch (_) {
    return null;
  }
}

async function resolveCompanyScope(req) {
  const session = req.adminUser || await resolveAdminSession(req);
  if (session && session.company_scope && session.company_scope !== '*') {
    return session.company_scope;
  }
  return '*';
}

function isServerAllowedForUser(serverObj, adminUser) {
  if (!adminUser || !adminUser.company_scope || adminUser.company_scope === '*') return true;
  return (serverObj?.company_name || 'Internal Infrastructure') === adminUser.company_scope;
}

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

function requireOperatorWrite(req, res, next) {
  if (req.adminUser && req.adminUser.role === 'viewer') {
    return res.status(403).json({ error: 'Akses ditolak: Akun client hanya memiliki izin melihat (Read-Only).' });
  }
  next();
}

function requireSuperAdmin(req, res, next) {
  if (!req.adminUser || (req.adminUser.role !== 'superadmin' && req.adminUser.company_scope !== '*')) {
    return res.status(403).json({ error: 'Akses ditolak: Hanya Superadmin pusat yang diizinkan.' });
  }
  next();
}

async function rejectViewerIfAuthenticated(req, res, next) {
  const session = req.adminUser || await resolveAdminSession(req);
  if (session && session.role === 'viewer') {
    return res.status(403).json({ error: 'Akses ditolak: Akun client hanya memiliki izin melihat (Read-Only).' });
  }
  next();
}

module.exports = {
  checkLoginRateLimit,
  recordLoginFailure,
  clearLoginFailures,
  resolveAdminSession,
  resolveCompanyScope,
  isServerAllowedForUser,
  requireAdminAuth,
  requireOperatorWrite,
  requireSuperAdmin,
  rejectViewerIfAuthenticated,
  authenticateServerToken
};
