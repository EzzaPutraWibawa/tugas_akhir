const DB = require('../../repositories');
const { extractClientIp } = require('../../utils/ipExtractor');
const { checkLoginRateLimit, recordLoginFailure, clearLoginFailures } = require('../../shared/middleware/authMiddleware');

async function login(req, res) {
  const clientIp = extractClientIp(req);
  const limitStatus = checkLoginRateLimit(clientIp);
  if (limitStatus.blocked) {
    res.setHeader('Retry-After', String(limitStatus.retryAfterSec));
    return res.status(429).json({
      error: `Terlalu banyak percobaan login gagal. Coba lagi dalam ${limitStatus.retryAfterSec} detik.`,
      retry_after_seconds: limitStatus.retryAfterSec
    });
  }

  const { username, password } = req.body;
  if (!username || !password) {
    return res.status(400).json({ error: 'Username dan Password wajib diisi' });
  }

  const user = await DB.authenticateAdmin(username.trim(), password);
  if (!user) {
    recordLoginFailure(clientIp);
    return res.status(401).json({ error: 'Username atau Password salah' });
  }

  clearLoginFailures(clientIp);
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
}

async function logout(req, res) {
  const authHeader = req.headers.authorization;
  if (authHeader && authHeader.startsWith('Bearer ')) {
    const token = authHeader.split(' ')[1];
    await DB.deleteAdminSession(token);
  }
  res.json({ success: true, message: 'Berhasil sign out' });
}

module.exports = { login, logout };
