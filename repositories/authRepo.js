const { client, queryAll, queryGet, queryRun } = require('../shared/db/client');
const { hashPassword, verifyPassword, generateRandomHex } = require('../utils/cryptoHelper');

const authRepo = {
  async authenticateAdmin(username, password) {
    if (!username || !password) return null;
    const user = await queryGet('SELECT * FROM admin_users WHERE username = ?', [username]);
    if (!user) return null;

    const isValid = verifyPassword(password, user.salt, user.password_hash);
    if (!isValid) return null;

    return {
      id: user.id,
      username: user.username,
      full_name: user.full_name,
      role: user.role,
      company_scope: user.company_scope || '*',
      avatar_url: user.avatar_url || '',
      last_login: user.last_login
    };
  },

  async createAdminUser({ username, password, full_name = 'IT Company Operator', role = 'company_admin', company_scope = '*' }) {
    const cleanUser = String(username || '').trim();
    if (!cleanUser || !password || String(password).length < 6) {
      return { success: false, error: 'Username dan password minimal 6 karakter wajib diisi.' };
    }
    const existing = await queryGet('SELECT id FROM admin_users WHERE username = ?', [cleanUser]);
    if (existing) {
      return { success: false, error: 'Username sudah terdaftar.' };
    }
    const salt = generateRandomHex(16);
    const hash = hashPassword(password, salt);
    const allowedRoles = ['superadmin', 'company_admin', 'viewer'];
    const validRole = allowedRoles.includes(role) ? role : 'company_admin';
    const scope = validRole === 'superadmin' ? '*' : (String(company_scope || '').trim() || 'Internal Infrastructure');
    await queryRun(
      `INSERT INTO admin_users (username, password_hash, salt, full_name, role, company_scope, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
      [cleanUser, hash, salt, String(full_name || cleanUser).trim(), validRole, scope, Date.now()]
    );
    return { success: true, user: { username: cleanUser, full_name, role: validRole, company_scope: scope } };
  },

  async listAdminUsers() {
    return queryAll('SELECT id, username, full_name, role, company_scope, COALESCE(avatar_url, \'\') AS avatar_url, last_login, created_at FROM admin_users ORDER BY id ASC');
  },

  async deleteAdminUser(username) {
    if (username === 'admin') return { success: false, error: 'Akun superadmin utama tidak dapat dihapus.' };
    await client.batch([
      { sql: 'DELETE FROM admin_sessions WHERE username = ?', args: [username] },
      { sql: 'DELETE FROM admin_users WHERE username = ?', args: [username] }
    ], 'write');
    return { success: true };
  },

  async createAdminSession(username) {
    const token = generateRandomHex(32);
    const now = Date.now();
    const expiresAt = now + (24 * 3600 * 1000);

    await client.batch([
      { sql: 'INSERT INTO admin_sessions (token, username, created_at, expires_at) VALUES (?, ?, ?, ?)', args: [token, username, now, expiresAt] },
      { sql: 'UPDATE admin_users SET last_login = ? WHERE username = ?', args: [now, username] },
      { sql: 'DELETE FROM admin_sessions WHERE expires_at < ?', args: [now] }
    ], 'write');

    return { token, expires_at: expiresAt };
  },

  async verifyAdminSession(token) {
    if (!token) return null;
    const now = Date.now();
    return queryGet(
      `SELECT s.token, s.username, s.expires_at, u.full_name, u.role, COALESCE(u.company_scope, '*') AS company_scope, COALESCE(u.avatar_url, '') AS avatar_url
       FROM admin_sessions s
       JOIN admin_users u ON s.username = u.username
       WHERE s.token = ? AND s.expires_at > ?`,
      [token, now]
    );
  },

  async deleteAdminSession(token) {
    if (!token) return;
    await queryRun('DELETE FROM admin_sessions WHERE token = ?', [token]);
  },

  async changeAdminPassword(username, oldPassword, newPassword) {
    const user = await queryGet('SELECT * FROM admin_users WHERE username = ?', [username]);
    if (!user) return { success: false, error: 'User tidak ditemukan' };

    const isValid = verifyPassword(oldPassword, user.salt, user.password_hash);
    if (!isValid) return { success: false, error: 'Password lama salah' };

    const newSalt = generateRandomHex(16);
    const newHash = hashPassword(newPassword, newSalt);
    await queryRun('UPDATE admin_users SET password_hash = ?, salt = ? WHERE username = ?', [newHash, newSalt, username]);
    return { success: true };
  },

  async updateAdminProfile(username, { full_name, avatar_url } = {}) {
    const user = await queryGet('SELECT id, username, full_name, role, company_scope, avatar_url FROM admin_users WHERE username = ?', [username]);
    if (!user) return { success: false, error: 'User tidak ditemukan' };

    const nextName = full_name !== undefined ? (String(full_name).trim() || user.full_name) : user.full_name;
    let nextAvatar = user.avatar_url || '';
    if (avatar_url !== undefined) {
      const raw = String(avatar_url || '').trim();
      const valid = raw === '' || /^https:\/\/.+/i.test(raw) || /^data:image\/(png|jpeg|jpg|webp|svg\+xml);base64,/i.test(raw);
      if (!valid || raw.length > 250000) {
        return { success: false, error: 'Format atau ukuran foto profil tidak valid.' };
      }
      nextAvatar = raw;
    }

    await queryRun('UPDATE admin_users SET full_name = ?, avatar_url = ? WHERE username = ?', [nextName, nextAvatar, username]);
    return {
      success: true,
      user: {
        username: user.username,
        full_name: nextName,
        role: user.role,
        company_scope: user.company_scope || '*',
        avatar_url: nextAvatar
      }
    };
  }
};

module.exports = authRepo;
