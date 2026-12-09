const DB = require('../../repositories');

function getMe(req, res) {
  res.json({ authenticated: true, user: req.adminUser });
}

async function changePassword(req, res) {
  const { old_password, new_password } = req.body;
  if (!old_password || !new_password) {
    return res.status(400).json({ error: 'Password lama dan baru wajib diisi' });
  }
  const result = await DB.changeAdminPassword(req.adminUser.username, old_password, new_password);
  if (!result.success) return res.status(400).json({ error: result.error });
  res.json({ success: true, message: 'Password administrator berhasil diperbarui' });
}

async function listUsers(req, res) {
  if (req.adminUser.role !== 'superadmin' && req.adminUser.company_scope !== '*') {
    return res.status(403).json({ error: 'Hanya Superadmin yang dapat melihat daftar operator perusahaan' });
  }
  res.json(await DB.listAdminUsers());
}

async function createUser(req, res) {
  if (req.adminUser.role !== 'superadmin' && req.adminUser.company_scope !== '*') {
    return res.status(403).json({ error: 'Hanya Superadmin yang dapat membuat akun admin perusahaan' });
  }
  const { username, password, full_name, role, company_scope } = req.body || {};
  const result = await DB.createAdminUser({ username, password, full_name, role, company_scope });
  if (!result.success) return res.status(400).json({ error: result.error });
  res.status(201).json(result);
}

async function deleteUser(req, res) {
  if (req.adminUser.role !== 'superadmin' && req.adminUser.company_scope !== '*') {
    return res.status(403).json({ error: 'Hanya Superadmin yang dapat menghapus operator' });
  }
  const result = await DB.deleteAdminUser(req.params.username);
  if (!result.success) return res.status(400).json({ error: result.error });
  res.json(result);
}

async function updateProfile(req, res) {
  const { full_name, avatar_url } = req.body || {};
  const result = await DB.updateAdminProfile(req.adminUser.username, { full_name, avatar_url });
  if (!result.success) return res.status(400).json({ error: result.error });
  res.json(result);
}

module.exports = { getMe, changePassword, updateProfile, listUsers, createUser, deleteUser };
