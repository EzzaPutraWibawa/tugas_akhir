function extractClientIp(req) {
  const raw =
    req.headers['x-nf-client-connection-ip'] ||
    req.headers['cf-connecting-ip'] ||
    req.headers['x-real-ip'] ||
    (req.headers['x-forwarded-for'] ? req.headers['x-forwarded-for'].split(',')[0] : '') ||
    (req.socket && req.socket.remoteAddress) ||
    '127.0.0.1';
  let ip = String(raw).trim();
  if (ip.toLowerCase().startsWith('::ffff:')) ip = ip.slice(7);
  if (ip === '::1' || ip === '1' || ip === '') ip = '127.0.0.1';
  return ip;
}

function getHubBaseUrl(req) {
  const rawHost = req.headers['x-forwarded-host'] || req.get('host') || 'localhost:3000';
  const host = String(rawHost).split(',')[0].trim();
  const proto = req.headers['x-forwarded-proto'] || req.protocol;
  return `${proto}://${host}`;
}

function isPrivateOrMeshHost(rawHost) {
  if (!rawHost) return false;
  const h = String(rawHost).trim().toLowerCase().split(':')[0];
  if (h === 'localhost' || h === '::1' || h.startsWith('127.')) return true;
  const parts = h.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return false;
  if (parts[0] === 10) return true;
  if (parts[0] === 192 && parts[1] === 168) return true;
  if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true;
  if (parts[0] === 100 && parts[1] >= 64 && parts[1] <= 127) return true;
  return false;
}

module.exports = {
  extractClientIp,
  getHubBaseUrl,
  isPrivateOrMeshHost
};
