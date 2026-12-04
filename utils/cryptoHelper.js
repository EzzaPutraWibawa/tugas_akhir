const crypto = require('node:crypto');

function hashPassword(password, salt) {
  return crypto.scryptSync(password, salt, 64).toString('hex');
}

function verifyPassword(password, salt, storedHash) {
  try {
    const computedHash = crypto.scryptSync(password, salt, 64);
    const storedBuffer = Buffer.from(storedHash, 'hex');
    if (computedHash.length !== storedBuffer.length) return false;
    return crypto.timingSafeEqual(computedHash, storedBuffer);
  } catch (_) {
    return false;
  }
}

function generateRandomHex(bytes = 16) {
  return crypto.randomBytes(bytes).toString('hex');
}

module.exports = {
  hashPassword,
  verifyPassword,
  generateRandomHex
};
