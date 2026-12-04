const path = require('node:path');
const fs = require('node:fs');

// Load .env early when DB module is imported standalone
const rootDir = path.resolve(__dirname, '..', '..');
const envPath = path.join(rootDir, '.env');
if (fs.existsSync(envPath) && typeof process.loadEnvFile === 'function') {
  try {
    process.loadEnvFile(envPath);
  } catch (_) {}
}

const localDbPath = path.join(rootDir, 'serverpulse.db');
const configuredUrl = (process.env.TURSO_DATABASE_URL || '').trim();
const dbUrl = configuredUrl || `file:${localDbPath}`;
const isLocalFile = dbUrl.startsWith('file:');

// Use pure-JS HTTP transport for remote Turso Cloud DB so serverless runtimes
// never depend on OS-specific native libsql binaries.
const { createClient } = isLocalFile
  ? require('@libsql/client')
  : require('@libsql/client/http');

const client = createClient({
  url: isLocalFile ? dbUrl : dbUrl.replace(/^libsql:\/\//i, 'https://'),
  authToken: (process.env.TURSO_AUTH_TOKEN || '').trim() || undefined
});

async function queryAll(sql, args = []) {
  const res = await client.execute({ sql, args });
  return res.rows.map((row) => ({ ...row }));
}

async function queryGet(sql, args = []) {
  const res = await client.execute({ sql, args });
  return res.rows[0] ? { ...res.rows[0] } : null;
}

async function queryRun(sql, args = []) {
  return client.execute({ sql, args });
}

function getConnectionInfo() {
  return {
    mode: isLocalFile ? 'local-sqlite' : 'turso-cloud',
    isLocalFile
  };
}

module.exports = {
  client,
  isLocalFile,
  queryAll,
  queryGet,
  queryRun,
  getConnectionInfo
};
