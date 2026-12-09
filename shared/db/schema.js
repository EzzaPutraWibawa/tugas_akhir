const { client, queryAll, queryGet, queryRun, isLocalFile } = require('./client');
const { hashPassword, generateRandomHex } = require('../../utils/cryptoHelper');
const { DEFAULT_SETTINGS } = require('../../types/models');

const SCHEMA_STATEMENTS = [
  `CREATE TABLE IF NOT EXISTS admin_users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    salt TEXT NOT NULL,
    full_name TEXT DEFAULT 'Chief Security Officer',
    role TEXT DEFAULT 'superadmin',
    company_scope TEXT DEFAULT '*',
    avatar_url TEXT DEFAULT '',
    last_login INTEGER,
    created_at INTEGER NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS admin_sessions (
    token TEXT PRIMARY KEY,
    username TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_sessions_token ON admin_sessions(token)`,
  `CREATE INDEX IF NOT EXISTS idx_admin_username ON admin_users(username)`,
  `CREATE TABLE IF NOT EXISTS servers (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    type TEXT NOT NULL,
    target TEXT,
    probe_type TEXT DEFAULT 'http',
    token TEXT UNIQUE,
    status TEXT DEFAULT 'offline',
    last_heartbeat INTEGER,
    created_at INTEGER,
    os_info TEXT,
    tags TEXT,
    netdata_url TEXT DEFAULT 'http://localhost:19999',
    company_name TEXT DEFAULT 'Internal Infrastructure',
    environment TEXT DEFAULT 'production',
    public_ip TEXT DEFAULT '',
    private_ip TEXT DEFAULT '',
    closed_loop_mode TEXT DEFAULT 'AUTO',
    defense_policy TEXT DEFAULT ''
  )`,
  `CREATE TABLE IF NOT EXISTS metrics (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id TEXT NOT NULL,
    timestamp INTEGER NOT NULL,
    cpu_percent REAL DEFAULT 0,
    memory_percent REAL DEFAULT 0,
    memory_used_gb REAL DEFAULT 0,
    memory_total_gb REAL DEFAULT 0,
    disk_percent REAL DEFAULT 0,
    net_rx_kb REAL DEFAULT 0,
    net_tx_kb REAL DEFAULT 0,
    response_time_ms REAL DEFAULT 0,
    top_processes TEXT,
    FOREIGN KEY(server_id) REFERENCES servers(id) ON DELETE CASCADE
  )`,
  `CREATE INDEX IF NOT EXISTS idx_metrics_server ON metrics(server_id, timestamp)`,
  `CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id TEXT NOT NULL,
    server_name TEXT NOT NULL,
    event_type TEXT NOT NULL,
    details TEXT,
    started_at INTEGER NOT NULL,
    resolved_at INTEGER,
    duration_seconds INTEGER
  )`,
  `CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS ddos_incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id TEXT UNIQUE NOT NULL,
    server_id TEXT DEFAULT 'local-host',
    server_ip TEXT DEFAULT '127.0.0.1',
    attack_type TEXT NOT NULL,
    mitigation_level INTEGER DEFAULT 1,
    confidence_score REAL DEFAULT 0,
    status TEXT DEFAULT 'ACTIVE',
    ai_summary TEXT,
    health_probe TEXT,
    detected_at INTEGER,
    mitigated_at INTEGER,
    recovered_at INTEGER,
    mttm_ms INTEGER DEFAULT 0,
    mttr_ms INTEGER DEFAULT 0,
    playbook_duration_ms INTEGER DEFAULT 0,
    created_at INTEGER NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS attacker_profiles (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id TEXT NOT NULL,
    server_id TEXT DEFAULT 'local-host',
    ip_address TEXT NOT NULL,
    country TEXT DEFAULT 'Unknown',
    country_code TEXT DEFAULT 'XX',
    isp TEXT DEFAULT 'Unknown ISP',
    request_count INTEGER DEFAULT 0,
    attack_vector TEXT,
    user_agent TEXT,
    device_os TEXT DEFAULT 'Windows 11',
    device_type TEXT DEFAULT 'desktop',
    target_port INTEGER DEFAULT 80,
    asn_number TEXT DEFAULT 'AS-UNKNOWN',
    asn_org TEXT DEFAULT 'Unknown Provider',
    day_name TEXT DEFAULT 'Rabu',
    attack_date TEXT DEFAULT '',
    attack_time TEXT DEFAULT '',
    attack_hour INTEGER DEFAULT 0,
    action_taken TEXT DEFAULT 'BLOCKED',
    created_at INTEGER NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_attackers_incident ON attacker_profiles(incident_id)`,
  `CREATE INDEX IF NOT EXISTS idx_attackers_ip ON attacker_profiles(ip_address)`,
  `CREATE TABLE IF NOT EXISTS cloud_rate_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip_address TEXT NOT NULL,
    created_at INTEGER NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_cloud_rate_ip ON cloud_rate_events(ip_address, created_at)`,
  `CREATE TABLE IF NOT EXISTS cloud_blocked_ips (
    ip_address TEXT PRIMARY KEY,
    blocked_until INTEGER NOT NULL,
    incident_id TEXT,
    request_count INTEGER DEFAULT 0,
    created_at INTEGER NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS remote_commands (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id TEXT NOT NULL,
    action TEXT NOT NULL,
    level INTEGER DEFAULT 0,
    status TEXT DEFAULT 'PENDING',
    result_json TEXT,
    created_at INTEGER NOT NULL,
    executed_at INTEGER
  )`,
  `CREATE INDEX IF NOT EXISTS idx_remote_cmds_srv ON remote_commands(server_id, status)`
];

async function ensureMissingColumns(tableName, columns) {
  const existingCols = await queryAll(`PRAGMA table_info(${tableName})`);
  const existingNames = new Set(existingCols.map((c) => c.name));
  for (const col of columns) {
    if (!existingNames.has(col.name)) {
      try {
        await queryRun(`ALTER TABLE ${tableName} ADD COLUMN ${col.name} ${col.type}`);
      } catch (_) {}
    }
  }
}

async function migrateSchema() {
  await Promise.all([
    ensureMissingColumns('attacker_profiles', [
      { name: 'device_os', type: "TEXT DEFAULT 'Windows 11'" },
      { name: 'device_type', type: "TEXT DEFAULT 'desktop'" },
      { name: 'target_port', type: 'INTEGER DEFAULT 80' },
      { name: 'asn_number', type: "TEXT DEFAULT 'AS-UNKNOWN'" },
      { name: 'asn_org', type: "TEXT DEFAULT 'Unknown Provider'" },
      { name: 'day_name', type: "TEXT DEFAULT 'Rabu'" },
      { name: 'attack_date', type: "TEXT DEFAULT ''" },
      { name: 'attack_time', type: "TEXT DEFAULT ''" },
      { name: 'attack_hour', type: 'INTEGER DEFAULT 0' },
      { name: 'server_id', type: "TEXT DEFAULT 'local-host'" }
    ]),
    ensureMissingColumns('admin_users', [
      { name: 'company_scope', type: "TEXT DEFAULT '*'" },
      { name: 'avatar_url', type: "TEXT DEFAULT ''" }
    ]),
    ensureMissingColumns('servers', [
      { name: 'netdata_url', type: "TEXT DEFAULT 'http://localhost:19999'" },
      { name: 'company_name', type: "TEXT DEFAULT 'Internal Infrastructure'" },
      { name: 'environment', type: "TEXT DEFAULT 'production'" },
      { name: 'public_ip', type: "TEXT DEFAULT ''" },
      { name: 'private_ip', type: "TEXT DEFAULT ''" },
      { name: 'closed_loop_mode', type: "TEXT DEFAULT 'AUTO'" },
      { name: 'defense_policy', type: "TEXT DEFAULT ''" }
    ]),
    ensureMissingColumns('ddos_incidents', [
      { name: 'server_id', type: "TEXT DEFAULT 'local-host'" },
      { name: 'server_ip', type: "TEXT DEFAULT '127.0.0.1'" },
      { name: 'detected_at', type: 'INTEGER' },
      { name: 'mitigated_at', type: 'INTEGER' },
      { name: 'recovered_at', type: 'INTEGER' },
      { name: 'mttm_ms', type: 'INTEGER DEFAULT 0' },
      { name: 'mttr_ms', type: 'INTEGER DEFAULT 0' },
      { name: 'playbook_duration_ms', type: 'INTEGER DEFAULT 0' }
    ])
  ]);

  await client.batch([
    'CREATE INDEX IF NOT EXISTS idx_attackers_device ON attacker_profiles(device_os)',
    'CREATE INDEX IF NOT EXISTS idx_attackers_server ON attacker_profiles(server_id)',
    'CREATE INDEX IF NOT EXISTS idx_ddos_inc_server ON ddos_incidents(server_id)'
  ], 'write');
}

async function seedDefaultAdmin() {
  const existing = await queryGet('SELECT id FROM admin_users WHERE username = ?', ['admin']);
  if (!existing) {
    const defaultPassword = process.env.ADMIN_DEFAULT_PASSWORD || 'admin123';
    const salt = generateRandomHex(16);
    const hash = hashPassword(defaultPassword, salt);
    await queryRun(
      `INSERT INTO admin_users (username, password_hash, salt, full_name, role, created_at)
       VALUES (?, ?, ?, ?, ?, ?)`,
      ['admin', hash, salt, 'Chief Security Officer', 'superadmin', Date.now()]
    );
    console.log('[Auth] Akun Administrator bawaan berhasil dibuat (admin)');
  }
}

async function seedDefaultSettings() {
  const stmts = DEFAULT_SETTINGS.map(([key, val]) => ({
    sql: 'INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)',
    args: [key, val]
  }));
  await client.batch(stmts, 'write');

  const enrollRow = await queryGet("SELECT value FROM settings WHERE key = 'enrollment_key'");
  if (!enrollRow || !String(enrollRow.value || '').trim()) {
    const initialKey = (process.env.ENROLLMENT_KEY || '').trim() || `sp_enroll_${generateRandomHex(16)}`;
    await queryRun("INSERT OR REPLACE INTO settings (key, value) VALUES ('enrollment_key', ?)", [initialKey]);
  }
}

let initPromise = null;
function initDatabase() {
  if (!initPromise) {
    initPromise = (async () => {
      if (isLocalFile) {
        await queryRun('PRAGMA journal_mode = WAL;');
        await queryRun('PRAGMA busy_timeout = 10000;');
        await queryRun('PRAGMA synchronous = NORMAL;');
      }
      await client.batch(SCHEMA_STATEMENTS, 'write');
      await migrateSchema();
      await Promise.all([seedDefaultAdmin(), seedDefaultSettings()]);
    })().catch((err) => {
      initPromise = null;
      throw err;
    });
  }
  return initPromise;
}

module.exports = { initDatabase };
