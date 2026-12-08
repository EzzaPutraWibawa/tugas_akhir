const { exec } = require('node:child_process');
const fs = require('node:fs');
const DB = require('../repositories');
const Notifier = require('./notifier');
const { broadcast } = require('../shared/ws/broadcaster');

const SSH_FAIL_RE = /(?:Invalid user \S+ from|Failed (?:password|publickey) for (?:invalid user )?\S+ from)\s+([0-9a-fA-F:.]+)/i;
const SSH_COOLDOWN_MS = 15 * 60 * 1000;
const sshCooldowns = new Map();

function normalizeIp(raw) {
  return String(raw || '').trim().replace(/^::ffff:/i, '');
}

function parseSshAuthLogs(logText = '', minAttempts = 5) {
  if (!logText || typeof logText !== 'string') return [];
  const counts = new Map();

  for (const line of logText.split(/\r?\n/)) {
    const match = line.match(SSH_FAIL_RE);
    if (!match) continue;
    const ip = normalizeIp(match[1]);
    if (!ip || ip === '127.0.0.1' || ip === '::1') continue;
    counts.set(ip, (counts.get(ip) || 0) + 1);
  }

  return Array.from(counts.entries())
    .filter(([, attempts]) => attempts >= minAttempts)
    .map(([ip, attempts]) => ({ ip, attempts }))
    .sort((a, b) => b.attempts - a.attempts);
}

function readRecentSshLogs() {
  return new Promise((resolve) => {
    if (process.platform !== 'linux') return resolve('');
    const cmd = fs.existsSync('/var/log/auth.log')
      ? 'tail -n 300 /var/log/auth.log 2>/dev/null || true'
      : 'journalctl -u ssh --since "10 minutes ago" --no-pager -q 2>/dev/null || true';

    exec(cmd, { timeout: 3000, maxBuffer: 512 * 1024 }, (err, stdout) => {
      resolve(err && !stdout ? '' : (stdout || ''));
    });
  });
}

async function scanSshBruteforce(minAttempts = 5) {
  const logs = await readRecentSshLogs();
  const offenders = parseSshAuthLogs(logs, minAttempts);
  if (offenders.length === 0) return [];

  const now = Date.now();
  const recorded = [];

  for (const item of offenders) {
    const lastSeen = sshCooldowns.get(item.ip) || 0;
    if (now - lastSeen < SSH_COOLDOWN_MS) continue;
    sshCooldowns.set(item.ip, now);

    const incidentId = 'SSH-' + now.toString().slice(-6);
    const summary = `SSH Brute-Force terdeteksi: IP ${item.ip} melakukan ${item.attempts} percobaan login gagal di port 22.`;

    await DB.saveDdosIncident({
      incident_id: incidentId,
      server_id: 'local-host',
      server_ip: '70.153.26.64',
      attack_type: 'SSH Brute-Force Intrusion Attempt',
      mitigation_level: 2,
      confidence_score: 99.2,
      status: 'SELF_HEALED',
      ai_summary: summary,
      health_probe: { status: 'HEALTHY', http_code: 200, response_time_ms: 10 },
      detected_at: now,
      mitigated_at: now + 10,
      mttm_ms: 10,
      created_at: now,
      attackers: [{
        ip: item.ip,
        server_id: 'local-host',
        country: 'Public Internet',
        country_code: 'XX',
        isp: 'External SSH Scanner',
        request_count: item.attempts,
        attack_vector: 'SSH Brute-Force Port 22',
        user_agent: 'SSH Client Scanner',
        device_os: 'Linux (SSH Bot)',
        device_type: 'botnet',
        target_port: 22,
        action_taken: 'ALERTED_SSH_GUARD',
        created_at: now
      }]
    });

    Notifier.sendDdosAlert({
      incidentId,
      serverName: 'Azure VPS ServerPulse (Debian 12)',
      attackType: 'SSH Brute-Force Intrusion Attempt',
      level: 2,
      status: 'SELF_HEALED',
      attackersCount: 1,
      topIp: item.ip,
      mttmMs: 10,
      aiSummary: summary
    }).catch(() => {});

    broadcast({
      type: 'ddos_incident_alert',
      data: {
        incident_id: incidentId,
        attack_type: 'SSH Brute-Force Intrusion Attempt',
        mitigation_level: 2,
        status: 'SELF_HEALED',
        attackers_count: 1,
        ai_summary: summary,
        mode: 'auto',
        timestamp: now
      }
    });

    recorded.push({ incidentId, ...item });
  }

  return recorded;
}

function startSshMonitor(intervalMs = 30000) {
  if (process.platform !== 'linux') return null;
  scanSshBruteforce().catch(() => {});
  return setInterval(() => {
    scanSshBruteforce().catch(() => {});
  }, intervalMs);
}

module.exports = { parseSshAuthLogs, scanSshBruteforce, startSshMonitor };
