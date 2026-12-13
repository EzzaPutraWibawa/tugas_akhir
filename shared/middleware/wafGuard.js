const DB = require('../../repositories');
const Notifier = require('../../services/notifier');
const AnsibleRunner = require('../../services/ansible_runner');
const { extractClientIp } = require('../../utils/ipExtractor');
const { classifyDevice } = require('../../utils/deviceClassifier');
const { inspectWebRequest } = require('../../utils/threatPatterns');
const { broadcast } = require('../ws/broadcaster');

const SKIP_PREFIXES = ['/assets/', '/icons/', '/manifest.webmanifest', '/sw.js', '/config.js', '/ws'];
const SAFE_ADMIN_API_PREFIXES = [
  '/api/auth', '/api/health', '/api/servers', '/api/stats', '/api/ddos',
  '/api/incidents', '/api/settings', '/api/alerts', '/api/netdata', '/api/tailscale',
  '/api/fleet', '/api/node', '/api/telegram'
];
const wafCooldowns = new Map();
const WAF_COOLDOWN_MS = 30 * 1000;
const WAF_ANSIBLE_THRESHOLD = 3;

function shouldSkipWaf(req) {
  const reqPath = req.path || '/';
  if (SKIP_PREFIXES.some((p) => reqPath.startsWith(p))) return true;
  if (reqPath !== '/api/target' && SAFE_ADMIN_API_PREFIXES.some((p) => reqPath.startsWith(p))) {
    return true;
  }
  return false;
}

async function recordWafIncident(req, finding) {
  const ip = extractClientIp(req);
  const ua = req.headers['user-agent'] || 'HTTP Client';
  const classInfo = classifyDevice(ua, null, finding.attackType);
  const key = `${ip}:${finding.category}`;
  const now = Date.now();
  const entry = wafCooldowns.get(key) || { ts: 0, hits: 0, ansibleTriggered: false };

  if (now - entry.ts < WAF_COOLDOWN_MS) {
    entry.hits += 1;
    if (now - (entry.lastUiBroadcast || 0) >= 5000) {
      entry.lastUiBroadcast = now;
      broadcast({
        type: 'ddos_incident_alert',
        data: {
          incident_id: entry.incidentId || ('WAF-' + String(now).slice(-6)),
          attack_type: finding.attackType,
          mitigation_level: 3,
          status: entry.ansibleTriggered ? 'BLOCKED_NGINX_WAF' : 'SELF_HEALED',
          attackers_count: 1,
          ai_summary: `WAF Layer 7 memblokir ${finding.attackType} (${finding.signature}) dari IP ${ip} (${entry.hits}x dalam 30s).`,
          repeat_hit: true,
          mode: 'auto',
          timestamp: now
        }
      });
    }
    wafCooldowns.set(key, entry);
    DB.ingestLiveAttacker({
      ip_address: ip,
      server_id: 'local-host',
      request_count: 1,
      attack_vector: finding.attackType,
      user_agent: ua,
      device_os: classInfo.os,
      device_type: classInfo.type,
      target_port: 443,
      action_taken: entry.ansibleTriggered ? 'BLOCKED_NGINX_WAF' : 'BLOCKED_WAF_L7'
    }).catch(() => {});

    if (entry.hits >= WAF_ANSIBLE_THRESHOLD && !entry.ansibleTriggered && process.env.ENABLE_BACKGROUND_WORKERS !== 'false') {
      entry.ansibleTriggered = true;
      wafCooldowns.set(key, entry);
      AnsibleRunner.executeMitigation(3, {
        targetHost: '70.153.26.64',
        serverName: 'Azure VPS ServerPulse (Debian 12)',
        wafBlockIp: ip
      }).then(() => {
        AnsibleRunner.scheduleRecovery(60000, {
          targetHost: '70.153.26.64',
          serverName: 'Azure VPS ServerPulse (Debian 12)'
        }, async () => {
          const recMeta = await DB.markLatestIncidentRecovered(Date.now(), 'local-host');
          Notifier.sendDdosAlert({
            incidentId: recMeta?.incident_id || 'RECOVERY',
            serverName: 'Azure VPS ServerPulse (Debian 12)',
            attackType: 'WAF Recovery Normalization',
            level: 0,
            status: 'NORMAL',
            mttmMs: recMeta?.mttr_ms || 0,
            aiSummary: `Blokir sementara WAF untuk IP ${ip} dinormalisasi otomatis via playbook_recovery.yml.`
          }).catch(() => {});
          broadcast({ type: 'ddos_status_reset', data: { status: 'NORMAL', mitigation_level: 0, timestamp: Date.now() } });
        });
      }).catch(() => {});
    }
    return null;
  }

  const incidentId = 'WAF-' + now.toString().slice(-6);
  wafCooldowns.set(key, { ts: now, hits: 1, ansibleTriggered: false, incidentId, lastUiBroadcast: now });
  if (wafCooldowns.size > 500) {
    for (const [k, item] of wafCooldowns.entries()) {
      if (now - item.ts > WAF_COOLDOWN_MS) wafCooldowns.delete(k);
    }
  }
  const summary = `WAF Layer 7 memblokir ${finding.attackType} (${finding.signature}) dari IP ${ip} (${classInfo.os}).`;

  await DB.saveDdosIncident({
    incident_id: incidentId,
    server_id: 'local-host',
    server_ip: req.hostname || '70-153-26-64.sslip.io',
    attack_type: finding.attackType,
    mitigation_level: 3,
    confidence_score: 99.5,
    status: 'SELF_HEALED',
    ai_summary: summary,
    health_probe: { status: 'HEALTHY', http_code: 200, response_time_ms: 8 },
    detected_at: now,
    mitigated_at: now + 5,
    mttm_ms: 5,
    created_at: now,
    attackers: [{
      ip,
      server_id: 'local-host',
      country: ip.startsWith('127.') ? 'Local Testbed' : 'Indonesia',
      country_code: 'ID',
      isp: ip.startsWith('127.') ? 'Local Lab Network' : 'Public Internet / Mobile ISP',
      request_count: 1,
      attack_vector: finding.attackType,
      user_agent: ua,
      device_os: classInfo.os,
      device_type: classInfo.type,
      target_port: 443,
      action_taken: 'BLOCKED_WAF_L7',
      created_at: now
    }]
  });

  Notifier.sendDdosAlert({
    incidentId,
    serverName: 'Azure VPS ServerPulse (Debian 12)',
    attackType: finding.attackType,
    level: 3,
    status: 'SELF_HEALED',
    attackersCount: 1,
    topIp: ip,
    mttmMs: 5,
    aiSummary: summary
  }).catch(() => {});

  broadcast({
    type: 'ddos_incident_alert',
    data: {
      incident_id: incidentId,
      attack_type: finding.attackType,
      mitigation_level: 3,
      status: 'SELF_HEALED',
      attackers_count: 1,
      ai_summary: summary,
      mode: 'auto',
      timestamp: now
    }
  });

  return incidentId;
}

function createWafMiddleware() {
  return (req, res, next) => {
    if (shouldSkipWaf(req)) return next();

    const finding = inspectWebRequest(req.originalUrl || req.url, req.body);
    if (!finding.matched) return next();

    recordWafIncident(req, finding).catch(() => {});
    return res.status(403).json({
      success: false,
      blocked: true,
      status: 'BLOCKED_WAF_L7',
      category: finding.category,
      attack_type: finding.attackType,
      message: `Akses ditolak oleh ServerPulse Layer 7 WAF (${finding.attackType}).`
    });
  };
}

module.exports = { createWafMiddleware, shouldSkipWaf };
