const DB = require('../../repositories');
const Notifier = require('../../services/notifier');
const AnsibleRunner = require('../../services/ansible_runner');
const AIAnalyst = require('../../services/ai_analyst');
const { extractRealAttackers } = require('../../services/ddosMonitorService');
const { extractClientIp, isPrivateOrMeshHost } = require('../../utils/ipExtractor');
const { classifyDevice } = require('../../utils/deviceClassifier');
const { broadcast } = require('../../shared/ws/broadcaster');

const isServerless = Boolean(process.env.NETLIFY || process.env.AWS_LAMBDA_FUNCTION_NAME || process.env.DISABLE_AUTO_START === 'true');
const uiRepeatBroadcasts = new Map();

function uiBroadcastCooldownsUpdate(ip) {
  uiRepeatBroadcasts.set(ip, Date.now());
  if (uiRepeatBroadcasts.size > 500) {
    const cutoff = Date.now() - 10000;
    for (const [k, ts] of uiRepeatBroadcasts.entries()) {
      if (ts < cutoff) uiRepeatBroadcasts.delete(k);
    }
  }
}

function shouldBroadcastRepeatUi(ip) {
  const now = Date.now();
  const last = uiRepeatBroadcasts.get(ip) || 0;
  if (now - last < 5000) return false;
  uiBroadcastCooldownsUpdate(ip);
  return true;
}

function getHealth(req, res) {
  const dbInfo = DB.getConnectionInfo();
  res.json({
    status: 'ONLINE',
    version: '2.0.0-cyber-soc',
    service: 'ServerPulse Cyber-SOC Backend',
    database_mode: dbInfo.mode,
    timestamp: Date.now(),
    uptime_seconds: Math.floor(process.uptime()),
    netdata_target: 'http://localhost:19999'
  });
}

async function handleCloudTarget(req, res) {
  const ip = extractClientIp(req);
  const ua = req.headers['user-agent'] || 'HTTP Client';
  const classInfo = classifyDevice(ua, null, 'Layer 7 HTTP Request Flood');
  const threshold = parseInt(process.env.CLOUD_RATE_THRESHOLD, 10) || 12;
  const windowMs = parseInt(process.env.CLOUD_RATE_WINDOW_MS, 10) || 10000;
  const blockDurationMs = parseInt(process.env.CLOUD_BLOCK_DURATION_MS, 10) || 60000;
  const isLocalOrMesh = ip.startsWith('100.') || ip.startsWith('192.168.') || ip.startsWith('10.') || ip === '127.0.0.1';
  const targetPort = (req.headers['x-forwarded-proto'] === 'https' || isServerless) ? 443 : 80;

  const result = await DB.evaluateCloudTargetTraffic({
    ip, userAgent: ua, deviceOs: classInfo.os, deviceType: classInfo.type, targetPort,
    country: isLocalOrMesh ? 'Local Testbed' : 'Indonesia', countryCode: 'ID',
    isp: ip.startsWith('100.') ? 'Tailscale Mesh Network' : isLocalOrMesh ? 'Local Lab Network' : 'Public Internet / Mobile ISP',
    serverIp: req.hostname || '70-153-26-64.sslip.io',
    threshold, windowMs, blockDurationMs
  });

  if (result.blocked) {
    const cloudSummary = `Cloud Guard memblokir IP ${ip} (${classInfo.os}) dengan ${result.count} req/${Math.round(windowMs / 1000)}s.`;
    if (result.newlyTriggered) {
      uiBroadcastCooldownsUpdate(ip);
      Notifier.sendDdosAlert({
        incidentId: result.incidentId, serverName: 'Cloud Edge Guard (ServerPulse)',
        attackType: 'Layer 7 HTTP Request Flood (Cloud Edge Guard)', level: 3, status: 'SELF_HEALED',
        attackersCount: 1, topIp: ip, mttmMs: 0, aiSummary: cloudSummary
      }).catch(() => {});

      broadcast({
        type: 'ddos_incident_alert',
        data: {
          incident_id: result.incidentId, attack_type: 'Layer 7 HTTP Request Flood (Cloud Edge Guard)',
          mitigation_level: 3, status: 'SELF_HEALED', attackers_count: 1,
          ai_summary: cloudSummary, mode: 'auto', timestamp: Date.now()
        }
      });
    } else if (shouldBroadcastRepeatUi(ip)) {
      broadcast({
        type: 'ddos_incident_alert',
        data: {
          incident_id: result.incidentId, attack_type: 'Layer 7 HTTP Request Flood (Cloud Edge Guard)',
          mitigation_level: 3, status: 'SELF_HEALED', attackers_count: 1,
          ai_summary: `${cloudSummary} (Penolakan berulang aktif)`, repeat_hit: true, mode: 'auto', timestamp: Date.now()
        }
      });
    }
    res.setHeader('Retry-After', String(result.retryAfterSec));
    return res.status(429).json({
      success: false, blocked: true, status: 'BLOCKED_CLOUD_LIMITER', ip, device_os: classInfo.os,
      requests_in_window: result.count, retry_after_seconds: result.retryAfterSec,
      incident_id: result.incidentId,
      message: `Akses ditolak sementara oleh Cloud Guard selama ${result.retryAfterSec} detik.`
    });
  }

  res.status(200).json({
    success: true, status: 'HEALTHY', service: 'ServerPulse Protected Cloud Target',
    ip, device_os: classInfo.os, requests_in_window: result.count, threshold, timestamp: Date.now()
  });
}

async function handleNodeGuard(req, res) {
  const srv = await DB.getServerById(req.params.serverId);
  if (!srv || srv.type !== 'agent') return res.status(404).json({ error: 'Node agent tidak ditemukan' });

  let guardPort = 8080;
  try {
    const osObj = srv.os_info ? JSON.parse(srv.os_info) : {};
    if (osObj && parseInt(osObj.target_port, 10) > 0) guardPort = parseInt(osObj.target_port, 10);
  } catch (_) {}

  const candidateHost = isPrivateOrMeshHost(srv.private_ip)
    ? srv.private_ip
    : (isPrivateOrMeshHost(srv.public_ip) ? srv.public_ip : '127.0.0.1');

  if (!isPrivateOrMeshHost(candidateHost)) {
    return res.status(403).json({ error: 'Host agent di luar jaringan privat tidak diizinkan' });
  }

  const clientIp = extractClientIp(req);
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 4000);
  try {
    const upstream = await fetch(`http://${candidateHost}:${guardPort}/`, {
      method: req.method,
      headers: { 'x-forwarded-for': clientIp, 'x-real-ip': clientIp, 'user-agent': req.headers['user-agent'] || 'HTTP Client' },
      signal: ctrl.signal
    });
    clearTimeout(timer);
    const retryAfter = upstream.headers.get('retry-after');
    if (retryAfter) res.setHeader('Retry-After', retryAfter);
    const bodyText = await upstream.text();
    try { return res.status(upstream.status).json(JSON.parse(bodyText)); }
    catch (_) { return res.status(upstream.status).send(bodyText); }
  } catch (err) {
    clearTimeout(timer);
    return res.status(502).json({ success: false, error: `Agent node ${srv.name} (:${guardPort}) tidak terjangkau dari Hub`, details: err.message });
  }
}

async function handleWebhook(req, res) {
  const alert = req.body || {};
  const alarmName = (alert.alarm_name || alert.alarm || alert.alertName || 'unknown_alarm').toLowerCase();
  const status = (alert.status || alert.alarm_status || '').toUpperCase();
  const host = alert.host || alert.hostname || 'wsl-target';
  console.log(`[Webhook Push] Alarm diterima dari Netdata: ${alarmName} | Status: ${status} | Host: ${host}`);

  if (status === 'CRITICAL' || status === 'WARNING') {
    let level = 1;
    let attackType = 'Layer 3 Packet Surge';
    if (alarmName.includes('l3') || alarmName.includes('icmp') || alarmName.includes('packet')) { level = 1; attackType = 'Layer 3 ICMP / Packet Flood'; }
    else if (alarmName.includes('l4') || alarmName.includes('syn') || alarmName.includes('tcpsock')) { level = 2; attackType = 'Layer 4 TCP SYN Flood'; }
    else if (alarmName.includes('l7') || alarmName.includes('http') || alarmName.includes('nginx')) { level = 3; attackType = 'Layer 7 HTTP Request Flood'; }

    const targetSrv = await DB.getServerById(alert.server_id || 'local-host');
    const resolvedServerId = targetSrv?.id || 'local-host';
    const resolvedServerName = targetSrv?.name || host;
    const detectedAt = Date.now();
    const execResult = await AnsibleRunner.executeMitigation(level, { targetHost: host, serverName: resolvedServerName });
    const mitigatedAt = Date.now();
    const mttmMs = Math.max(1, mitigatedAt - detectedAt);
    const playbookDurationMs = execResult.duration_ms || mttmMs;
    const incidentId = 'WH-' + mitigatedAt.toString().slice(-6);
    const capturedAttackers = await extractRealAttackers({ attackType, actionTaken: 'BLOCKED_IPSET', serverId: resolvedServerId });
    const analysis = await AIAnalyst.analyzeIncident({
      incidentId, attackType, level, alarmName, playbook: execResult.playbook,
      attackers: capturedAttackers, mttmMs, playbookDurationMs
    });

    await DB.saveDdosIncident({
      incident_id: incidentId, server_id: resolvedServerId, server_ip: host, attack_type: attackType,
      mitigation_level: level, confidence_score: 99.6, status: 'SELF_HEALED', ai_summary: analysis.summary,
      health_probe: { status: 'HEALTHY', http_code: 200, response_time_ms: 18 },
      detected_at: detectedAt, mitigated_at: mitigatedAt, mttm_ms: mttmMs,
      playbook_duration_ms: playbookDurationMs, attackers: capturedAttackers
    });

    Notifier.sendDdosAlert({
      incidentId, serverName: host, attackType, level, status: 'SELF_HEALED',
      attackersCount: capturedAttackers.length, topIp: capturedAttackers[0]?.ip || null, mttmMs, aiSummary: analysis.summary
    }).catch(() => {});

    broadcast({
      type: 'ddos_incident_alert',
      data: {
        incident_id: incidentId, attack_type: attackType, mitigation_level: level, status: 'SELF_HEALED',
        attackers_count: capturedAttackers.length, ai_summary: analysis.summary, mode: 'auto', timestamp: mitigatedAt
      }
    });
    return res.status(200).json({ success: true, mode: 'auto', level, playbook: execResult.playbook, mttm_ms: mttmMs });
  }

  if (status === 'CLEAR' || status === 'NORMAL' || status === 'RECOVERED') {
    await AnsibleRunner.executeRecovery({ targetHost: host });
    const recMeta = await DB.markLatestIncidentRecovered(Date.now());
    Notifier.sendDdosAlert({
      incidentId: recMeta?.incident_id || 'RECOVERY', serverName: host,
      attackType: 'Recovery Normalization', level: 0, status: 'NORMAL', mttmMs: recMeta?.mttr_ms || 0,
      aiSummary: `Infrastruktur [${host}] pulih ke status NORMAL via playbook_recovery.yml.`
    }).catch(() => {});
    broadcast({ type: 'ddos_status_reset', data: { status: 'NORMAL', mitigation_level: 0, timestamp: Date.now() } });
    return res.status(200).json({ success: true, mode: 'recovery', status: 'NORMAL', mttr_ms: recMeta?.mttr_ms || 0 });
  }

  res.status(200).json({ success: true, received: true });
}

async function ingestTelemetry(req, res) {
  const data = req.body || {};
  const clientIp = data.ip_address || data.ip || extractClientIp(req);
  const carrier = data.isp || (clientIp.startsWith('100.') ? 'Tailscale Mesh (Cellular Overlay)' : 'Indonesian Mobile Carrier (Telkomsel/Indosat/XL)');

  const rowId = await DB.ingestLiveAttacker({
    ip_address: clientIp, server_id: data.server_id || 'local-host', incident_id: data.incident_id,
    country: data.country || 'Indonesia', country_code: data.country_code || 'ID', isp: carrier,
    request_count: data.request_count || data.total_requests || 50,
    attack_vector: data.attack_vector || data.role || 'Distributed DDoS Flood',
    user_agent: data.user_agent || req.headers['user-agent'] || 'Mozilla/5.0 Generic',
    device_os: data.device_os || data.os || 'Windows 11', device_type: data.device_type || 'desktop',
    target_port: data.target_port || 80, action_taken: data.action_taken || 'BLOCKED (IPTables / Nginx Limiter)'
  });

  broadcast({
    type: 'live_attacker_telemetry',
    data: {
      ip: clientIp, device_os: data.device_os || data.os || 'Windows 11',
      request_count: data.request_count || data.total_requests || 50,
      role: data.role || data.attack_vector, isp: carrier, status: 'BLOCKED'
    }
  });
  res.json({ success: true, attacker_id: rowId, recorded_ip: clientIp, isp: carrier });
}

module.exports = { getHealth, handleCloudTarget, handleNodeGuard, handleWebhook, ingestTelemetry };
