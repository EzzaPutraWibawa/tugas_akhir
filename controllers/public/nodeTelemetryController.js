const crypto = require('node:crypto');
const DB = require('../../repositories');
const Notifier = require('../../services/notifier');
const AIAnalyst = require('../../services/ai_analyst');
const { enrichAttackerProfiles } = require('../../services/ddosMonitorService');
const { generateRandomHex } = require('../../utils/cryptoHelper');
const { extractClientIp, getHubBaseUrl } = require('../../utils/ipExtractor');
const { broadcast } = require('../../shared/ws/broadcaster');

async function postMetrics(req, res) {
  const srv = req.agentServer;
  const payload = req.body || {};
  const publicIp = extractClientIp(req);
  const privateIp = String(payload.private_ip || payload.os_info?.private_ip || '').trim();

  const metricsData = {
    server_id: srv.id,
    timestamp: payload.timestamp || Date.now(),
    cpu_percent: payload.cpu_percent || 0,
    memory_percent: payload.memory_percent || 0,
    memory_used_gb: payload.memory_used_gb || 0,
    memory_total_gb: payload.memory_total_gb || 0,
    disk_percent: payload.disk_percent || 0,
    net_rx_kb: payload.net_rx_kb || 0,
    net_tx_kb: payload.net_tx_kb || 0,
    response_time_ms: payload.response_time_ms || 0,
    top_processes: payload.top_processes || []
  };

  await DB.saveMetrics(srv.id, metricsData);

  const prevStatus = srv.status;
  await DB.updateServerStatus(srv.id, 'online', Date.now(), payload.os_info || null, {
    public_ip: publicIp,
    private_ip: privateIp || srv.private_ip || ''
  });
  if (prevStatus !== 'online') {
    broadcast({ type: 'server_status', serverId: srv.id, status: 'online' });
    if (prevStatus === 'offline') {
      await DB.resolveIncident(srv.id, 'offline');
      Notifier.sendAlert({
        serverId: srv.id,
        serverName: srv.name,
        eventType: 'recovered',
        message: 'Agent remote kembali online dan mengirimkan telemetri normal.'
      }).catch(() => {});
    }
  }

  Notifier.checkResourceThresholds({
    serverId: srv.id,
    serverName: srv.name,
    cpuPercent: metricsData.cpu_percent,
    ramPercent: metricsData.memory_percent,
    diskPercent: metricsData.disk_percent
  }).catch(() => {});

  broadcast({
    type: 'metrics_update',
    serverId: srv.id,
    public_ip: publicIp,
    private_ip: privateIp || srv.private_ip || '',
    metrics: metricsData
  });

  res.status(200).json({
    success: true,
    server_id: srv.id,
    company_name: srv.company_name || 'Internal Infrastructure',
    public_ip: publicIp,
    private_ip: privateIp || srv.private_ip || '',
    received: Date.now(),
    policy: {
      closed_loop_mode: srv.closed_loop_mode || 'AUTO',
      ...DB.parseDefensePolicy(srv.defense_policy)
    }
  });
}

async function handleServiceWatchdogAlert(srv, body, now) {
  const svc = String(body.service || 'service').trim();
  const ev = String(body.event || 'SERVICE_AUTO_RESTARTED').toUpperCase();
  const recMs = Math.max(0, Number(body.recovery_ms) || 0);
  const details = String(body.details || `${svc}: ${ev}`);

  if (ev === 'SERVICE_AUTO_RESTARTED') {
    await DB.createIncident({
      server_id: srv.id,
      server_name: srv.name,
      event_type: 'service_auto_restarted',
      details,
      started_at: now - recMs,
      resolved_at: now,
      duration_seconds: Math.max(1, Math.round(recMs / 1000))
    });
    Notifier.sendAlert({ serverId: srv.id, serverName: srv.name, eventType: 'recovered', message: details, level: 'success' }).catch(() => {});
  } else if (ev === 'SERVICE_RECOVERED') {
    await DB.resolveIncident(srv.id, 'service_down');
    Notifier.sendAlert({ serverId: srv.id, serverName: srv.name, eventType: 'recovered', message: details, level: 'success' }).catch(() => {});
  } else {
    await DB.createIncident(srv.id, srv.name, 'service_down', details);
    Notifier.sendAlert({ serverId: srv.id, serverName: srv.name, eventType: 'offline', message: details, level: 'danger' }).catch(() => {});
  }

  broadcast({
    type: 'service_watchdog_event',
    data: { server_id: srv.id, server_name: srv.name, service: svc, event: ev, recovery_ms: recMs, details, timestamp: now }
  });
  return { success: true, server_id: srv.id, category: 'service_watchdog', event: ev, recovery_ms: recMs };
}

async function postNodeAlert(req, res) {
  const srv = req.agentServer;
  const body = req.body || {};
  const now = Date.now();
  if (body.category === 'service_watchdog') {
    const wdRes = await handleServiceWatchdogAlert(srv, body, now);
    const code = (wdRes.event === 'SERVICE_DOWN' || wdRes.event === 'SERVICE_RECOVERY_FAILED') ? 201 : 200;
    return res.status(code).json(wdRes);
  }
  const status = String(body.status || 'SELF_HEALED').toUpperCase();
  const level = parseInt(body.mitigation_level || body.level, 10) || (status === 'NORMAL' ? 0 : 3);
  const attackType = body.attack_type || 'Layer 7 HTTP Request Flood';
  const serverIp = body.server_ip || srv.public_ip || extractClientIp(req);

  if (status === 'NORMAL' || status === 'RECOVERED' || level === 0) {
    const recMeta = await DB.markLatestIncidentRecovered(now, srv.id);
    Notifier.sendDdosAlert({
      incidentId: recMeta?.incident_id || 'RECOVERY', serverName: srv.name,
      attackType: 'Recovery Normalization', level: 0, status: 'NORMAL', mttmMs: recMeta?.mttr_ms || 0,
      aiSummary: `Node [${srv.name}] melaporkan kondisi kembali normal.`
    }).catch(() => {});
    broadcast({
      type: 'ddos_status_reset',
      data: { status: 'NORMAL', mitigation_level: 0, server_id: srv.id, server_name: srv.name, timestamp: now }
    });
    return res.status(200).json({ success: true, server_id: srv.id, status: 'NORMAL', mttr_ms: recMeta?.mttr_ms || 0 });
  }

  const incidentId = body.incident_id || ('NODE-' + now.toString().slice(-6));
  const rawAttackers = Array.isArray(body.attackers) ? body.attackers : [];
  const enrichedAttackers = enrichAttackerProfiles(
    rawAttackers, attackType, srv.id,
    status === 'DETECTED' ? 'PENDING_MITIGATION' : 'BLOCKED_LOCAL_GUARD'
  );
  const mttmMs = Number(body.mttm_ms) || 0;
  const playbookDurationMs = Number(body.playbook_duration_ms) || mttmMs;

  const analysis = await AIAnalyst.analyzeIncident({
    incidentId, attackType, level, alarmName: body.alarm_name || 'remote_node_guard',
    playbook: body.playbook || 'local_agent_guard', attackers: enrichedAttackers, mttmMs, playbookDurationMs
  });

  const saved = await DB.saveDdosIncident({
    incident_id: incidentId, server_id: srv.id, server_ip: serverIp, attack_type: attackType,
    mitigation_level: level, confidence_score: Number(body.confidence_score) || 99.4, status,
    ai_summary: analysis.summary, health_probe: body.health_probe || { status: 'HEALTHY', http_code: 200 },
    detected_at: body.detected_at || now, mitigated_at: status === 'SELF_HEALED' ? now : null,
    mttm_ms: mttmMs, playbook_duration_ms: playbookDurationMs, attackers: enrichedAttackers
  });

  Notifier.sendDdosAlert({
    incidentId, serverName: srv.name, attackType, level, status,
    attackersCount: enrichedAttackers.length, topIp: enrichedAttackers[0]?.ip || enrichedAttackers[0]?.ip_address || null,
    mttmMs, aiSummary: analysis.summary
  }).catch(() => {});

  broadcast({
    type: 'ddos_incident_alert',
    data: {
      incident_id: incidentId, server_id: srv.id, server_name: srv.name, attack_type: attackType,
      mitigation_level: level, status, attackers_count: enrichedAttackers.length,
      ai_summary: analysis.summary, mode: 'auto', timestamp: now
    }
  });

  res.status(201).json({ success: true, server_id: srv.id, incident: saved });
}

async function getNodeCommands(req, res) {
  const commands = await DB.getPendingRemoteCommands(req.agentServer.id);
  res.json({ success: true, commands });
}

async function ackNodeCommand(req, res) {
  const { status = 'COMPLETED', result = {} } = req.body || {};
  await DB.ackRemoteCommand(req.params.id, req.agentServer.id, status, result);
  res.json({ success: true });
}

function timingSafeMatch(provided, expected) {
  const a = Buffer.from(String(provided || ''), 'utf8');
  const b = Buffer.from(String(expected || ''), 'utf8');
  return a.length > 0 && a.length === b.length && crypto.timingSafeEqual(a, b);
}

async function enrollNode(req, res) {
  const body = req.body || {};
  const settings = await DB.getSettings();
  const expectedKey = (process.env.ENROLLMENT_KEY || settings.enrollment_key || '').trim();
  if (!expectedKey || !timingSafeMatch(body.enroll_key, expectedKey)) {
    return res.status(403).json({ success: false, error: 'Enrollment key tidak valid atau sudah kadaluarsa.' });
  }

  const nodeName = String(body.name || body.hostname || `Client-Node-${generateRandomHex(2)}`).trim().slice(0, 80);
  const companyName = String(body.company_name || body.company || 'Internal Infrastructure').trim().slice(0, 80) || 'Internal Infrastructure';
  const environment = String(body.environment || 'production').trim().slice(0, 40) || 'production';
  const privateIp = String(body.private_ip || '').trim();
  const publicIp = extractClientIp(req);
  const policy = DB.parseDefensePolicy({
    firewall_mode: body.firewall_mode || 'sandbox',
    protected_ports: body.protected_ports || [80, 443, 8080],
    rate_limit_per_10s: body.rate_limit_per_10s || 20
  });

  const existingList = await DB.getServers(companyName);
  const match = existingList.find((s) => s.type === 'agent' && s.name.toLowerCase() === nodeName.toLowerCase());
  if (match && match.token) {
    await DB.updateServerStatus(match.id, 'online', Date.now(), null, { public_ip: publicIp, private_ip: privateIp || match.private_ip });
    return res.status(200).json({
      success: true, re_enrolled: true, server_id: match.id, name: match.name,
      company_name: match.company_name, token: match.token, hub_url: getHubBaseUrl(req)
    });
  }

  const id = 'srv-' + generateRandomHex(4);
  const token = generateRandomHex(16);
  const created = await DB.createServer({
    id, name: nodeName, type: 'agent', target: publicIp, token, status: 'online',
    last_heartbeat: Date.now(), company_name: companyName, environment,
    public_ip: publicIp, private_ip: privateIp, closed_loop_mode: 'AUTO', defense_policy: policy
  });

  broadcast({ type: 'server_added', server: { ...created, defense_policy: policy } });
  res.status(201).json({
    success: true, server_id: created.id, name: created.name,
    company_name: created.company_name, environment: created.environment,
    token: created.token, hub_url: getHubBaseUrl(req)
  });
}

module.exports = { postMetrics, postNodeAlert, getNodeCommands, ackNodeCommand, enrollNode };
