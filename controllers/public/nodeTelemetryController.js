const DB = require('../../repositories');
const Notifier = require('../../services/notifier');
const AIAnalyst = require('../../services/ai_analyst');
const { enrichAttackerProfiles } = require('../../services/ddosMonitorService');
const { extractClientIp } = require('../../utils/ipExtractor');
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

async function postNodeAlert(req, res) {
  const srv = req.agentServer;
  const body = req.body || {};
  const status = String(body.status || 'SELF_HEALED').toUpperCase();
  const level = parseInt(body.mitigation_level || body.level, 10) || (status === 'NORMAL' ? 0 : 3);
  const attackType = body.attack_type || 'Layer 7 HTTP Request Flood';
  const serverIp = body.server_ip || srv.public_ip || extractClientIp(req);
  const now = Date.now();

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

module.exports = { postMetrics, postNodeAlert, getNodeCommands, ackNodeCommand };
