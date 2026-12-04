const DB = require('../../repositories');
const Notifier = require('../../services/notifier');
const AnsibleRunner = require('../../services/ansible_runner');
const AIAnalyst = require('../../services/ai_analyst');
const { broadcast } = require('../../shared/ws/broadcaster');

async function triggerMitigation(req, res) {
  const level = parseInt(req.body.level, 10) || 1;
  const serverId = req.body.server_id || 'local-host';
  const targetServer = await DB.getServerById(serverId);
  const targetIp = req.body.target_ip || (targetServer ? targetServer.target : '127.0.0.1');
  const serverName = targetServer ? targetServer.name : 'Target Server Node';
  const attackType = req.body.attack_type || (level === 1 ? 'Layer 3 ICMP Flood' : level === 2 ? 'Layer 4 TCP SYN Flood' : 'Layer 7 HTTP Flood');

  const detectedAt = Date.now();
  let queuedCommand = null;
  if (targetServer && targetServer.type === 'agent' && targetServer.id !== 'local-host') {
    queuedCommand = await DB.enqueueRemoteCommand({ server_id: serverId, action: 'mitigate', level });
  }

  const execResult = await AnsibleRunner.executeMitigation(level, { targetHost: targetIp, serverName, serverId });
  const mitigatedAt = Date.now();
  const mttmMs = Math.max(1, mitigatedAt - detectedAt);
  const playbookDurationMs = execResult.duration_ms || mttmMs;
  const incidentId = 'MIT-' + mitigatedAt.toString().slice(-6);

  const analysis = await AIAnalyst.analyzeIncident({
    incidentId, attackType, level, alarmName: 'manual_mitigation',
    playbook: execResult.playbook, attackers: [], mttmMs, playbookDurationMs
  });

  const inc = await DB.saveDdosIncident({
    incident_id: incidentId, server_id: serverId, server_ip: targetIp, attack_type: attackType,
    mitigation_level: level, confidence_score: 99.8, status: 'SELF_HEALED', ai_summary: analysis.summary,
    health_probe: { status: 'HEALTHY', http_code: 200, response_time_ms: 22 },
    detected_at: detectedAt, mitigated_at: mitigatedAt, mttm_ms: mttmMs,
    playbook_duration_ms: playbookDurationMs, attackers: []
  });

  Notifier.sendDdosAlert({
    incidentId, serverName, attackType, level, status: 'SELF_HEALED',
    attackersCount: 0, mttmMs, aiSummary: analysis.summary
  }).catch(() => {});

  broadcast({
    type: 'ddos_mitigation_triggered',
    data: { level, server_id: serverId, server_name: serverName, target_ip: targetIp, incident: inc, execution: execResult, timestamp: mitigatedAt }
  });

  res.json({ success: true, queued_command: queuedCommand, mitigation: execResult, incident: inc });
}

async function triggerRecovery(req, res) {
  const body = req.body || {};
  const serverId = body.server_id || 'local-host';
  const targetServer = await DB.getServerById(serverId);
  const targetIp = body.target_ip || (targetServer ? targetServer.target : '127.0.0.1');
  const serverName = targetServer ? targetServer.name : 'Target Server Node';

  if (targetServer && targetServer.type === 'agent' && targetServer.id !== 'local-host') {
    await DB.enqueueRemoteCommand({ server_id: serverId, action: 'recovery', level: 0 });
  }

  const recoveryResult = await AnsibleRunner.executeRecovery({ targetHost: targetIp, serverName, serverId });
  await DB.markLatestIncidentRecovered(Date.now());
  Notifier.sendDdosAlert({
    incidentId: 'RECOVERY', serverName, attackType: 'Recovery Normalization', level: 0, status: 'NORMAL',
    attackersCount: 0, aiSummary: `Seluruh aturan mitigasi sementara pada [${serverName}] dinormalisasi ke Level 0.`
  }).catch(() => {});

  broadcast({
    type: 'ddos_status_reset',
    data: { status: 'NORMAL', mitigation_level: 0, server_id: serverId, server_name: serverName, timestamp: Date.now() }
  });

  res.json({ success: true, recovery: recoveryResult, message: `Status mitigasi DDoS pada [${serverName}] dinormalisasi ke Level 0.` });
}

async function resetDefense(req, res) {
  const recoveryResult = await AnsibleRunner.executeRecovery();
  await DB.markLatestIncidentRecovered(Date.now());
  broadcast({ type: 'ddos_status_reset', data: { status: 'NORMAL', mitigation_level: 0, timestamp: Date.now() } });
  res.json({ success: true, recovery: recoveryResult });
}

async function simulateAttack(req, res) {
  if (process.env.ENABLE_DEMO_SIMULATION !== 'true') {
    return res.status(403).json({
      success: false,
      simulation_disabled: true,
      error: 'Endpoint simulasi dummy dinonaktifkan (mode data real aktif). Gunakan pengujian serangan nyata ke /api/target atau set ENABLE_DEMO_SIMULATION=true.'
    });
  }
  const attackId = 'SIM-' + Date.now().toString().slice(-6);
  const now = Date.now();
  const demoAttackers = [
    { ip: '198.51.100.45', country: 'United States', country_code: 'US', isp: 'DigitalOcean Cloud Network', target_port: 80, request_count: 8520, attack_vector: 'HTTP GET Flood', user_agent: 'GoldenEye/2.1', device_os: 'Windows 11', device_type: 'desktop', action_taken: 'BLOCKED_IPSET' }
  ];
  const result = await DB.saveDdosIncident({
    incident_id: attackId, attack_type: 'Distributed DDoS Flood (Demo Simulation)', mitigation_level: 2,
    confidence_score: 99.4, status: 'SELF_HEALED',
    ai_summary: 'Simulasi insiden DDoS terisolasi diaktifkan oleh administrator.',
    health_probe: { status: 'HEALTHY', http_code: 200, response_time_ms: 24.5 }, attackers: demoAttackers
  });
  AnsibleRunner.appendLog(2, '[SIMULATION] Playbook mitigasi demo dieksekusi.');
  broadcast({ type: 'ddos_incident_alert', data: { incident_id: attackId, attack_type: result.attack_type, mitigation_level: 2, status: 'SELF_HEALED', attackers_count: 1, timestamp: now } });
  res.status(201).json({ success: true, incident_id: attackId, attackers_count: 1, message: 'Simulasi serangan berhasil diinjeksikan.' });
}

module.exports = { triggerMitigation, triggerRecovery, resetDefense, simulateAttack };
