const DB = require('../../repositories');
const AnsibleRunner = require('../../services/ansible_runner');
const { enrichAttackerProfiles } = require('../../services/ddosMonitorService');
const { resolveCompanyScope } = require('../../shared/middleware/authMiddleware');
const { broadcast } = require('../../shared/ws/broadcaster');
const { buildIncidentsCsv, buildAttackersCsv } = require('../../utils/csvExporter');

async function createIncident(req, res) {
  const { incident_id, server_id, server_ip, attack_type, mitigation_level, confidence_score, status, ai_summary, health_probe, attackers } = req.body;
  if (!attack_type) return res.status(400).json({ error: 'attack_type wajib diisi' });

  const targetServerId = server_id || 'local-host';
  const srv = await DB.getServerById(targetServerId);
  const targetServerIp = server_ip || (srv ? srv.target : '127.0.0.1');
  const enrichedAttackers = enrichAttackerProfiles(attackers, attack_type, targetServerId);

  const result = await DB.saveDdosIncident({
    incident_id, server_id: targetServerId, server_ip: targetServerIp, attack_type,
    mitigation_level, confidence_score, status, ai_summary, health_probe, attackers: enrichedAttackers
  });

  broadcast({
    type: 'ddos_incident_alert',
    data: {
      incident_id: result.incident_id, server_id: targetServerId, server_ip: targetServerIp,
      attack_type, mitigation_level: result.mitigation_level, status: result.status,
      attackers_count: result.attackers_count, ai_summary, timestamp: Date.now()
    }
  });

  console.log(`[DDoS Shield] Insiden baru tercatat di [${targetServerId}]: ${result.incident_id} | Level ${result.mitigation_level}`);
  res.status(201).json({ success: true, incident: result });
}

async function resolveAllowedServerIds(req) {
  const scope = await resolveCompanyScope(req);
  if (scope === '*') return null;
  const scopedSrvs = await DB.getServers(scope);
  return scopedSrvs.map((s) => s.id);
}

async function listIncidents(req, res) {
  const limit = parseInt(req.query.limit, 10) || 20;
  const serverId = req.query.server_id || null;
  const allowedIds = await resolveAllowedServerIds(req);
  if (allowedIds && serverId && serverId !== 'all' && !allowedIds.includes(serverId)) return res.json([]);
  res.json(await DB.getDdosIncidents(limit, serverId, allowedIds));
}

async function listAttackers(req, res) {
  const { os, level, search, limit, server_id } = req.query;
  const allowedIds = await resolveAllowedServerIds(req);
  if (allowedIds && server_id && server_id !== 'all' && !allowedIds.includes(server_id)) return res.json([]);
  const attackers = await DB.getFilteredAttackers({
    server_id: server_id || 'all', allowed_server_ids: allowedIds,
    os: os || 'all', level: level || 'all', search: search || '', limit: parseInt(limit, 10) || 100
  });
  res.json(attackers);
}

async function getDeviceStats(req, res) {
  const allowedIds = await resolveAllowedServerIds(req);
  res.json(await DB.getDeviceStats(allowedIds));
}

async function getHourlyStats(req, res) {
  const allowedIds = await resolveAllowedServerIds(req);
  res.json(await DB.getHourlyDistribution(allowedIds));
}

async function getSummaryStats(req, res) {
  const allowedIds = await resolveAllowedServerIds(req);
  res.json(await DB.getDdosSummaryStats(allowedIds));
}

async function getEvaluationSummary(req, res) {
  const allowedIds = await resolveAllowedServerIds(req);
  res.json(await DB.getEvaluationSummary(allowedIds));
}

function getLogs(req, res) { res.json(AnsibleRunner.getRecentLogs()); }

async function setMode(req, res) {
  const { mode } = req.body;
  const newMode = mode === 'manual' ? 'manual' : 'auto';
  await DB.setSetting('closed_loop_mode', newMode);
  broadcast({ type: 'closed_loop_mode_changed', mode: newMode });
  res.json({ success: true, mode: newMode, message: `Mode Closed-Loop diatur ke: ${newMode.toUpperCase()}` });
}

async function exportData(req, res) {
  const format = req.query.format || 'csv';
  const dataset = req.query.dataset || 'attackers';
  const allowedIds = await resolveAllowedServerIds(req);

  if (dataset === 'incidents') {
    const incData = await DB.getIncidentsForExport(allowedIds);
    if (format === 'json') {
      res.setHeader('Content-Type', 'application/json');
      res.setHeader('Content-Disposition', 'attachment; filename="evaluasi_insiden_mttm_mttr.json"');
      return res.send(JSON.stringify(incData, null, 2));
    }
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="evaluasi_insiden_mttm_mttr.csv"');
    return res.send(buildIncidentsCsv(incData));
  }

  const data = await DB.getAllAttackersForExport(allowedIds);
  if (format === 'json') {
    res.setHeader('Content-Type', 'application/json');
    res.setHeader('Content-Disposition', 'attachment; filename="forensik_penyerang_ddos.json"');
    return res.send(JSON.stringify(data, null, 2));
  }
  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader('Content-Disposition', 'attachment; filename="forensik_penyerang_ddos.csv"');
  res.send(buildAttackersCsv(data));
}

module.exports = {
  createIncident, listIncidents, listAttackers, getDeviceStats, getHourlyStats,
  getSummaryStats, getEvaluationSummary, getLogs, setMode, exportData
};
