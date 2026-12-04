const DB = require('../../repositories');
const { buildEnhancedFleet, generateProvisioningKit } = require('../../services/fleetService');
const { isServerAllowedForUser } = require('../../shared/middleware/authMiddleware');
const { getHubBaseUrl } = require('../../utils/ipExtractor');
const { broadcast } = require('../../shared/ws/broadcaster');
const ProberService = require('../../services/prober');

const isServerless = Boolean(process.env.NETLIFY || process.env.AWS_LAMBDA_FUNCTION_NAME || process.env.DISABLE_AUTO_START === 'true');
const proberInstance = new ProberService(broadcast);

async function checkAllFleet(req, res) {
  const scope = req.adminUser?.company_scope || '*';
  const filterCompany = req.body?.company_name && scope === '*' && req.body.company_name !== 'all' ? req.body.company_name : scope;
  const rawServers = await DB.getServers(filterCompany);

  await Promise.allSettled(rawServers.map(async (srv) => {
    try {
      if (srv.id === 'local-host' && !isServerless) await proberInstance.checkLocalHost(srv);
      else if (srv.type === 'probe') await proberInstance.checkProbeServer(srv);
      else if (srv.type === 'agent' && srv.id !== 'local-host' && srv.status !== 'offline') {
        await DB.enqueueRemoteCommand({ server_id: srv.id, action: 'inspect', level: 0 });
      }
    } catch (_) {}
  }));

  const fleet = await buildEnhancedFleet(filterCompany);
  const total = fleet.length;
  const online = fleet.filter((s) => s.status === 'online').length;
  const degraded = fleet.filter((s) => s.status === 'degraded').length;
  const offline = fleet.filter((s) => s.status === 'offline').length;
  const under_attack = fleet.filter((s) => s.is_under_attack).length;

  let cpuSum = 0, ramSum = 0, rxSum = 0, txSum = 0, metricNodes = 0;
  for (const s of fleet) {
    if (s.latest_metrics && (s.latest_metrics.cpu_percent > 0 || s.latest_metrics.memory_percent > 0 || s.type === 'agent')) {
      cpuSum += Number(s.latest_metrics.cpu_percent || 0);
      ramSum += Number(s.latest_metrics.memory_percent || 0);
      rxSum += Number(s.latest_metrics.net_rx_kb || 0);
      txSum += Number(s.latest_metrics.net_tx_kb || 0);
      metricNodes++;
    }
  }

  res.json({
    success: true,
    checked_at: Date.now(),
    summary: {
      total, online, degraded, offline, under_attack,
      avg_cpu: metricNodes > 0 ? Math.round((cpuSum / metricNodes) * 10) / 10 : 0,
      avg_ram: metricNodes > 0 ? Math.round((ramSum / metricNodes) * 10) / 10 : 0,
      total_net_rx_kb: Math.round(rxSum * 10) / 10,
      total_net_tx_kb: Math.round(txSum * 10) / 10,
      overall_health_score: total > 0 ? Math.round((online / total) * 100) : 100
    },
    servers: fleet
  });
}

async function updateFleetPolicy(req, res) {
  const userScope = req.adminUser?.company_scope || '*';
  const targetCompany = userScope === '*' ? (req.body.company_name || 'all') : userScope;
  const updatedCount = await DB.updateFleetPolicy({
    company_name: targetCompany,
    closed_loop_mode: req.body.closed_loop_mode,
    defense_policy: req.body.defense_policy
  });
  broadcast({ type: 'fleet_policy_updated', company_name: targetCompany, closed_loop_mode: req.body.closed_loop_mode });
  res.json({ success: true, updated_count: updatedCount, company_scope: targetCompany });
}

async function checkServer(req, res) {
  const srv = await DB.getServerById(req.params.id);
  if (!srv) return res.status(404).json({ error: 'Server tidak ditemukan' });
  if (!isServerAllowedForUser(srv, req.adminUser)) return res.status(403).json({ error: 'Akses ditolak: Server bukan milik perusahaan Anda' });

  let remoteCommand = null;
  try {
    if (srv.id === 'local-host' && !isServerless) await proberInstance.checkLocalHost(srv);
    else if (srv.type === 'probe') await proberInstance.checkProbeServer(srv);
    else if (srv.type === 'agent') remoteCommand = await DB.enqueueRemoteCommand({ server_id: srv.id, action: 'inspect', level: 0 });
  } catch (_) {}

  const [fleet, historyRows, ddosIncidents, attackers, allIncidents] = await Promise.all([
    buildEnhancedFleet(), DB.getMetricsHistory(srv.id, 30), DB.getDdosIncidents(10, srv.id),
    DB.getFilteredAttackers({ server_id: srv.id, limit: 15 }), DB.getIncidents(50)
  ]);

  const serverCard = fleet.find((s) => s.id === srv.id) || srv;
  const formattedHistory = historyRows.map((h) => {
    let procs = [];
    try {
      if (typeof h.top_processes === 'string') procs = JSON.parse(h.top_processes);
      else if (Array.isArray(h.top_processes)) procs = h.top_processes;
    } catch (_) {}
    return { ...h, top_processes: procs };
  });

  res.json({
    success: true,
    checked_at: Date.now(),
    remote_command: remoteCommand,
    server: serverCard,
    latest_metrics: serverCard.latest_metrics || null,
    history: formattedHistory,
    ddos_incidents: ddosIncidents,
    attackers,
    availability_incidents: allIncidents.filter((i) => i.server_id === srv.id).slice(0, 10)
  });
}

async function updateServerPolicy(req, res) {
  const srv = await DB.getServerById(req.params.id);
  if (!srv) return res.status(404).json({ error: 'Server tidak ditemukan' });
  if (!isServerAllowedForUser(srv, req.adminUser)) return res.status(403).json({ error: 'Akses ditolak: Server bukan milik perusahaan Anda' });

  const updated = await DB.updateServerPolicy(srv.id, {
    company_name: req.adminUser.company_scope === '*' ? req.body.company_name : undefined,
    environment: req.body.environment,
    closed_loop_mode: req.body.closed_loop_mode,
    defense_policy: req.body.defense_policy
  });
  const parsedPolicy = DB.parseDefensePolicy(updated.defense_policy);
  broadcast({ type: 'server_policy_updated', serverId: srv.id, closed_loop_mode: updated.closed_loop_mode, defense_policy: parsedPolicy });
  res.json({ success: true, server: { ...updated, defense_policy: parsedPolicy } });
}

async function getProvisioning(req, res) {
  const srv = await DB.getServerById(req.params.id);
  if (!srv) return res.status(404).json({ error: 'Server tidak ditemukan' });
  if (!isServerAllowedForUser(srv, req.adminUser)) return res.status(403).json({ error: 'Akses ditolak' });
  res.json(generateProvisioningKit(srv, getHubBaseUrl(req)));
}

module.exports = { checkAllFleet, updateFleetPolicy, checkServer, updateServerPolicy, getProvisioning };
