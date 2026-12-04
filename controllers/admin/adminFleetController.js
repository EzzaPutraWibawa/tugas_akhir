const DB = require('../../repositories');
const { buildEnhancedFleet, calculateUptime } = require('../../services/fleetService');
const { resolveCompanyScope } = require('../../shared/middleware/authMiddleware');
const { generateRandomHex } = require('../../utils/cryptoHelper');
const { getHubBaseUrl } = require('../../utils/ipExtractor');
const { broadcast } = require('../../shared/ws/broadcaster');

async function getStatsOverview(req, res) {
  const servers = await DB.getServers();
  const total = servers.length;
  const online = servers.filter((s) => s.status === 'online').length;
  const degraded = servers.filter((s) => s.status === 'degraded').length;
  const offline = servers.filter((s) => s.status === 'offline').length;

  let totalCpu = 0;
  let totalRam = 0;
  let metricsCount = 0;

  const latestList = await Promise.all(servers.map((s) => DB.getLatestMetrics(s.id)));
  for (const latest of latestList) {
    if (latest && latest.cpu_percent) {
      totalCpu += latest.cpu_percent;
      totalRam += latest.memory_percent;
      metricsCount++;
    }
  }

  res.json({
    total,
    online,
    degraded,
    offline,
    avgCpu: metricsCount > 0 ? Math.round((totalCpu / metricsCount) * 10) / 10 : 0,
    avgRam: metricsCount > 0 ? Math.round((totalRam / metricsCount) * 10) / 10 : 0,
    timestamp: Date.now()
  });
}

async function listServers(req, res) {
  const scope = await resolveCompanyScope(req);
  res.json(await buildEnhancedFleet(scope));
}

async function createServer(req, res) {
  const { name, type, target, probe_type, tags, netdata_url, company_name, environment, closed_loop_mode, defense_policy } = req.body;
  if (!name || !type) return res.status(400).json({ error: 'Name dan Type wajib diisi' });

  const userScope = req.adminUser?.company_scope || '*';
  const assignedCompany = userScope !== '*' ? userScope : (company_name || 'Internal Infrastructure').trim();
  const parsedPolicy = DB.parseDefensePolicy(defense_policy || {});
  const portsCsv = parsedPolicy.protected_ports.join(',');

  const id = 'srv-' + generateRandomHex(4);
  const token = type === 'agent' ? generateRandomHex(16) : null;

  const newServer = await DB.createServer({
    id,
    name: name.trim(),
    type,
    target: (target || '').trim(),
    probe_type: probe_type || 'http',
    token,
    status: 'offline',
    tags: (tags || '').trim(),
    netdata_url: (netdata_url || 'http://localhost:19999').trim(),
    company_name: assignedCompany,
    environment: (environment || 'production').trim(),
    closed_loop_mode: (closed_loop_mode || 'AUTO').toUpperCase(),
    defense_policy: parsedPolicy
  });

  const hubUrl = getHubBaseUrl(req);
  const installLinux = token ? `curl -sSL "${hubUrl}/install.sh?token=${token}&target_port=8080&ports=${portsCsv}&firewall=${parsedPolicy.firewall_mode}" | bash` : '';
  const installLinuxService = token ? `curl -sSL "${hubUrl}/install.sh?token=${token}&target_port=8080&ports=${portsCsv}&firewall=${parsedPolicy.firewall_mode}&service=1" | sudo bash` : '';
  const installWindows = token ? `iwr "${hubUrl}/install.ps1?token=${token}&target_port=8080&ports=${portsCsv}&firewall=${parsedPolicy.firewall_mode}" -UseBasicParsing | iex` : '';

  broadcast({ type: 'server_added', server: { ...newServer, defense_policy: parsedPolicy } });
  res.status(201).json({
    ...newServer,
    defense_policy: parsedPolicy,
    install_command_linux: installLinux,
    install_command_linux_service: installLinuxService,
    install_command_windows: installWindows
  });
}

async function getServerDetail(req, res) {
  const serverItem = await DB.getServerById(req.params.id);
  if (!serverItem) return res.status(404).json({ error: 'Server tidak ditemukan' });

  const [latestMetrics, uptime] = await Promise.all([DB.getLatestMetrics(serverItem.id), calculateUptime(serverItem.id)]);
  let osInfo = null;
  try { if (serverItem.os_info) osInfo = JSON.parse(serverItem.os_info); } catch (_) {}

  res.json({ ...serverItem, os_info: osInfo, uptime_percent: uptime, latest_metrics: latestMetrics || null });
}

async function getServerHistory(req, res) {
  const limit = parseInt(req.query.limit, 10) || 40;
  const history = await DB.getMetricsHistory(req.params.id, limit);
  const formatted = history.map((h) => {
    let procs = [];
    try { if (h.top_processes) procs = JSON.parse(h.top_processes); } catch (_) {}
    return { ...h, top_processes: procs };
  });
  res.json(formatted);
}

async function deleteServer(req, res) {
  const { id } = req.params;
  const existing = await DB.getServerById(id);
  if (!existing) return res.status(404).json({ error: 'Server tidak ditemukan' });

  await DB.deleteServer(id);
  broadcast({ type: 'server_deleted', serverId: id });
  res.json({ message: 'Server berhasil dihapus', id });
}

module.exports = { getStatsOverview, listServers, createServer, getServerDetail, getServerHistory, deleteServer };
