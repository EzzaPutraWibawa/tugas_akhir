const DB = require('../repositories');
const { generateRandomHex } = require('../utils/cryptoHelper');

async function seedInitialData() {
  const existing = await DB.getServers();
  if (existing.length > 0) return;

  console.log('[Init] Menyiapkan armada server bawaan (Multi-Node Fleet)...');
  await DB.createServer({
    id: 'local-host',
    name: 'Azure VPS ServerPulse (Debian 12)',
    type: 'agent',
    target: 'localhost',
    token: generateRandomHex(16),
    status: 'online',
    tags: 'manager,soc,central',
    netdata_url: 'http://localhost:19999'
  });

  await DB.createServer({
    id: 'node-nginx-wsl',
    name: 'Managed Target Node 1 (Nginx Web Server)',
    type: 'probe',
    target: 'http://localhost:80',
    probe_type: 'http',
    status: 'online',
    tags: 'target,nginx,wsl2,production',
    netdata_url: 'http://localhost:19999'
  });

  await DB.createServer({
    id: 'netdata-vm',
    name: 'Managed Target Node 2 (zaa-virtualbox)',
    type: 'probe',
    target: 'http://192.168.56.104:80',
    probe_type: 'http',
    status: 'online',
    tags: 'target,vm,linux-mint,secondary',
    netdata_url: 'http://192.168.56.104:19999'
  });
}

async function calculateUptime(serverId, prefetchedIncidents = null) {
  const allIncidents = prefetchedIncidents || await DB.getIncidents(100);
  const incidents = allIncidents.filter((i) => i.server_id === serverId && i.event_type === 'offline');
  const thirtyDaysSeconds = 30 * 24 * 3600;
  let totalDowntimeSeconds = 0;

  for (const inc of incidents) {
    if (inc.duration_seconds) totalDowntimeSeconds += inc.duration_seconds;
    else totalDowntimeSeconds += Math.round((Date.now() - inc.started_at) / 1000);
  }

  const uptimePercent = Math.max(0, 100 - (totalDowntimeSeconds / thirtyDaysSeconds) * 100);
  return Math.round(uptimePercent * 100) / 100;
}

async function buildEnhancedFleet(companyScope = '*') {
  const [servers, incidents, latestDdosMap, settings] = await Promise.all([
    DB.getServers(companyScope),
    DB.getIncidents(100),
    DB.getLatestDdosByServer(120000),
    DB.getSettings()
  ]);
  const latestList = await Promise.all(servers.map((s) => DB.getLatestMetrics(s.id)));
  const offlineTimeoutMs = (parseInt(settings.offline_timeout_seconds, 10) || 25) * 1000;
  const now = Date.now();

  return Promise.all(servers.map(async (s, idx) => {
    const latestMetrics = latestList[idx];
    if (latestMetrics && typeof latestMetrics.top_processes === 'string') {
      try { latestMetrics.top_processes = JSON.parse(latestMetrics.top_processes); } catch (_) { latestMetrics.top_processes = []; }
    }
    let osInfo = null;
    try { if (s.os_info) osInfo = JSON.parse(s.os_info); } catch (_) {}

    let effectiveStatus = s.status;
    if (s.type === 'agent' && s.id !== 'local-host') {
      const hbAge = s.last_heartbeat ? (now - Number(s.last_heartbeat)) : Infinity;
      effectiveStatus = hbAge > offlineTimeoutMs ? 'offline' : (hbAge > (offlineTimeoutMs / 2) ? 'degraded' : 'online');
    }

    const srvDdos = latestDdosMap[s.id] || null;
    const isUnderAttack = Boolean(srvDdos && srvDdos.is_under_attack);
    const defenseStatus = isUnderAttack ? (srvDdos.status === 'DETECTED' ? 'UNDER_ATTACK' : srvDdos.status) : 'NORMAL';
    const parsedPolicy = DB.parseDefensePolicy(s.defense_policy);

    return {
      ...s,
      company_name: s.company_name || 'Internal Infrastructure',
      environment: s.environment || 'production',
      public_ip: s.public_ip || '',
      private_ip: s.private_ip || '',
      closed_loop_mode: s.closed_loop_mode || 'AUTO',
      defense_policy: parsedPolicy,
      status: effectiveStatus,
      os_info: osInfo,
      uptime_percent: await calculateUptime(s.id, incidents),
      latest_metrics: latestMetrics || null,
      is_under_attack: isUnderAttack,
      defense_status: defenseStatus,
      defense_level: isUnderAttack ? Number(srvDdos.mitigation_level || 1) : 0,
      latest_ddos: srvDdos
    };
  }));
}

function generateProvisioningKit(srv, hubUrl) {
  const policy = DB.parseDefensePolicy(srv.defense_policy);
  const portsCsv = (policy.protected_ports || [80, 443, 8080]).join(',');
  const token = srv.token || '';
  const fw = policy.firewall_mode || 'sandbox';

  const cloudInitYaml = `#cloud-config
package_update: true
packages:
  - python3
  - curl
runcmd:
  - curl -sSL "${hubUrl}/install.sh?token=${token}&target_port=8080&ports=${portsCsv}&firewall=${fw}&service=1" | bash
`;

  const dockerComposeYaml = `version: "3.8"
services:
  serverpulse-agent:
    image: python:3.11-slim
    container_name: serverpulse-agent-${srv.id}
    network_mode: host
    restart: unless-stopped
    environment:
      - SERVER_URL=${hubUrl}
      - SERVER_TOKEN=${token}
    volumes:
      - /var/log/nginx:/var/log/nginx:ro
    command: >
      sh -c "pip install --no-cache-dir psutil >/dev/null 2>&1 || true &&
      curl -sSL '${hubUrl}/agent/agent.py' -o /tmp/agent.py &&
      python3 /tmp/agent.py --server '${hubUrl}' --token '${token}' --target-port 8080 --ports '${portsCsv}' --firewall-mode '${fw}'"
`;

  const installLinuxSvc = `curl -sSL "${hubUrl}/install.sh?token=${token}&target_port=8080&ports=${portsCsv}&firewall=${fw}&service=1" | sudo bash`;
  return {
    success: true,
    server_id: srv.id,
    company_name: srv.company_name || 'Internal Infrastructure',
    install_linux: `curl -sSL "${hubUrl}/install.sh?token=${token}&target_port=8080&ports=${portsCsv}&firewall=${fw}" | bash`,
    install_linux_service: installLinuxSvc,
    install_windows: `iwr "${hubUrl}/install.ps1?token=${token}&target_port=8080&ports=${portsCsv}&firewall=${fw}" -UseBasicParsing | iex`,
    install_windows_service: `iwr "${hubUrl}/install.ps1?token=${token}&target_port=8080&ports=${portsCsv}&firewall=${fw}&service=1" -UseBasicParsing | iex`,
    ssh_push_template: `ssh root@<IP_CLIENT> '${installLinuxSvc}'`,
    cloud_init_yaml: cloudInitYaml,
    docker_compose_yaml: dockerComposeYaml
  };
}

module.exports = {
  seedInitialData,
  calculateUptime,
  buildEnhancedFleet,
  generateProvisioningKit
};
