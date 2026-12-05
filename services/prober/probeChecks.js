const fs = require('node:fs');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const DB = require('../../repositories');
const Notifier = require('../notifier');
const Netdata = require('../netdata');

function testTcpConnection(host, port, timeoutMs) {
  return new Promise((resolve) => {
    const startTime = Date.now();
    const socket = new net.Socket();
    socket.setTimeout(timeoutMs);

    socket.connect(port, host, () => {
      const time = Date.now() - startTime;
      socket.destroy();
      resolve({ success: true, time });
    });

    socket.on('error', () => {
      socket.destroy();
      resolve({ success: false, time: Date.now() - startTime });
    });

    socket.on('timeout', () => {
      socket.destroy();
      resolve({ success: false, time: timeoutMs });
    });
  });
}

async function checkLocalHost(server, cpuPercent, broadcast) {
  const totalMemBytes = os.totalmem();
  const usedMemBytes = totalMemBytes - os.freemem();
  const totalMemGb = Math.round((totalMemBytes / (1024 ** 3)) * 10) / 10;
  const usedMemGb = Math.round((usedMemBytes / (1024 ** 3)) * 10) / 10;
  const memPercent = Math.round((usedMemBytes / totalMemBytes) * 1000) / 10;

  const osInfo = {
    platform: os.platform(),
    release: os.release(),
    arch: os.arch(),
    hostname: os.hostname(),
    uptimeSeconds: os.uptime(),
    cpus: os.cpus().length,
    cpuModel: os.cpus()[0]?.model || 'Generic CPU'
  };

  if (server.status !== 'online') {
    await DB.updateServerStatus(server.id, 'online', Date.now(), osInfo);
    await DB.resolveIncident(server.id, 'offline');
    broadcast({ type: 'server_status', serverId: server.id, status: 'online' });
  } else {
    await DB.updateServerStatus(server.id, 'online', Date.now(), osInfo);
  }

  let diskPercent = 0;
  try {
    const rootPath = path.parse(process.cwd()).root || '/';
    const stat = fs.statfsSync(rootPath);
    const totalDisk = stat.blocks * stat.bsize;
    const freeDisk = stat.bfree * stat.bsize;
    if (totalDisk > 0) diskPercent = Math.round(((totalDisk - freeDisk) / totalDisk) * 1000) / 10;
  } catch (_) {}

  let netRxKb = 0;
  let netTxKb = 0;
  try {
    const netRes = await Netdata.fetchWithTimeout('/api/v1/data?chart=system.net&after=-5&points=1', 800, server.id);
    if (netRes && netRes.labels && netRes.data?.[0]) {
      const valMap = {};
      netRes.labels.forEach((l, i) => { valMap[l] = netRes.data[0][i] || 0; });
      netRxKb = Math.abs(Math.round((valMap.InOctets || valMap.received || 0) * 10) / 10);
      netTxKb = Math.abs(Math.round((valMap.OutOctets || valMap.sent || 0) * 10) / 10);
    }
  } catch (_) {}

  const rssMemPercent = totalMemBytes > 0 ? Math.round((process.memoryUsage().rss / totalMemBytes) * 1000) / 10 : 0;
  const metricsPayload = {
    server_id: server.id,
    timestamp: Date.now(),
    cpu_percent: cpuPercent,
    memory_percent: memPercent,
    memory_used_gb: usedMemGb,
    memory_total_gb: totalMemGb,
    disk_percent: diskPercent,
    net_rx_kb: netRxKb,
    net_tx_kb: netTxKb,
    response_time_ms: 1,
    top_processes: [{ name: 'node (ServerPulse)', pid: process.pid, cpu_percent: cpuPercent, memory_percent: rssMemPercent }]
  };

  await DB.saveMetrics(metricsPayload);
  broadcast({ type: 'metrics_update', serverId: server.id, metrics: metricsPayload });
  Notifier.checkResourceThresholds({
    serverId: server.id,
    serverName: server.name,
    cpuPercent,
    ramPercent: memPercent,
    diskPercent
  }).catch(() => {});
}

async function checkProbeServer(server, broadcast) {
  const startTime = Date.now();
  let isSuccess = false;
  let responseTimeMs = 0;
  let details = '';

  if (server.probe_type === 'http' || server.probe_type === 'https') {
    let targetUrl = server.target;
    if (!targetUrl.startsWith('http://') && !targetUrl.startsWith('https://')) targetUrl = 'https://' + targetUrl;
    try {
      const res = await fetch(targetUrl, {
        method: 'GET',
        signal: AbortSignal.timeout(6000),
        headers: { 'User-Agent': 'ServerPulse-Monitor/1.0' }
      });
      responseTimeMs = Date.now() - startTime;
      isSuccess = res.status >= 200 && res.status < 400;
      details = `HTTP Status: ${res.status} (${responseTimeMs}ms)`;
    } catch (err) {
      responseTimeMs = Date.now() - startTime;
      details = `Connection failed: ${err.message}`;
    }
  } else if (server.probe_type === 'tcp') {
    try {
      const [host, portStr] = server.target.split(':');
      const res = await testTcpConnection(host, parseInt(portStr, 10) || 80, 4000);
      responseTimeMs = res.time;
      isSuccess = res.success;
      details = isSuccess ? `TCP ${host}:${parseInt(portStr, 10) || 80} open (${responseTimeMs}ms)` : `TCP ${host}:${parseInt(portStr, 10) || 80} unreachable`;
    } catch (err) {
      details = `TCP error: ${err.message}`;
    }
  }

  const newStatus = isSuccess ? 'online' : 'offline';
  const oldStatus = server.status;
  await DB.updateServerStatus(server.id, newStatus, Date.now());

  if (newStatus !== oldStatus) {
    broadcast({ type: 'server_status', serverId: server.id, status: newStatus });
    if (newStatus === 'offline') {
      await DB.createIncident(server.id, server.name, 'offline', details);
      Notifier.sendAlert({ serverId: server.id, serverName: server.name, eventType: 'offline', message: details, level: 'danger' });
    } else if (newStatus === 'online' && oldStatus === 'offline') {
      await DB.resolveIncident(server.id, 'offline');
      Notifier.sendAlert({ serverId: server.id, serverName: server.name, eventType: 'recovered', message: `Layanan pulih kembali normal. Respon: ${responseTimeMs}ms`, level: 'success' });
    }
  }

  const metricsPayload = {
    server_id: server.id,
    timestamp: Date.now(),
    cpu_percent: 0,
    memory_percent: 0,
    memory_used_gb: 0,
    memory_total_gb: 0,
    disk_percent: 0,
    net_rx_kb: 0,
    net_tx_kb: 0,
    response_time_ms: isSuccess ? responseTimeMs : 0,
    top_processes: []
  };
  await DB.saveMetrics(metricsPayload);
  broadcast({ type: 'metrics_update', serverId: server.id, metrics: metricsPayload });
}

async function checkAgentServer(server, offlineTimeout, now, broadcast) {
  const lastHeartbeat = server.last_heartbeat || 0;
  const timeSinceHeartbeat = now - lastHeartbeat;
  const oldStatus = server.status;

  let newStatus = oldStatus;
  if (timeSinceHeartbeat > offlineTimeout) newStatus = 'offline';
  else if (timeSinceHeartbeat > (offlineTimeout / 2)) newStatus = 'degraded';
  else if (lastHeartbeat > 0) newStatus = 'online';

  if (newStatus !== oldStatus) {
    await DB.updateServerStatus(server.id, newStatus, lastHeartbeat);
    broadcast({ type: 'server_status', serverId: server.id, status: newStatus });
    if (newStatus === 'offline' && oldStatus !== 'offline') {
      const details = `Tidak ada sinyal heartbeat selama ${Math.round(timeSinceHeartbeat / 1000)} detik`;
      await DB.createIncident(server.id, server.name, 'offline', details);
      Notifier.sendAlert({ serverId: server.id, serverName: server.name, eventType: 'offline', message: details, level: 'danger' });
    } else if (newStatus === 'online' && oldStatus === 'offline') {
      await DB.resolveIncident(server.id, 'offline');
      Notifier.sendAlert({ serverId: server.id, serverName: server.name, eventType: 'recovered', message: 'Agent terhubung kembali dan mengirimkan telemetri normal.', level: 'success' });
    }
  }
}

module.exports = {
  checkLocalHost,
  checkProbeServer,
  checkAgentServer,
  testTcpConnection
};
