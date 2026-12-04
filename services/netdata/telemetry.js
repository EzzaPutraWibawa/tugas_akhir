const DB = require('../../repositories');
const { REMOTE_METRIC_STALE_MS } = require('./client');

function buildOfflineHostInfo(defaultHostLabel) {
  return {
    online: false,
    remote_agent: false,
    simulated_fallback: false,
    hostname: `${defaultHostLabel} (Offline)`,
    os_name: 'Agent / Netdata Unreachable',
    os_version: '-',
    kernel: 'Unavailable',
    cores_total: 0,
    ram_total_gb: 0,
    disk_space_gb: 0,
    version: 'Offline'
  };
}

function buildOfflineTelemetry() {
  return {
    online: false,
    remote_agent: false,
    simulated_fallback: false,
    timestamp: Date.now(),
    cpu: { total: 0, user: 0, system: 0, softirq: 0 },
    ram: { percent: 0, used_gb: 0, total_gb: 0, free_gb: 0 },
    net: { rx_kbps: 0, tx_kbps: 0 },
    active_alarms: []
  };
}

function pickLatestValidRow(payload) {
  if (!payload || !Array.isArray(payload.labels) || !Array.isArray(payload.data)) {
    return null;
  }
  return payload.data.find(
    (row) => Array.isArray(row) && row.length > 1 && row.slice(1).some((v) => v !== null && v !== undefined && Number.isFinite(Number(v)))
  ) || null;
}

function buildValueMap(labels, row) {
  const valMap = {};
  labels.forEach((l, i) => {
    const num = Number(row[i]);
    valMap[l] = Number.isFinite(num) ? num : 0;
  });
  return valMap;
}

function mapNetdataMetrics(cpuData, ramData, netData, alarmsData, fallbackTelemetry = null) {
  const cpuPayload = cpuData?.status === 'fulfilled' ? cpuData.value : null;
  const cpuRow = pickLatestValidRow(cpuPayload);
  let cpu = fallbackTelemetry?.cpu || { total: 0, user: 0, system: 0, softirq: 0 };
  if (cpuRow) {
    const valMap = buildValueMap(cpuPayload.labels, cpuRow);
    const user = Math.round((valMap.user || 0) * 10) / 10;
    const system = Math.round((valMap.system || 0) * 10) / 10;
    const softirq = Math.round((valMap.softirq || 0) * 10) / 10;
    cpu = { total: Math.min(100, Math.round((user + system + softirq) * 10) / 10), user, system, softirq };
  }

  const ramPayload = ramData?.status === 'fulfilled' ? ramData.value : null;
  const ramRow = pickLatestValidRow(ramPayload);
  let ram = fallbackTelemetry?.ram || { percent: 0, used_gb: 0, total_gb: 0, free_gb: 0 };
  if (ramRow) {
    const valMap = buildValueMap(ramPayload.labels, ramRow);
    const usedMb = valMap.used || 0;
    const freeMb = valMap.free || 0;
    const cachedMb = valMap.cached || 0;
    const buffersMb = valMap.buffers || 0;
    const totalMb = usedMb + freeMb + cachedMb + buffersMb;
    if (totalMb > 0) {
      ram = {
        percent: Math.min(100, Math.round(((usedMb + cachedMb) / totalMb) * 1000) / 10),
        used_gb: Math.round(((usedMb + cachedMb) / 1024) * 10) / 10,
        total_gb: Math.round((totalMb / 1024) * 10) / 10,
        free_gb: Math.round((freeMb / 1024) * 10) / 10
      };
    }
  }

  const netPayload = netData?.status === 'fulfilled' ? netData.value : null;
  const netRow = pickLatestValidRow(netPayload);
  let net = fallbackTelemetry?.net || { rx_kbps: 0, tx_kbps: 0 };
  if (netRow) {
    const valMap = buildValueMap(netPayload.labels, netRow);
    net = {
      rx_kbps: Math.abs(Math.round((valMap.InOctets || valMap.received || 0) * 10) / 10),
      tx_kbps: Math.abs(Math.round((valMap.OutOctets || valMap.sent || 0) * 10) / 10)
    };
  }

  const activeAlarms = [];
  if (alarmsData.status === 'fulfilled' && alarmsData.value.alarms) {
    for (const [alarmKey, a] of Object.entries(alarmsData.value.alarms)) {
      activeAlarms.push({
        id: alarmKey,
        name: a.name,
        status: a.status,
        info: a.info,
        value: a.value_string || a.value,
        units: a.units,
        last_status_change: a.last_status_change
      });
    }
  }

  return {
    online: true,
    remote_agent: false,
    simulated_fallback: false,
    timestamp: Date.now(),
    cpu,
    ram,
    net,
    active_alarms: activeAlarms
  };
}

function classifyAlarm(key, alarm) {
  const name = (alarm.name || key).toLowerCase();
  const keyLower = (key || '').toLowerCase();
  if (name.includes('disk') || name.includes('clock') || name.includes('timex') || name.includes('swap') || name.includes('entropy')) {
    return null;
  }

  let level = 0;
  let type = '';
  if (name.includes('l7') || name.includes('http') || name.includes('nginx') || (name.includes('cpu') && (name.includes('flood') || alarm.status === 'CRITICAL'))) {
    level = 3;
    type = 'Layer 7 HTTP Request Flood';
  } else if (name.includes('l4') || name.includes('syn') || name.includes('accept_queue') || name.includes('syn_queue') || name.includes('tcp_conn') || name.includes('tcpsock') || keyLower.includes('ip.tcp') || keyLower.includes('tcp_listen')) {
    level = 2;
    type = 'Layer 4 TCP SYN / Connection Flood';
  } else if (name.includes('l3') || name.includes('icmp') || keyLower.includes('ipv4.icmp') || (name.includes('packet') && !name.includes('drop'))) {
    level = 1;
    type = 'Layer 3 ICMP / Inbound Packet Flood';
  }

  if (level <= 0) return null;
  return {
    key,
    name: alarm.name || key,
    level,
    type,
    status: alarm.status,
    info: alarm.info,
    value: alarm.value_string || alarm.value
  };
}

async function readRemoteAgentHostInfo(client, serverId) {
  const remoteSrv = await client.resolveRemoteTelemetryServer(serverId);
  if (!remoteSrv) return null;
  const latest = await DB.getLatestMetrics(remoteSrv.id);
  if (!latest || (Date.now() - Number(latest.timestamp)) > REMOTE_METRIC_STALE_MS) return null;

  let osInfo = {};
  try { if (remoteSrv.os_info) osInfo = JSON.parse(remoteSrv.os_info); } catch (_) {}
  return {
    online: true,
    remote_agent: true,
    simulated_fallback: false,
    hostname: remoteSrv.name || osInfo.hostname || remoteSrv.id,
    os_name: osInfo.platform || 'Remote Server Agent',
    os_version: osInfo.release || '-',
    kernel: osInfo.arch || 'x86_64',
    cores_total: parseInt(osInfo.cpus, 10) || 0,
    ram_total_gb: Number(latest.memory_total_gb || 0),
    disk_space_gb: 0,
    version: 'ServerPulse Remote Agent'
  };
}

async function readRemoteAgentTelemetry(client, serverId) {
  const remoteSrv = await client.resolveRemoteTelemetryServer(serverId);
  if (!remoteSrv) return null;
  const [latest, ddosMap] = await Promise.all([
    DB.getLatestMetrics(remoteSrv.id),
    DB.getLatestDdosByServer(120000)
  ]);
  if (!latest || (Date.now() - Number(latest.timestamp)) > REMOTE_METRIC_STALE_MS) return null;

  const usedGb = Number(latest.memory_used_gb || 0);
  const totalGb = Number(latest.memory_total_gb || 0);
  const freeGb = Math.max(0, Math.round((totalGb - usedGb) * 10) / 10);
  const srvDdos = ddosMap[remoteSrv.id];
  const activeAlarms = srvDdos && srvDdos.is_under_attack
    ? [{
        id: srvDdos.incident_id,
        name: srvDdos.attack_type,
        status: 'CRITICAL',
        info: srvDdos.ai_summary || 'Active DDoS anomaly reported by remote node',
        value: `Level ${srvDdos.mitigation_level}`
      }]
    : [];

  return {
    online: true,
    remote_agent: true,
    simulated_fallback: false,
    timestamp: Number(latest.timestamp),
    cpu: { total: Number(latest.cpu_percent || 0), user: Number(latest.cpu_percent || 0), system: 0, softirq: 0 },
    ram: { percent: Number(latest.memory_percent || 0), used_gb: usedGb, total_gb: totalGb, free_gb: freeGb },
    net: { rx_kbps: Number(latest.net_rx_kb || 0), tx_kbps: Number(latest.net_tx_kb || 0) },
    active_alarms: activeAlarms
  };
}

module.exports = {
  buildOfflineHostInfo,
  buildOfflineTelemetry,
  pickLatestValidRow,
  mapNetdataMetrics,
  classifyAlarm,
  readRemoteAgentHostInfo,
  readRemoteAgentTelemetry
};
