// Netdata Integration Service
// Communicates with Netdata Agent on Target (http://localhost:19999)

const { execSync } = require('node:child_process');
const DB = require('../db');

const REMOTE_METRIC_STALE_MS = 60000;

class NetdataService {
  constructor() {
    this.defaultHost = 'http://localhost:19999';
    this.timeoutMs = 3500;
    this.isNetdataReachable = false;
    this._cachedWslIp = null;
    this._cachedWslAt = 0;
  }

  resolveWslIp() {
    if (process.platform !== 'win32') return null;
    const now = Date.now();
    if (this._cachedWslIp && now - this._cachedWslAt < 30000) {
      return this._cachedWslIp;
    }
    try {
      const out = execSync('wsl -d Ubuntu hostname -I', { timeout: 2000, encoding: 'utf8' }).trim();
      const ip = out.split(/\s+/)[0];
      if (ip && /^\d+\.\d+\.\d+\.\d+$/.test(ip)) {
        this._cachedWslIp = ip;
        this._cachedWslAt = now;
        return ip;
      }
    } catch (_) {}
    return null;
  }

  async resolveRemoteTelemetryServer(serverId = null) {
    if (serverId && serverId !== 'all') {
      return DB.getServerById(serverId);
    }
    const servers = await DB.getServers();
    const now = Date.now();
    const activeAgents = servers
      .filter((s) => s.last_heartbeat && (now - Number(s.last_heartbeat)) <= REMOTE_METRIC_STALE_MS)
      .sort((a, b) => Number(b.last_heartbeat) - Number(a.last_heartbeat));
    return activeAgents[0] || null;
  }

  async fetchJson(url, timeout) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeout);
    try {
      const res = await fetch(url, { signal: controller.signal });
      clearTimeout(timer);
      if (!res.ok) {
        throw new Error(`HTTP Error ${res.status} from Netdata`);
      }
      return await res.json();
    } catch (err) {
      clearTimeout(timer);
      throw err;
    }
  }

  async getHost(serverId = null) {
    if (serverId && serverId !== 'all') {
      const srv = await DB.getServerById(serverId);
      if (srv) {
        if (srv.netdata_url) return srv.netdata_url.replace(/\/+$/, '');
        if (srv.target && srv.target.startsWith('http')) return srv.target.replace(/\/+$/, '');
      }
    }
    const settings = await DB.getSettings();
    return (settings.netdata_host || this.defaultHost).replace(/\/+$/, '');
  }

  async fetchWithTimeout(endpoint, timeout = this.timeoutMs, serverId = null) {
    const host = await this.getHost(serverId);
    try {
      return await this.fetchJson(`${host}${endpoint}`, timeout);
    } catch (primaryErr) {
      if (process.platform === 'win32' && (host.includes('localhost') || host.includes('127.0.0.1'))) {
        const wslIp = this.resolveWslIp();
        if (wslIp) {
          const wslHost = host.replace(/localhost|127\.0\.0\.1/i, wslIp);
          try {
            return await this.fetchJson(`${wslHost}${endpoint}`, Math.min(timeout, 2500));
          } catch (_) {}
        }
      }
      throw primaryErr;
    }
  }

  // Get Host System info (from direct Netdata or fresh Remote Agent metrics)
  async getHostInfo(serverId = null) {
    const targetServer = serverId && serverId !== 'all' ? await DB.getServerById(serverId) : null;
    const defaultHostLabel = targetServer ? targetServer.name : 'Netdata Node';
    const isRemoteAgentOnly = targetServer && targetServer.type === 'agent' && targetServer.id !== 'local-host';

    if (!isRemoteAgentOnly) {
      try {
        const data = await this.fetchWithTimeout('/api/v1/info', this.timeoutMs, serverId);
        return {
          online: true,
          remote_agent: false,
          simulated_fallback: false,
          hostname: data.hostname || defaultHostLabel,
          os_name: data.os_name || 'Linux',
          os_version: data.os_version || '-',
          kernel: data.kernel_version || 'Linux x86_64',
          cores_total: parseInt(data.cores_total) || 0,
          ram_total_gb: Math.round(((parseInt(data.ram_total) || 0) / (1024 ** 3)) * 10) / 10,
          disk_space_gb: Math.round(((parseInt(data.total_disk_space) || 0) / (1024 ** 3)) * 10) / 10,
          version: data.version || 'v2.x',
          alarms_normal: data.alarms?.normal || 0,
          alarms_warning: data.alarms?.warning || 0,
          alarms_critical: data.alarms?.critical || 0
        };
      } catch (_) {}
    }

    const remoteSrv = await this.resolveRemoteTelemetryServer(serverId);
    if (remoteSrv) {
      const latest = await DB.getLatestMetrics(remoteSrv.id);
      if (latest && (Date.now() - Number(latest.timestamp)) <= REMOTE_METRIC_STALE_MS) {
        let osInfo = {};
        try {
          if (remoteSrv.os_info) osInfo = JSON.parse(remoteSrv.os_info);
        } catch (_) {}
        return {
          online: true,
          remote_agent: true,
          simulated_fallback: false,
          hostname: remoteSrv.name || osInfo.hostname || remoteSrv.id,
          os_name: osInfo.platform || 'Remote Server Agent',
          os_version: osInfo.release || '-',
          kernel: osInfo.arch || 'x86_64',
          cores_total: parseInt(osInfo.cpus) || 0,
          ram_total_gb: Number(latest.memory_total_gb || 0),
          disk_space_gb: 0,
          version: 'ServerPulse Remote Agent'
        };
      }
    }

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

  // Get live CPU, RAM, Network, and Load metrics (with Remote Agent fallback)
  async getLiveTelemetry(serverId = null) {
    const targetServer = serverId && serverId !== 'all' ? await DB.getServerById(serverId) : null;
    const isRemoteAgentOnly = targetServer && targetServer.type === 'agent' && targetServer.id !== 'local-host';

    if (!isRemoteAgentOnly) {
      try {
        const [cpuData, ramData, netData, alarmsData] = await Promise.allSettled([
          this.fetchWithTimeout('/api/v1/data?chart=system.cpu&after=-5&points=1', this.timeoutMs, serverId),
          this.fetchWithTimeout('/api/v1/data?chart=system.ram&after=-5&points=1', this.timeoutMs, serverId),
          this.fetchWithTimeout('/api/v1/data?chart=system.net&after=-5&points=1', this.timeoutMs, serverId),
          this.fetchWithTimeout('/api/v1/alarms?active', this.timeoutMs, serverId)
        ]);

        const anyFulfilled = [cpuData, ramData, netData, alarmsData].some(r => r.status === 'fulfilled');
        if (anyFulfilled) {
          let cpu = { total: 0, user: 0, system: 0, softirq: 0 };
          if (cpuData.status === 'fulfilled' && cpuData.value.data?.[0]) {
            const labels = cpuData.value.labels;
            const vals = cpuData.value.data[0];
            const valMap = {};
            labels.forEach((l, i) => valMap[l] = vals[i] || 0);

            const user = Math.round((valMap.user || 0) * 10) / 10;
            const system = Math.round((valMap.system || 0) * 10) / 10;
            const softirq = Math.round((valMap.softirq || 0) * 10) / 10;
            const total = Math.min(100, Math.round((user + system + softirq) * 10) / 10);
            cpu = { total, user, system, softirq };
          }

          let ram = { percent: 0, used_gb: 0, total_gb: 0, free_gb: 0 };
          if (ramData.status === 'fulfilled' && ramData.value.data?.[0]) {
            const labels = ramData.value.labels;
            const vals = ramData.value.data[0];
            const valMap = {};
            labels.forEach((l, i) => valMap[l] = vals[i] || 0);

            const usedMb = valMap.used || 0;
            const freeMb = valMap.free || 0;
            const cachedMb = valMap.cached || 0;
            const buffersMb = valMap.buffers || 0;
            const totalMb = usedMb + freeMb + cachedMb + buffersMb;

            const usedGb = Math.round(((usedMb + cachedMb) / 1024) * 10) / 10;
            const totalGb = Math.round((totalMb / 1024) * 10) / 10;
            const percent = totalMb > 0 ? Math.min(100, Math.round(((usedMb + cachedMb) / totalMb) * 1000) / 10) : 0;
            ram = { percent, used_gb: usedGb, total_gb: totalGb, free_gb: Math.round((freeMb / 1024) * 10) / 10 };
          }

          let net = { rx_kbps: 0, tx_kbps: 0 };
          if (netData.status === 'fulfilled' && netData.value.data?.[0]) {
            const labels = netData.value.labels;
            const vals = netData.value.data[0];
            const valMap = {};
            labels.forEach((l, i) => valMap[l] = vals[i] || 0);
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
      } catch (_) {}
    }

    const remoteSrv = await this.resolveRemoteTelemetryServer(serverId);
    if (remoteSrv) {
      const [latest, ddosMap] = await Promise.all([
        DB.getLatestMetrics(remoteSrv.id),
        DB.getLatestDdosByServer(120000)
      ]);
      if (latest && (Date.now() - Number(latest.timestamp)) <= REMOTE_METRIC_STALE_MS) {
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
          cpu: {
            total: Number(latest.cpu_percent || 0),
            user: Number(latest.cpu_percent || 0),
            system: 0,
            softirq: 0
          },
          ram: {
            percent: Number(latest.memory_percent || 0),
            used_gb: usedGb,
            total_gb: totalGb,
            free_gb: freeGb
          },
          net: {
            rx_kbps: Number(latest.net_rx_kb || 0),
            tx_kbps: Number(latest.net_tx_kb || 0)
          },
          active_alarms: activeAlarms
        };
      }
    }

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

  // Get historical time series for charts (Netdata or pushed Remote Agent metrics history)
  async getChartHistory(chartName = 'system.cpu', afterSeconds = -900, points = 60, serverId = null) {
    const targetServer = serverId && serverId !== 'all' ? await DB.getServerById(serverId) : null;
    const isRemoteAgentOnly = targetServer && targetServer.type === 'agent' && targetServer.id !== 'local-host';

    if (!isRemoteAgentOnly) {
      try {
        const endpoint = `/api/v1/data?chart=${encodeURIComponent(chartName)}&after=${afterSeconds}&points=${points}`;
        const data = await this.fetchWithTimeout(endpoint, this.timeoutMs, serverId);
        const labels = [];
        const series = {};

        if (data.labels && data.data) {
          const dimNames = data.labels.slice(1);
          dimNames.forEach(dim => series[dim] = []);
          const rows = [...data.data].reverse();
          for (const row of rows) {
            const t = new Date(row[0] * 1000);
            labels.push(`${String(t.getHours()).padStart(2, '0')}:${String(t.getMinutes()).padStart(2, '0')}:${String(t.getSeconds()).padStart(2, '0')}`);
            dimNames.forEach((dim, i) => {
              const val = row[i + 1];
              series[dim].push(val !== null && val !== undefined ? Math.round(val * 10) / 10 : 0);
            });
          }
        }

        return {
          success: true,
          remote_agent: false,
          simulated_fallback: false,
          chart: chartName,
          after: afterSeconds,
          points,
          labels,
          series
        };
      } catch (_) {}
    }

    const remoteSrv = await this.resolveRemoteTelemetryServer(serverId);
    if (remoteSrv) {
      const history = await DB.getMetricsHistory(remoteSrv.id, Math.min(120, Math.abs(points) || 40));
      if (history.length > 0) {
        const labels = [];
        const isNet = chartName === 'system.net';
        const series = isNet ? { InOctets: [], OutOctets: [] } : { user: [], system: [], softirq: [] };

        for (const row of history) {
          const t = new Date(Number(row.timestamp));
          labels.push(`${String(t.getHours()).padStart(2, '0')}:${String(t.getMinutes()).padStart(2, '0')}:${String(t.getSeconds()).padStart(2, '0')}`);
          if (isNet) {
            series.InOctets.push(Number(row.net_rx_kb || 0));
            series.OutOctets.push(Number(row.net_tx_kb || 0));
          } else {
            series.user.push(Number(row.cpu_percent || 0));
            series.system.push(0);
            series.softirq.push(0);
          }
        }

        return {
          success: true,
          remote_agent: true,
          simulated_fallback: false,
          chart: chartName,
          after: afterSeconds,
          points: history.length,
          labels,
          series
        };
      }
    }

    return {
      success: false,
      remote_agent: false,
      simulated_fallback: false,
      error: 'Netdata & Remote Agent unreachable',
      chart: chartName,
      after: afterSeconds,
      labels: [],
      series: {}
    };
  }

  // Check active DDoS alarms specifically for Closed-Loop triggers
  async checkDdosAlarms() {
    try {
      const data = await this.fetchWithTimeout('/api/v1/alarms?active', 2000);
      this.isNetdataReachable = true;
      const triggered = [];

      if (data && data.alarms) {
        for (const [key, alarm] of Object.entries(data.alarms)) {
          if (alarm.status === 'CRITICAL' || alarm.status === 'WARNING') {
            const name = (alarm.name || key).toLowerCase();
            const keyLower = (key || '').toLowerCase();

            // Ignore non-network / non-security system alarms
            if (name.includes('disk') || name.includes('clock') || name.includes('timex') || name.includes('swap') || name.includes('entropy')) {
              continue;
            }

            let level = 0;
            let type = '';

            // 1. Layer 7: HTTP Request Flood & Web CPU Spike
            if (name.includes('l7') || name.includes('http') || name.includes('nginx') || (name.includes('cpu') && (name.includes('flood') || alarm.status === 'CRITICAL'))) {
              level = 3;
              type = 'Layer 7 HTTP Request Flood';
            }
            // 2. Layer 4: TCP SYN, Accept Queue Overflow, Socket Exhaustion
            else if (name.includes('l4') || name.includes('syn') || name.includes('accept_queue') || name.includes('syn_queue') || name.includes('tcp_conn') || name.includes('tcpsock') || keyLower.includes('ip.tcp') || keyLower.includes('tcp_listen')) {
              level = 2;
              type = 'Layer 4 TCP SYN / Connection Flood';
            }
            // 3. Layer 3: ICMP & Packet Rate Spike
            else if (name.includes('l3') || name.includes('icmp') || keyLower.includes('ipv4.icmp') || (name.includes('packet') && !name.includes('drop'))) {
              level = 1;
              type = 'Layer 3 ICMP / Inbound Packet Flood';
            }

            // Only push if matched an actual DDoS attack vector
            if (level > 0) {
              triggered.push({
                key,
                name: alarm.name || key,
                level,
                type,
                status: alarm.status,
                info: alarm.info,
                value: alarm.value_string || alarm.value
              });
            }
          }
        }
      }

      // Sort triggered alarms by severity (CRITICAL first, then highest level)
      triggered.sort((a, b) => {
        if (a.status === 'CRITICAL' && b.status !== 'CRITICAL') return -1;
        if (b.status === 'CRITICAL' && a.status !== 'CRITICAL') return 1;
        return b.level - a.level;
      });

      return triggered;
    } catch (err) {
      this.isNetdataReachable = false;
      return [];
    }
  }
}

module.exports = new NetdataService();
