const DB = require('../../repositories');
const { NetdataClient } = require('./client');
const {
  buildOfflineHostInfo,
  buildOfflineTelemetry,
  pickLatestValidRow,
  mapNetdataMetrics,
  classifyAlarm,
  readRemoteAgentHostInfo,
  readRemoteAgentTelemetry
} = require('./telemetry');

class NetdataService extends NetdataClient {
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
          cores_total: parseInt(data.cores_total, 10) || 0,
          ram_total_gb: Math.round(((parseInt(data.ram_total, 10) || 0) / (1024 ** 3)) * 10) / 10,
          disk_space_gb: Math.round(((parseInt(data.total_disk_space, 10) || 0) / (1024 ** 3)) * 10) / 10,
          version: data.version || 'v2.x',
          alarms_normal: data.alarms?.normal || 0,
          alarms_warning: data.alarms?.warning || 0,
          alarms_critical: data.alarms?.critical || 0
        };
      } catch (_) {}
    }

    const remoteInfo = await readRemoteAgentHostInfo(this, serverId);
    return remoteInfo || buildOfflineHostInfo(defaultHostLabel);
  }

  async getLiveTelemetry(serverId = null) {
    const targetServer = serverId && serverId !== 'all' ? await DB.getServerById(serverId) : null;
    const isRemoteAgentOnly = targetServer && targetServer.type === 'agent' && targetServer.id !== 'local-host';

    if (!isRemoteAgentOnly) {
      try {
        const settled = await Promise.allSettled([
          this.fetchWithTimeout('/api/v1/data?chart=system.cpu&after=-15&points=3', this.timeoutMs, serverId),
          this.fetchWithTimeout('/api/v1/data?chart=system.ram&after=-15&points=3', this.timeoutMs, serverId),
          this.fetchWithTimeout('/api/v1/data?chart=system.net&after=-15&points=3', this.timeoutMs, serverId),
          this.fetchWithTimeout('/api/v1/alarms?active', this.timeoutMs, serverId)
        ]);
        const hasCpu = settled[0].status === 'fulfilled' && Boolean(pickLatestValidRow(settled[0].value));
        const hasRam = settled[1].status === 'fulfilled' && Boolean(pickLatestValidRow(settled[1].value));
        const hasNet = settled[2].status === 'fulfilled' && Boolean(pickLatestValidRow(settled[2].value));
        if (hasCpu || hasRam || hasNet) {
          const fallbackTelemetry = (!hasCpu || !hasRam || !hasNet)
            ? await readRemoteAgentTelemetry(this, serverId)
            : null;
          return mapNetdataMetrics(settled[0], settled[1], settled[2], settled[3], fallbackTelemetry);
        }
      } catch (_) {}
    }

    const remoteTelemetry = await readRemoteAgentTelemetry(this, serverId);
    return remoteTelemetry || buildOfflineTelemetry();
  }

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
          dimNames.forEach((dim) => { series[dim] = []; });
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
        return { success: true, remote_agent: false, simulated_fallback: false, chart: chartName, after: afterSeconds, points, labels, series };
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
        return { success: true, remote_agent: true, simulated_fallback: false, chart: chartName, after: afterSeconds, points: history.length, labels, series };
      }
    }

    return { success: false, remote_agent: false, simulated_fallback: false, error: 'Netdata & Remote Agent unreachable', chart: chartName, after: afterSeconds, labels: [], series: {} };
  }

  async checkDdosAlarms() {
    try {
      const data = await this.fetchWithTimeout('/api/v1/alarms?active', 2000);
      this.isNetdataReachable = true;
      const triggered = [];

      if (data && data.alarms) {
        for (const [key, alarm] of Object.entries(data.alarms)) {
          if (alarm.status === 'CRITICAL' || alarm.status === 'WARNING') {
            const parsed = classifyAlarm(key, alarm);
            if (parsed) triggered.push(parsed);
          }
        }
      }

      triggered.sort((a, b) => {
        if (a.status === 'CRITICAL' && b.status !== 'CRITICAL') return -1;
        if (b.status === 'CRITICAL' && a.status !== 'CRITICAL') return 1;
        return b.level - a.level;
      });
      return triggered;
    } catch (_) {
      this.isNetdataReachable = false;
      return [];
    }
  }
}

module.exports = new NetdataService();
