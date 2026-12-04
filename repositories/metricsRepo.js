const { client, queryAll, queryGet } = require('../shared/db/client');

const metricsRepo = {
  async saveMetrics(serverIdOrMetrics, maybeMetrics) {
    let serverId = serverIdOrMetrics;
    let metrics = maybeMetrics;

    if (typeof serverIdOrMetrics === 'object' && serverIdOrMetrics !== null) {
      metrics = serverIdOrMetrics;
      serverId = metrics.server_id;
    }
    if (!metrics) return;

    const sevenDaysAgo = Date.now() - (7 * 24 * 3600 * 1000);
    await client.batch([
      {
        sql: `INSERT INTO metrics (
          server_id, timestamp, cpu_percent, memory_percent,
          memory_used_gb, memory_total_gb, disk_percent,
          net_rx_kb, net_tx_kb, response_time_ms, top_processes
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        args: [
          serverId,
          metrics.timestamp || Date.now(),
          metrics.cpu_percent || 0,
          metrics.memory_percent || 0,
          metrics.memory_used_gb || 0,
          metrics.memory_total_gb || 0,
          metrics.disk_percent || 0,
          metrics.net_rx_kb || 0,
          metrics.net_tx_kb || 0,
          metrics.response_time_ms || 0,
          metrics.top_processes
            ? (typeof metrics.top_processes === 'string' ? metrics.top_processes : JSON.stringify(metrics.top_processes))
            : null
        ]
      },
      {
        sql: 'DELETE FROM metrics WHERE timestamp < ?',
        args: [sevenDaysAgo]
      }
    ], 'write');
  },

  async getLatestMetrics(serverId) {
    return queryGet(
      'SELECT * FROM metrics WHERE server_id = ? ORDER BY timestamp DESC LIMIT 1',
      [serverId]
    );
  },

  async getMetricsHistory(serverId, limit = 60) {
    const rows = await queryAll(
      'SELECT * FROM metrics WHERE server_id = ? ORDER BY timestamp DESC LIMIT ?',
      [serverId, limit]
    );
    return rows.reverse();
  }
};

module.exports = metricsRepo;
