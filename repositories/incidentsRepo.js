const { queryAll, queryGet, queryRun } = require('../shared/db/client');

const incidentsRepo = {
  async createIncident(incidentOrServerId, serverName, eventType, details) {
    let incident = incidentOrServerId;
    if (typeof incidentOrServerId === 'string') {
      incident = {
        server_id: incidentOrServerId,
        server_name: serverName || 'Unknown Server',
        event_type: eventType || 'alert',
        details: details || '',
        started_at: Date.now()
      };
    }

    await queryRun(
      `INSERT INTO incidents (server_id, server_name, event_type, details, started_at, resolved_at, duration_seconds)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
      [
        incident.server_id,
        incident.server_name,
        incident.event_type,
        incident.details || '',
        incident.started_at || Date.now(),
        incident.resolved_at || null,
        incident.duration_seconds || null
      ]
    );
  },

  async resolveActiveIncident(serverId, eventType) {
    const active = await queryGet(
      `SELECT * FROM incidents
       WHERE server_id = ? AND event_type = ? AND resolved_at IS NULL
       ORDER BY started_at DESC LIMIT 1`,
      [serverId, eventType]
    );

    if (active) {
      const now = Date.now();
      const duration = Math.round((now - active.started_at) / 1000);
      await queryRun(
        'UPDATE incidents SET resolved_at = ?, duration_seconds = ? WHERE id = ?',
        [now, duration, active.id]
      );
    }
  },

  async resolveIncident(serverId, eventType) {
    await incidentsRepo.resolveActiveIncident(serverId, eventType);
  },

  async getIncidents(limit = 50) {
    return queryAll('SELECT * FROM incidents ORDER BY started_at DESC LIMIT ?', [limit]);
  }
};

module.exports = incidentsRepo;
