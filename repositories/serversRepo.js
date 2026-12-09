const { client, queryAll, queryGet, queryRun } = require('../shared/db/client');
const { parseDefensePolicy } = require('../utils/policyParser');

const serversRepo = {
  async getServers(companyScope = '*') {
    if (companyScope && companyScope !== '*') {
      return queryAll('SELECT * FROM servers WHERE LOWER(TRIM(company_name)) = LOWER(TRIM(?)) ORDER BY created_at DESC', [companyScope]);
    }
    return queryAll('SELECT * FROM servers ORDER BY created_at DESC');
  },

  async getServerById(id) {
    return queryGet('SELECT * FROM servers WHERE id = ?', [id]);
  },

  async getServerByToken(token) {
    if (!token) return null;
    return queryGet('SELECT * FROM servers WHERE token = ?', [token]);
  },

  async createServer(server) {
    const policyJson = typeof server.defense_policy === 'string' && server.defense_policy
      ? server.defense_policy
      : JSON.stringify(parseDefensePolicy(server.defense_policy || {}));
    const closedLoopMode = ['AUTO', 'MANUAL', 'MONITOR_ONLY'].includes(String(server.closed_loop_mode || '').toUpperCase())
      ? String(server.closed_loop_mode).toUpperCase()
      : 'AUTO';

    await queryRun(
      `INSERT INTO servers (
         id, name, type, target, probe_type, token, status, last_heartbeat, created_at,
         os_info, tags, netdata_url, company_name, environment, public_ip, private_ip,
         closed_loop_mode, defense_policy
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        server.id,
        server.name,
        server.type,
        server.target || '',
        server.probe_type || 'http',
        server.token || null,
        server.status || 'offline',
        server.last_heartbeat || null,
        server.created_at || Date.now(),
        server.os_info ? (typeof server.os_info === 'string' ? server.os_info : JSON.stringify(server.os_info)) : null,
        server.tags || '',
        server.netdata_url || 'http://localhost:19999',
        (server.company_name || 'Internal Infrastructure').trim(),
        (server.environment || 'production').trim(),
        (server.public_ip || '').trim(),
        (server.private_ip || '').trim(),
        closedLoopMode,
        policyJson
      ]
    );
    return serversRepo.getServerById(server.id);
  },

  async updateServerStatus(id, status, lastHeartbeat = Date.now(), osInfo = null, networkIps = null) {
    const sets = ['status = ?', 'last_heartbeat = ?'];
    const args = [status, lastHeartbeat];

    if (osInfo) {
      sets.push('os_info = ?');
      args.push(typeof osInfo === 'string' ? osInfo : JSON.stringify(osInfo));
    }
    if (networkIps && networkIps.public_ip) {
      sets.push('public_ip = ?');
      args.push(String(networkIps.public_ip).trim());
    }
    if (networkIps && networkIps.private_ip) {
      sets.push('private_ip = ?');
      args.push(String(networkIps.private_ip).trim());
    }

    args.push(id);
    await queryRun(`UPDATE servers SET ${sets.join(', ')} WHERE id = ?`, args);
  },

  async updateServerPolicy(id, updates = {}) {
    const existing = await serversRepo.getServerById(id);
    if (!existing) return null;

    const sets = [];
    const args = [];
    if (updates.company_name !== undefined && String(updates.company_name).trim()) {
      sets.push('company_name = ?');
      args.push(String(updates.company_name).trim());
    }
    if (updates.environment !== undefined && String(updates.environment).trim()) {
      sets.push('environment = ?');
      args.push(String(updates.environment).trim());
    }
    if (updates.closed_loop_mode !== undefined) {
      const normalized = String(updates.closed_loop_mode).toUpperCase();
      if (['AUTO', 'MANUAL', 'MONITOR_ONLY'].includes(normalized)) {
        sets.push('closed_loop_mode = ?');
        args.push(normalized);
      }
    }
    if (updates.defense_policy !== undefined) {
      const merged = parseDefensePolicy({
        ...parseDefensePolicy(existing.defense_policy),
        ...(typeof updates.defense_policy === 'object' && updates.defense_policy !== null ? updates.defense_policy : {})
      });
      sets.push('defense_policy = ?');
      args.push(JSON.stringify(merged));
    }

    if (sets.length > 0) {
      args.push(id);
      await queryRun(`UPDATE servers SET ${sets.join(', ')} WHERE id = ?`, args);
    }
    return serversRepo.getServerById(id);
  },

  async updateFleetPolicy({ company_name = null, closed_loop_mode = null, defense_policy = null }) {
    const servers = await serversRepo.getServers(company_name && company_name !== 'all' ? company_name : '*');
    for (const srv of servers) {
      await serversRepo.updateServerPolicy(srv.id, { closed_loop_mode, defense_policy });
    }
    return servers.length;
  },

  async deleteServer(id) {
    await client.batch([
      { sql: 'DELETE FROM metrics WHERE server_id = ?', args: [id] },
      { sql: 'DELETE FROM incidents WHERE server_id = ?', args: [id] },
      { sql: 'DELETE FROM remote_commands WHERE server_id = ?', args: [id] },
      { sql: 'DELETE FROM servers WHERE id = ?', args: [id] }
    ], 'write');
  }
};

module.exports = serversRepo;
