const { queryAll, queryGet, queryRun } = require('../shared/db/client');
const { getIndonesianDateTime } = require('../utils/dateTime');

const attackerRepo = {
  buildServerInClause(allowedServerIds, alias = '') {
    if (!Array.isArray(allowedServerIds)) return { empty: false, whereClause: '', andClause: '', params: [] };
    if (allowedServerIds.length === 0) return { empty: true, whereClause: ' WHERE 1=0', andClause: ' AND 1=0', params: [] };
    const col = `${alias}server_id`;
    const ph = allowedServerIds.map(() => '?').join(', ');
    return {
      empty: false,
      whereClause: ` WHERE ${col} IN (${ph})`,
      andClause: ` AND ${col} IN (${ph})`,
      params: allowedServerIds
    };
  },

  async ingestLiveAttacker(data) {
    const ip = data.ip_address || data.ip || '127.0.0.1';
    const server_id = data.server_id || 'local-host';
    const incident_id = data.incident_id || ('LIVE-' + new Date().toISOString().slice(0, 10).replace(/-/g, ''));
    const timeInfo = getIndonesianDateTime(Date.now());

    const existing = await queryGet(
      `SELECT id, request_count FROM attacker_profiles
       WHERE ip_address = ? AND (incident_id = ? OR created_at > ?)
       ORDER BY created_at DESC LIMIT 1`,
      [ip, incident_id, Date.now() - 3600000]
    );

    if (existing) {
      await queryRun(
        `UPDATE attacker_profiles
         SET request_count = request_count + ?,
             action_taken = ?,
             device_os = COALESCE(?, device_os),
             user_agent = COALESCE(?, user_agent),
             isp = COALESCE(?, isp)
         WHERE id = ?`,
        [
          parseInt(data.request_count, 10) || 20,
          data.action_taken || 'BLOCKED (IPTables / Nginx Limiter)',
          data.device_os || null,
          data.user_agent || null,
          data.isp || null,
          existing.id
        ]
      );
      return existing.id;
    }

    const info = await queryRun(
      `INSERT INTO attacker_profiles (
         incident_id, server_id, ip_address, country, country_code, isp,
         request_count, attack_vector, user_agent, device_os, device_type,
         target_port, asn_number, asn_org, day_name, attack_date, attack_time, attack_hour,
         action_taken, created_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        incident_id,
        server_id,
        ip,
        data.country || 'Indonesia',
        data.country_code || 'ID',
        data.isp || 'Telkomsel / Indosat / XL Cellular',
        parseInt(data.request_count, 10) || 100,
        data.attack_vector || 'Distributed DDoS Flood',
        data.user_agent || 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)',
        data.device_os || 'Windows 11',
        data.device_type || 'desktop',
        parseInt(data.target_port, 10) || 80,
        data.asn_number || 'AS17974',
        data.asn_org || 'Cellular Mobile Carrier Indonesia',
        timeInfo.day_name,
        timeInfo.attack_date,
        timeInfo.attack_time,
        timeInfo.attack_hour,
        data.action_taken || 'BLOCKED (IPTables / Nginx Limiter)',
        Date.now()
      ]
    );
    return Number(info.lastInsertRowid);
  },

  async getAttackerProfiles(limit = 100) {
    return queryAll('SELECT * FROM attacker_profiles ORDER BY created_at DESC LIMIT ?', [limit]);
  },

  async getFilteredAttackers(options = {}) {
    let sql = `
      SELECT a.*, s.name AS server_name
      FROM attacker_profiles a
      LEFT JOIN servers s ON a.server_id = s.id
      WHERE 1=1`;
    const params = [];

    if (options.server_id && options.server_id !== 'all') {
      sql += ' AND a.server_id = ?';
      params.push(options.server_id);
    } else if (Array.isArray(options.allowed_server_ids)) {
      if (options.allowed_server_ids.length === 0) return [];
      const ph = options.allowed_server_ids.map(() => '?').join(', ');
      sql += ` AND a.server_id IN (${ph})`;
      params.push(...options.allowed_server_ids);
    }

    if (options.os && options.os !== 'all') {
      sql += ' AND a.device_os LIKE ?';
      params.push(`%${options.os}%`);
    }
    if (options.level && options.level !== 'all') {
      sql += ' AND a.action_taken LIKE ?';
      params.push(`%${options.level}%`);
    }
    if (options.search) {
      sql += ' AND (a.ip_address LIKE ? OR a.country LIKE ? OR a.isp LIKE ? OR a.attack_vector LIKE ? OR a.asn_number LIKE ? OR s.name LIKE ?)';
      const term = `%${options.search}%`;
      params.push(term, term, term, term, term, term);
    }

    sql += ' ORDER BY a.created_at DESC LIMIT ?';
    params.push(options.limit || 100);
    return queryAll(sql, params);
  },

  async getDeviceStats(allowedServerIds = null) {
    const scope = attackerRepo.buildServerInClause(allowedServerIds);
    const countRow = scope.empty ? { count: 0 } : await queryGet(`SELECT COUNT(*) as count FROM attacker_profiles${scope.whereClause}`, scope.params);
    const total = Number(countRow?.count || 0);
    if (total === 0) {
      return {
        total: 0,
        distribution: [
          { os: 'Windows', count: 0, percentage: 0 },
          { os: 'Linux', count: 0, percentage: 0 },
          { os: 'Ubuntu', count: 0, percentage: 0 },
          { os: 'macOS', count: 0, percentage: 0 },
          { os: 'Android', count: 0, percentage: 0 },
          { os: 'Bots & Scripts', count: 0, percentage: 0 }
        ]
      };
    }

    const rows = await queryAll(`
      SELECT
        CASE
          WHEN device_os LIKE '%Windows%' THEN 'Windows'
          WHEN device_os LIKE '%Ubuntu%' THEN 'Ubuntu'
          WHEN device_os LIKE '%Linux%' OR device_os LIKE '%Debian%' THEN 'Linux'
          WHEN device_os LIKE '%macOS%' OR device_os LIKE '%Mac%' THEN 'macOS'
          WHEN device_os LIKE '%Android%' THEN 'Android'
          ELSE 'Bots & Scripts'
        END AS os_category,
        COUNT(*) as count
      FROM attacker_profiles${scope.whereClause}
      GROUP BY os_category
      ORDER BY count DESC
    `, scope.params);

    const distribution = rows.map((r) => ({
      os: r.os_category,
      count: Number(r.count),
      percentage: Math.round((Number(r.count) / total) * 1000) / 10
    }));

    return { total, distribution };
  },

  async getHourlyDistribution(allowedServerIds = null) {
    const scope = attackerRepo.buildServerInClause(allowedServerIds);
    const rows = scope.empty ? [] : await queryAll(`
      SELECT attack_hour, COUNT(*) as hit_count
      FROM attacker_profiles${scope.whereClause}
      GROUP BY attack_hour
      ORDER BY attack_hour ASC
    `, scope.params);

    const hours = Array.from({ length: 24 }, (_, i) => ({
      hour: `${String(i).padStart(2, '0')}:00`,
      hour_num: i,
      hits: 0
    }));

    for (const r of rows) {
      const idx = Number(r.attack_hour);
      if (hours[idx]) hours[idx].hits = Number(r.hit_count);
    }
    return hours;
  },

  async getAllAttackersForExport(allowedServerIds = null) {
    const scope = attackerRepo.buildServerInClause(allowedServerIds);
    if (scope.empty) return [];
    return queryAll(`
      SELECT
        id, incident_id, ip_address, country, country_code, isp,
        asn_number, asn_org, target_port, device_os, device_type,
        attack_vector, request_count, day_name, attack_date, attack_time,
        action_taken, user_agent
      FROM attacker_profiles${scope.whereClause}
      ORDER BY created_at DESC
    `, scope.params);
  },

  async getIncidentsForExport(allowedServerIds = null) {
    const scope = attackerRepo.buildServerInClause(allowedServerIds);
    if (scope.empty) return [];
    return queryAll(`
      SELECT
        id, incident_id, server_id, server_ip, attack_type, mitigation_level,
        confidence_score, status, detected_at, mitigated_at, recovered_at,
        mttm_ms, mttr_ms, playbook_duration_ms, created_at
      FROM ddos_incidents${scope.whereClause}
      ORDER BY created_at DESC
    `, scope.params);
  }
};

module.exports = attackerRepo;
