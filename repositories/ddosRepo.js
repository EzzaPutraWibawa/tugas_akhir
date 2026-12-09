const { client, queryAll, queryGet, queryRun } = require('../shared/db/client');
const { getIndonesianDateTime } = require('../utils/dateTime');
const attackerRepo = require('./attackerRepo');
const settingsRepo = require('./settingsRepo');

const ddosRepo = {
  async saveDdosIncident(data) {
    const incident_id = data.incident_id || ('INC-' + Date.now());
    const server_id = data.server_id || 'local-host';
    const server_ip = data.server_ip || '127.0.0.1';
    const attack_type = data.attack_type || 'Unknown DDoS Attack';
    const mitigation_level = parseInt(data.mitigation_level, 10) || 1;
    const confidence_score = parseFloat(data.confidence_score) || 95.0;
    const status = data.status || 'SELF_HEALED';
    const ai_summary = data.ai_summary || '';
    const health_probe = typeof data.health_probe === 'object' ? JSON.stringify(data.health_probe) : (data.health_probe || '');
    const created_at = data.created_at || Date.now();
    const detected_at = data.detected_at !== undefined ? data.detected_at : created_at;
    const mitigated_at = data.mitigated_at !== undefined ? data.mitigated_at : (status === 'SELF_HEALED' ? Date.now() : null);
    const recovered_at = data.recovered_at !== undefined ? data.recovered_at : null;
    const mttm_ms = data.mttm_ms !== undefined
      ? Math.max(0, Number(data.mttm_ms) || 0)
      : (mitigated_at && detected_at ? Math.max(0, mitigated_at - detected_at) : 0);
    const mttr_ms = data.mttr_ms !== undefined
      ? Math.max(0, Number(data.mttr_ms) || 0)
      : (recovered_at && detected_at ? Math.max(0, recovered_at - detected_at) : 0);
    const playbook_duration_ms = Math.max(0, Number(data.playbook_duration_ms) || 0);

    const batchStmts = [
      {
        sql: `INSERT INTO ddos_incidents (
                incident_id, server_id, server_ip, attack_type, mitigation_level, confidence_score,
                status, ai_summary, health_probe, detected_at, mitigated_at, recovered_at,
                mttm_ms, mttr_ms, playbook_duration_ms, created_at
              ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
              ON CONFLICT(incident_id) DO UPDATE SET
                server_id = excluded.server_id,
                server_ip = excluded.server_ip,
                status = excluded.status,
                mitigation_level = excluded.mitigation_level,
                ai_summary = excluded.ai_summary,
                health_probe = excluded.health_probe,
                mitigated_at = COALESCE(excluded.mitigated_at, ddos_incidents.mitigated_at),
                recovered_at = COALESCE(excluded.recovered_at, ddos_incidents.recovered_at),
                mttm_ms = CASE WHEN excluded.mttm_ms > 0 THEN excluded.mttm_ms ELSE ddos_incidents.mttm_ms END,
                mttr_ms = CASE WHEN excluded.mttr_ms > 0 THEN excluded.mttr_ms ELSE ddos_incidents.mttr_ms END,
                playbook_duration_ms = CASE WHEN excluded.playbook_duration_ms > 0 THEN excluded.playbook_duration_ms ELSE ddos_incidents.playbook_duration_ms END`,
        args: [
          incident_id, server_id, server_ip, attack_type, mitigation_level, confidence_score,
          status, ai_summary, health_probe, detected_at, mitigated_at, recovered_at,
          mttm_ms, mttr_ms, playbook_duration_ms, created_at
        ]
      },
      { sql: 'DELETE FROM attacker_profiles WHERE incident_id = ?', args: [incident_id] }
    ];

    const attackers = Array.isArray(data.attackers) ? data.attackers : [];
    let validAttackersCount = 0;

    for (const a of attackers) {
      if (!a.ip && !a.ip_address) continue;
      validAttackersCount++;
      const ip = a.ip || a.ip_address;
      const timeInfo = getIndonesianDateTime(a.created_at || created_at);

      batchStmts.push({
        sql: `INSERT INTO attacker_profiles (
                incident_id, server_id, ip_address, country, country_code, isp,
                request_count, attack_vector, user_agent, device_os, device_type,
                target_port, asn_number, asn_org, day_name, attack_date, attack_time, attack_hour,
                action_taken, created_at
              ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        args: [
          incident_id,
          a.server_id || server_id,
          ip,
          a.country || 'Unknown',
          a.country_code || 'XX',
          a.isp || 'Unknown ISP',
          parseInt(a.request_count, 10) || 1,
          a.attack_vector || attack_type,
          a.user_agent || 'Mozilla/5.0 Generic Attack Vector',
          a.device_os || 'Windows 11',
          a.device_type || 'desktop',
          parseInt(a.target_port, 10) || 80,
          a.asn_number || 'AS-UNKNOWN',
          a.asn_org || a.isp || 'Unknown Provider',
          a.day_name || timeInfo.day_name,
          a.attack_date || timeInfo.attack_date,
          a.attack_time || timeInfo.attack_time,
          a.attack_hour !== undefined ? parseInt(a.attack_hour, 10) : timeInfo.attack_hour,
          a.action_taken || 'BLOCKED_IPSET',
          a.created_at || created_at
        ]
      });
    }

    await client.batch(batchStmts, 'write');
    return {
      incident_id,
      server_id,
      server_ip,
      attack_type,
      mitigation_level,
      status,
      attackers_count: validAttackersCount
    };
  },

  async getDdosIncidents(limit = 20, serverId = null, allowedServerIds = null) {
    if (Array.isArray(allowedServerIds) && allowedServerIds.length === 0) return [];
    let sql = 'SELECT * FROM ddos_incidents WHERE 1=1';
    const params = [];
    if (serverId && serverId !== 'all') {
      sql += ' AND server_id = ?';
      params.push(serverId);
    } else if (Array.isArray(allowedServerIds)) {
      const ph = allowedServerIds.map(() => '?').join(', ');
      sql += ` AND server_id IN (${ph})`;
      params.push(...allowedServerIds);
    }
    sql += ' ORDER BY created_at DESC LIMIT ?';
    params.push(limit);

    const incidents = await queryAll(sql, params);
    if (incidents.length === 0) return [];

    const incIds = incidents.map((inc) => inc.incident_id);
    const placeholders = incIds.map(() => '?').join(', ');
    const allAttackers = await queryAll(
      `SELECT * FROM attacker_profiles WHERE incident_id IN (${placeholders})`,
      incIds
    );

    const attackersByInc = new Map();
    for (const a of allAttackers) {
      if (!attackersByInc.has(a.incident_id)) attackersByInc.set(a.incident_id, []);
      attackersByInc.get(a.incident_id).push(a);
    }

    return incidents.map((inc) => {
      let probe = null;
      try { if (inc.health_probe) probe = JSON.parse(inc.health_probe); } catch (_) {}
      return { ...inc, health_probe: probe, attackers: attackersByInc.get(inc.incident_id) || [] };
    });
  },

  async markLatestIncidentRecovered(recoveredAt = Date.now(), serverId = null) {
    let sql = `
      SELECT id, incident_id, server_id, detected_at, created_at
      FROM ddos_incidents
      WHERE recovered_at IS NULL AND status != 'NORMAL' AND incident_id NOT LIKE 'CLOUD-%'`;
    const args = [];
    if (serverId) {
      sql += ' AND server_id = ?';
      args.push(serverId);
    }
    sql += ' ORDER BY created_at DESC LIMIT 1';
    const latest = await queryGet(sql, args);
    if (!latest) return null;

    const MAX_MEASURABLE_MTTR_MS = 3600 * 1000;
    const startTs = Number(latest.detected_at || latest.created_at || recoveredAt);
    const elapsedMs = Math.max(0, recoveredAt - startTs);
    // Ignore stale manual recoveries (> 1h old) so idle gaps do not distort MTTR averages
    const mttrMs = elapsedMs <= MAX_MEASURABLE_MTTR_MS ? elapsedMs : 0;
    await queryRun(
      "UPDATE ddos_incidents SET recovered_at = ?, mttr_ms = ?, status = 'NORMAL' WHERE id = ?",
      [recoveredAt, mttrMs, latest.id]
    );
    return { incident_id: latest.incident_id, server_id: latest.server_id, recovered_at: recoveredAt, mttr_ms: mttrMs };
  },

  async getEvaluationSummary(allowedServerIds = null) {
    const scope = attackerRepo.buildServerInClause(allowedServerIds);
    if (scope.empty) {
      const emptyDev = await attackerRepo.getDeviceStats([]);
      return {
        total_incidents: 0, total_attacker_profiles: 0, unique_attacker_ips: 0, total_malicious_requests: 0,
        measured_mttm_count: 0, avg_mttm_ms: 0, min_mttm_ms: 0, max_mttm_ms: 0,
        measured_mttr_count: 0, avg_mttr_ms: 0, avg_playbook_ms: 0,
        by_attack_vector: [], by_device_os: emptyDev.distribution
      };
    }
    const [timingAgg, byVector, byDevice, attTotal] = await Promise.all([
      queryGet(`
        SELECT
          COUNT(*) AS total_incidents,
          SUM(CASE WHEN mttm_ms > 0 THEN 1 ELSE 0 END) AS measured_mttm_count,
          ROUND(AVG(CASE WHEN mttm_ms > 0 THEN mttm_ms END), 1) AS avg_mttm_ms,
          MIN(CASE WHEN mttm_ms > 0 THEN mttm_ms END) AS min_mttm_ms,
          MAX(CASE WHEN mttm_ms > 0 THEN mttm_ms END) AS max_mttm_ms,
          SUM(CASE WHEN mttr_ms > 0 THEN 1 ELSE 0 END) AS measured_mttr_count,
          ROUND(AVG(CASE WHEN mttr_ms > 0 THEN mttr_ms END), 1) AS avg_mttr_ms,
          ROUND(AVG(CASE WHEN playbook_duration_ms > 0 THEN playbook_duration_ms END), 1) AS avg_playbook_ms
        FROM ddos_incidents${scope.whereClause}
      `, scope.params),
      queryAll(`
        SELECT attack_type, mitigation_level, COUNT(*) AS count,
               ROUND(AVG(CASE WHEN mttm_ms > 0 THEN mttm_ms END), 1) AS avg_mttm_ms,
               ROUND(AVG(CASE WHEN mttr_ms > 0 THEN mttr_ms END), 1) AS avg_mttr_ms
        FROM ddos_incidents${scope.whereClause}
        GROUP BY attack_type, mitigation_level
        ORDER BY count DESC
      `, scope.params),
      attackerRepo.getDeviceStats(allowedServerIds),
      queryGet(`SELECT COUNT(*) AS total_profiles, COUNT(DISTINCT ip_address) AS unique_ips, COALESCE(SUM(request_count), 0) AS total_requests FROM attacker_profiles${scope.whereClause}`, scope.params)
    ]);

    return {
      total_incidents: Number(timingAgg?.total_incidents || 0),
      total_attacker_profiles: Number(attTotal?.total_profiles || 0),
      unique_attacker_ips: Number(attTotal?.unique_ips || 0),
      total_malicious_requests: Number(attTotal?.total_requests || 0),
      measured_mttm_count: Number(timingAgg?.measured_mttm_count || 0),
      avg_mttm_ms: Number(timingAgg?.avg_mttm_ms || 0),
      min_mttm_ms: Number(timingAgg?.min_mttm_ms || 0),
      max_mttm_ms: Number(timingAgg?.max_mttm_ms || 0),
      measured_mttr_count: Number(timingAgg?.measured_mttr_count || 0),
      avg_mttr_ms: Number(timingAgg?.avg_mttr_ms || 0),
      avg_playbook_ms: Number(timingAgg?.avg_playbook_ms || 0),
      by_attack_vector: byVector,
      by_device_os: byDevice.distribution
    };
  },

  async getLatestDdosByServer(windowMs = 120000) {
    const rows = await queryAll(`
      SELECT d.*
      FROM ddos_incidents d
      INNER JOIN (
        SELECT server_id, MAX(created_at) AS max_ts
        FROM ddos_incidents
        GROUP BY server_id
      ) grp ON d.server_id = grp.server_id AND d.created_at = grp.max_ts
      ORDER BY d.created_at DESC
    `);

    const now = Date.now();
    const map = {};
    for (const r of rows) {
      const ageMs = now - Number(r.created_at || 0);
      const isRecovered = r.recovered_at !== null && r.recovered_at !== undefined;
      map[r.server_id] = {
        ...r,
        is_recent: ageMs <= windowMs,
        is_under_attack: ageMs <= windowMs && !isRecovered && r.status !== 'NORMAL'
      };
    }
    return map;
  },

  async getDdosSummaryStats(allowedServerIds = null) {
    const scope = attackerRepo.buildServerInClause(allowedServerIds);
    const settings = await settingsRepo.getSettings();
    if (scope.empty) {
      return {
        total_incidents: 0, total_attackers_blocked: 0, current_defense_level: 0,
        current_status: 'NORMAL', closed_loop_mode: settings.closed_loop_mode || 'auto',
        latest_incident: null, top_countries: [], top_ips: []
      };
    }
    const [incCountRow, attCountRow, latestIncident, topCountries, topIps] = await Promise.all([
      queryGet(`SELECT COUNT(*) as count FROM ddos_incidents${scope.whereClause}`, scope.params),
      queryGet(`SELECT COUNT(DISTINCT ip_address) as count FROM attacker_profiles${scope.whereClause}`, scope.params),
      queryGet(`SELECT * FROM ddos_incidents${scope.whereClause} ORDER BY created_at DESC LIMIT 1`, scope.params),
      queryAll(`SELECT country, country_code, COUNT(*) as hit_count FROM attacker_profiles${scope.whereClause} GROUP BY country ORDER BY hit_count DESC LIMIT 5`, scope.params),
      queryAll(`SELECT ip_address, country, country_code, isp, device_os, target_port, SUM(request_count) as total_requests, action_taken FROM attacker_profiles${scope.whereClause} GROUP BY ip_address ORDER BY total_requests DESC LIMIT 10`, scope.params)
    ]);

    return {
      total_incidents: Number(incCountRow?.count || 0),
      total_attackers_blocked: Number(attCountRow?.count || 0),
      current_defense_level: latestIncident ? Number(latestIncident.mitigation_level) : 0,
      current_status: latestIncident ? latestIncident.status : 'NORMAL',
      closed_loop_mode: settings.closed_loop_mode || 'auto',
      latest_incident: latestIncident || null,
      top_countries: topCountries,
      top_ips: topIps
    };
  }
};

module.exports = ddosRepo;
