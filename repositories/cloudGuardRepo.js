const { client, queryRun } = require('../shared/db/client');
const serversRepo = require('./serversRepo');
const ddosRepo = require('./ddosRepo');

const cloudGuardRepo = {
  async evaluateCloudTargetTraffic({
    ip,
    userAgent = 'HTTP Client',
    deviceOs = 'Unknown',
    deviceType = 'desktop',
    targetPort = 443,
    country = 'Indonesia',
    countryCode = 'ID',
    isp = 'Public Internet Client',
    serverIp = 'Cloud Edge Guard',
    threshold = 12,
    windowMs = 10000,
    blockDurationMs = 60000
  }) {
    const now = Date.now();
    const windowStart = now - windowMs;

    const [, , blockCheck] = await client.batch([
      { sql: 'DELETE FROM cloud_rate_events WHERE created_at < ?', args: [windowStart] },
      { sql: 'DELETE FROM cloud_blocked_ips WHERE blocked_until <= ?', args: [now] },
      { sql: 'SELECT ip_address, blocked_until, incident_id, request_count FROM cloud_blocked_ips WHERE ip_address = ? AND blocked_until > ?', args: [ip, now] }
    ], 'write');

    const activeBlock = blockCheck.rows[0];
    if (activeBlock) {
      const nextCount = Number(activeBlock.request_count || 0) + 1;
      await queryRun('UPDATE cloud_blocked_ips SET request_count = ? WHERE ip_address = ?', [nextCount, ip]);
      return {
        blocked: true,
        newlyTriggered: false,
        incidentId: activeBlock.incident_id,
        retryAfterSec: Math.max(1, Math.ceil((Number(activeBlock.blocked_until) - now) / 1000)),
        count: nextCount
      };
    }

    const [, cntRes] = await client.batch([
      { sql: 'INSERT INTO cloud_rate_events (ip_address, created_at) VALUES (?, ?)', args: [ip, now] },
      { sql: 'SELECT COUNT(*) as c FROM cloud_rate_events WHERE ip_address = ? AND created_at >= ?', args: [ip, windowStart] }
    ], 'write');

    const count = Number(cntRes.rows[0]?.c || 1);
    if (count > threshold) {
      const blockedUntil = now + blockDurationMs;
      const retryAfterSec = Math.max(1, Math.ceil(blockDurationMs / 1000));
      const incidentId = 'CLOUD-' + now.toString().slice(-6);

      await queryRun(
        `INSERT OR REPLACE INTO cloud_blocked_ips (ip_address, blocked_until, incident_id, request_count, created_at)
         VALUES (?, ?, ?, ?, ?)`,
        [ip, blockedUntil, incidentId, count, now]
      );

      const hasLocalHost = await serversRepo.getServerById('local-host');
      const guardServerId = hasLocalHost ? 'local-host' : 'node-nginx-wsl';

      await ddosRepo.saveDdosIncident({
        incident_id: incidentId,
        server_id: guardServerId,
        server_ip: serverIp,
        attack_type: 'Layer 7 HTTP Request Flood (Cloud Edge Guard)',
        mitigation_level: 3,
        confidence_score: 99.7,
        status: 'SELF_HEALED',
        ai_summary: `Cloud Guard mendeteksi lonjakan ${count} req/${Math.round(windowMs / 1000)}s dari IP ${ip} (${deviceOs}). IP diblokir otomatis (HTTP 429) selama ${retryAfterSec} detik.`,
        health_probe: { status: 'HEALTHY', http_code: 200, response_time_ms: 15 },
        created_at: now,
        attackers: [
          {
            ip,
            server_id: guardServerId,
            country,
            country_code: countryCode,
            isp,
            request_count: count,
            attack_vector: 'Layer 7 HTTP Request Flood',
            user_agent: userAgent,
            device_os: deviceOs,
            device_type: deviceType,
            target_port: targetPort,
            action_taken: 'BLOCKED_CLOUD_LIMITER',
            created_at: now
          }
        ]
      });

      return { blocked: true, newlyTriggered: true, incidentId, retryAfterSec, count };
    }

    return { blocked: false, newlyTriggered: false, incidentId: null, retryAfterSec: 0, count };
  }
};

module.exports = cloudGuardRepo;
