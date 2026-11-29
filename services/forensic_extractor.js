// Real-Time Attacker Forensic Extractor Service
// Reads live Nginx access logs and active TCP/UDP socket tables (ss) from the Target Node (WSL Ubuntu / Linux)

const { exec } = require('node:child_process');
const fs = require('node:fs');

const NGINX_LOG_PATH = '/var/log/nginx/access.log';
const EXCLUDED_IPS = new Set(['', '0.0.0.0', '::', '*']);
const LOOPBACK_IPS = new Set(['127.0.0.1', '::1', 'localhost']);
const TARGET_PORTS = new Set([53, 80, 443, 8080, 8443]);

/**
 * Normalize an IP address by removing IPv6-mapped IPv4 prefixes and brackets.
 * @param {string} rawIp
 * @returns {string}
 */
function normalizeIp(rawIp) {
  if (!rawIp) return '';
  return String(rawIp)
    .trim()
    .replace(/^\[|\]$/g, '')
    .replace(/^::ffff:/i, '');
}

/**
 * Parse endpoint string like "192.168.1.5:54321" or "[::ffff:10.0.0.2]:80" into { ip, port }.
 * @param {string} endpoint
 * @returns {{ ip: string, port: number|null }}
 */
function parseEndpoint(endpoint) {
  if (!endpoint) return { ip: '', port: null };
  const cleaned = endpoint.trim();
  const lastColon = cleaned.lastIndexOf(':');
  if (lastColon === -1) {
    return { ip: normalizeIp(cleaned), port: null };
  }
  const ipPart = cleaned.slice(0, lastColon);
  const portPart = parseInt(cleaned.slice(lastColon + 1), 10);
  return {
    ip: normalizeIp(ipPart),
    port: Number.isFinite(portPart) ? portPart : null
  };
}

/**
 * Determine whether an Nginx request entry is internal monitoring noise rather than client/attack traffic.
 * @param {string} requestLine
 * @param {string} userAgent
 * @returns {boolean}
 */
function isInternalMonitoringTraffic(requestLine = '', userAgent = '') {
  const reqLower = requestLine.toLowerCase();
  const uaLower = userAgent.toLowerCase();
  return (
    reqLower.includes('/stub_status') ||
    uaLower.includes('netdata') ||
    uaLower.includes('serverpulse')
  );
}

/**
 * Parse raw Nginx combined access log lines and aggregate hits per source IP.
 * @param {string} logText
 * @param {{ minHits?: number, includeLoopbackFallback?: boolean }} [options]
 * @returns {Array<{ ip: string, target_port: number, request_count: number, user_agent: string, attack_vector: string, source: string }>}
 */
function parseNginxAccessLog(logText, options = {}) {
  const minHits = Number.isFinite(options.minHits) ? options.minHits : 2;
  const includeLoopbackFallback = options.includeLoopbackFallback !== false;

  if (!logText || typeof logText !== 'string') return [];

  const logPattern = /^(\S+)\s+\S+\s+\S+\s+\[[^\]]+\]\s+"([^"]*)"\s+(\d{3})\s+\S+(?:\s+"[^"]*"\s+"([^"]*)")?/;
  const externalMap = new Map();
  const loopbackMap = new Map();

  for (const line of logText.split(/\r?\n/)) {
    if (!line.trim()) continue;
    const match = line.match(logPattern);
    if (!match) continue;

    const ip = normalizeIp(match[1]);
    const requestLine = match[2] || '';
    const userAgent = (match[4] && match[4] !== '-') ? match[4] : 'HTTP Client';

    if (EXCLUDED_IPS.has(ip) || isInternalMonitoringTraffic(requestLine, userAgent)) {
      continue;
    }

    const bucketMap = LOOPBACK_IPS.has(ip) ? loopbackMap : externalMap;
    const current = bucketMap.get(ip) || {
      ip,
      target_port: 80,
      request_count: 0,
      user_agent: userAgent,
      attack_vector: 'Layer 7 HTTP Request Flood',
      source: 'nginx_access_log'
    };

    current.request_count += 1;
    if (userAgent !== 'HTTP Client') {
      current.user_agent = userAgent;
    }
    bucketMap.set(ip, current);
  }

  const filterAndSort = (map, threshold) =>
    Array.from(map.values())
      .filter((entry) => entry.request_count >= threshold)
      .sort((a, b) => b.request_count - a.request_count);

  const externalAttackers = filterAndSort(externalMap, minHits);
  if (externalAttackers.length > 0) {
    return externalAttackers;
  }

  if (includeLoopbackFallback) {
    // Require a clearer burst (>= 5 hits) for loopback so single-host lab tests still work without catching normal 1-off checks
    return filterAndSort(loopbackMap, Math.max(5, minHits));
  }

  return [];
}

/**
 * Parse output from `ss -ntu` and aggregate peer IPs hitting server target ports.
 * @param {string} ssOutput
 * @returns {Array<{ ip: string, target_port: number, request_count: number, user_agent: string, attack_vector: string, source: string }>}
 */
function parseSsSockets(ssOutput) {
  if (!ssOutput || typeof ssOutput !== 'string') return [];

  const peerMap = new Map();
  for (const line of ssOutput.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('Netid') || trimmed.startsWith('State')) continue;

    const cols = trimmed.split(/\s+/);
    if (cols.length < 6) continue;

    const proto = (cols[0] || '').toLowerCase();
    const state = (cols[1] || '').toUpperCase();
    const local = parseEndpoint(cols[4]);
    const peer = parseEndpoint(cols[5]);

    if (!peer.ip || EXCLUDED_IPS.has(peer.ip) || LOOPBACK_IPS.has(peer.ip)) {
      continue;
    }
    if (!local.port || !TARGET_PORTS.has(local.port)) {
      continue;
    }

    const vector = state.includes('SYN')
      ? 'Layer 4 TCP SYN Flood'
      : proto === 'udp'
        ? 'Layer 4 UDP Flood'
        : `TCP Socket Flood (${state})`;

    const key = `${peer.ip}:${local.port}`;
    const current = peerMap.get(key) || {
      ip: peer.ip,
      target_port: local.port,
      request_count: 0,
      user_agent: state.includes('SYN') ? 'TCP SYN / Socket Flood' : 'TCP Socket Client',
      attack_vector: vector,
      source: 'ss_socket_table'
    };

    current.request_count += 1;
    peerMap.set(key, current);
  }

  return Array.from(peerMap.values()).sort((a, b) => b.request_count - a.request_count);
}

class ForensicExtractorService {
  constructor() {
    this.wslDistro = process.env.WSL_DISTRO || 'Ubuntu';
    this.execTimeoutMs = 2500;
  }

  isServerlessRuntime() {
    return (
      process.env.NETLIFY === 'true' ||
      Boolean(process.env.AWS_LAMBDA_FUNCTION_NAME) ||
      process.env.DISABLE_AUTO_START === 'true'
    );
  }

  runShellCommand(bashCmd) {
    return new Promise((resolve) => {
      const escaped = bashCmd.replace(/"/g, '\\"');
      const fullCmd = process.platform === 'win32'
        ? `wsl -d ${this.wslDistro} bash -c "${escaped}"`
        : `bash -c "${escaped}"`;

      exec(fullCmd, { timeout: this.execTimeoutMs, maxBuffer: 1024 * 1024 }, (err, stdout) => {
        if (err && !stdout) {
          return resolve('');
        }
        resolve(stdout || '');
      });
    });
  }

  async readRecentNginxLogs(tailLines = 800) {
    if (process.platform === 'linux' && fs.existsSync(NGINX_LOG_PATH)) {
      try {
        const content = fs.readFileSync(NGINX_LOG_PATH, 'utf-8');
        const lines = content.split(/\r?\n/);
        return lines.slice(-tailLines).join('\n');
      } catch (_) {
        // Fallback to shell command if elevated permissions or read error occurred
      }
    }
    return this.runShellCommand(`tail -n ${tailLines} ${NGINX_LOG_PATH} 2>/dev/null || true`);
  }

  async readSocketTable() {
    return this.runShellCommand('ss -ntu 2>/dev/null || true');
  }

  /**
   * Extract top real attacker profiles from active socket tables and Nginx logs.
   * Returns an empty array in serverless environments or when no non-noise source is observable.
   * @param {{ limit?: number, actionTaken?: string, attackType?: string }} [options]
   */
  async extractTopAttackers(options = {}) {
    if (this.isServerlessRuntime()) {
      return [];
    }

    const limit = Number.isFinite(options.limit) ? options.limit : 10;
    const actionTaken = options.actionTaken || 'BLOCKED_IPSET';

    const [nginxLogRaw, ssRaw] = await Promise.all([
      this.readRecentNginxLogs(800),
      this.readSocketTable()
    ]);

    const logAttackers = parseNginxAccessLog(nginxLogRaw);
    const socketAttackers = parseSsSockets(ssRaw);

    // Merge unique IP records, preferring richer HTTP telemetry when both sources see the same IP
    const mergedByIp = new Map();
    for (const entry of [...logAttackers, ...socketAttackers]) {
      const existing = mergedByIp.get(entry.ip);
      if (!existing) {
        mergedByIp.set(entry.ip, {
          ...entry,
          attack_vector: options.attackType || entry.attack_vector,
          action_taken: actionTaken
        });
      } else {
        existing.request_count = Math.max(existing.request_count, entry.request_count);
      }
    }

    return Array.from(mergedByIp.values())
      .sort((a, b) => b.request_count - a.request_count)
      .slice(0, limit);
  }
}

module.exports = new ForensicExtractorService();
module.exports.ForensicExtractorService = ForensicExtractorService;
module.exports.parseNginxAccessLog = parseNginxAccessLog;
module.exports.parseSsSockets = parseSsSockets;
module.exports.normalizeIp = normalizeIp;
