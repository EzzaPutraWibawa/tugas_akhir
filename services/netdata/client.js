const { execSync } = require('node:child_process');
const DB = require('../../repositories');

const REMOTE_METRIC_STALE_MS = 60000;

class NetdataClient {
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
      if (!res.ok) throw new Error(`HTTP Error ${res.status} from Netdata`);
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
}

module.exports = {
  NetdataClient,
  REMOTE_METRIC_STALE_MS
};
