const os = require('node:os');
const DB = require('../../repositories');
const { checkLocalHost, checkProbeServer, checkAgentServer, testTcpConnection } = require('./probeChecks');

class ProberService {
  constructor(broadcastFn) {
    this.broadcast = broadcastFn || (() => {});
    this.intervalId = null;
    this.previousCpuTimes = null;
  }

  start(intervalMs = 5000) {
    this.stop();
    this.runCheckCycle();
    this.intervalId = setInterval(() => this.runCheckCycle(), intervalMs);
    console.log(`[Prober] Background monitoring loop active (interval: ${intervalMs}ms)`);
  }

  stop() {
    if (this.intervalId) {
      clearInterval(this.intervalId);
      this.intervalId = null;
    }
  }

  getLocalCpuUsage() {
    const cpus = os.cpus();
    let totalIdle = 0;
    let totalTick = 0;
    for (const cpu of cpus) {
      for (const type in cpu.times) totalTick += cpu.times[type];
      totalIdle += cpu.times.idle;
    }
    if (!this.previousCpuTimes) {
      this.previousCpuTimes = { totalIdle, totalTick };
      return 0;
    }
    const idleDelta = totalIdle - this.previousCpuTimes.totalIdle;
    const totalDelta = totalTick - this.previousCpuTimes.totalTick;
    this.previousCpuTimes = { totalIdle, totalTick };
    if (totalDelta <= 0) return 0;
    return Math.max(0, Math.min(100, Math.round((1 - idleDelta / totalDelta) * 1000) / 10));
  }

  async runCheckCycle() {
    try {
      const [servers, settings] = await Promise.all([DB.getServers(), DB.getSettings()]);
      const offlineTimeout = (parseInt(settings.offline_timeout_seconds, 10) || 25) * 1000;
      const now = Date.now();
      for (const server of servers) {
        if (server.id === 'local-host') await this.checkLocalHost(server);
        else if (server.type === 'probe') await this.checkProbeServer(server);
        else if (server.type === 'agent') await this.checkAgentServer(server, offlineTimeout, now);
      }
    } catch (err) {
      console.error('[Prober] Error during check cycle:', err.message);
    }
  }

  checkLocalHost(server) {
    return checkLocalHost(server, this.getLocalCpuUsage(), this.broadcast);
  }

  checkProbeServer(server) {
    return checkProbeServer(server, this.broadcast);
  }

  checkAgentServer(server, offlineTimeout, now) {
    return checkAgentServer(server, offlineTimeout, now, this.broadcast);
  }

  testTcpConnection(host, port, timeoutMs) {
    return testTcpConnection(host, port, timeoutMs);
  }
}

module.exports = ProberService;
