const fs = require('node:fs');
const path = require('node:path');
const DB = require('../../repositories');
const TailscaleBridge = require('../../services/tailscale_bridge');
const { getHubBaseUrl, isPrivateOrMeshHost } = require('../../utils/ipExtractor');
const { buildInstallSh, buildInstallPs1, buildAttackSh, buildAttackPs1, buildAttackFleetSh } = require('../../utils/scriptTemplates');
const { resolveBundledAgentScript } = require('../../utils/pythonBundler');

const PORT = process.env.PORT || 3000;

function sanitizeLabel(raw, fallback) {
  return String(raw || fallback).replace(/[^a-zA-Z0-9 ._-]/g, '').trim() || fallback;
}

function getInstallSh(req, res) {
  const token = String(req.query.token || '').replace(/[^a-zA-Z0-9_-]/g, '');
  const enrollKey = String(req.query.enroll_key || '').replace(/[^a-zA-Z0-9_-]/g, '');
  const company = sanitizeLabel(req.query.company, 'Internal Infrastructure');
  const name = sanitizeLabel(req.query.name, '');
  const env = sanitizeLabel(req.query.env, 'production');
  const targetPort = parseInt(req.query.target_port, 10) || 8080;
  const ports = String(req.query.ports || '80,443,8080').replace(/[^0-9,]/g, '') || '80,443,8080';
  const fw = String(req.query.firewall || '').toLowerCase();
  const firewall = ['sandbox', 'auto', 'iptables', 'ufw'].includes(fw) ? fw : 'sandbox';
  const asService = String(req.query.service || '') === '1';
  const serverUrl = getHubBaseUrl(req);

  res.setHeader('Content-Type', 'text/x-shellscript');
  res.send(buildInstallSh({ token, enrollKey, company, name, env, targetPort, ports, firewall, asService, serverUrl }));
}

function getInstallPs1(req, res) {
  const token = String(req.query.token || '').replace(/[^a-zA-Z0-9_-]/g, '');
  const enrollKey = String(req.query.enroll_key || '').replace(/[^a-zA-Z0-9_-]/g, '');
  const company = sanitizeLabel(req.query.company, 'Internal Infrastructure');
  const name = sanitizeLabel(req.query.name, '');
  const env = sanitizeLabel(req.query.env, 'production');
  const targetPort = parseInt(req.query.target_port, 10) || 8080;
  const ports = String(req.query.ports || '80,443,8080').replace(/[^0-9,]/g, '') || '80,443,8080';
  const fw = String(req.query.firewall || '').toLowerCase();
  const firewall = ['sandbox', 'auto', 'netsh'].includes(fw) ? fw : 'sandbox';
  const asService = String(req.query.service || '') === '1';
  const serverUrl = getHubBaseUrl(req);

  res.setHeader('Content-Type', 'text/plain; charset=utf-8');
  res.send(buildInstallPs1({ token, enrollKey, company, name, env, targetPort, ports, firewall, asService, serverUrl }));
}

function getAttackSh(req, res) {
  const defaultTarget = `${getHubBaseUrl(req)}/api/target`;
  const targetUrl = (req.query.target || defaultTarget).replace(/['"\s]/g, '');
  const count = Math.min(200, Math.max(15, parseInt(req.query.count, 10) || 25));

  res.setHeader('Content-Type', 'text/x-shellscript');
  res.send(buildAttackSh(targetUrl, count));
}

function getAttackPs1(req, res) {
  const defaultTarget = `${getHubBaseUrl(req)}/api/target`;
  const targetUrl = (req.query.target || defaultTarget).replace(/['"\s]/g, '');
  const count = Math.min(200, Math.max(15, parseInt(req.query.count, 10) || 25));

  res.setHeader('Content-Type', 'text/plain; charset=utf-8');
  res.send(buildAttackPs1(targetUrl, count));
}

async function getAttackFleetSh(req, res) {
  const parsedBase = new URL(getHubBaseUrl(req));
  const tsStatus = TailscaleBridge.getStatus();
  const preferredIp = (tsStatus.lan_ips && tsStatus.lan_ips[0]) || tsStatus.ip || '';
  const rawHost = (/^(localhost|127\.0\.0\.1)(:\d+)?$/i.test(parsedBase.host) && preferredIp) ? `${preferredIp}:${PORT}` : parsedBase.host;
  const hubUrl = `${parsedBase.protocol}//${rawHost}`;
  const viaPublicDomain = !isPrivateOrMeshHost(rawHost);
  const count = Math.min(200, Math.max(15, parseInt(req.query.count, 10) || 30));
  const concurrency = Math.min(20, Math.max(1, parseInt(req.query.concurrency, 10) || 6));
  const recoveryWait = Math.min(120, Math.max(0, parseInt(req.query.recovery_wait, 10) || 0));

  const servers = await DB.getServers();
  const curlTargets = [];
  for (const s of servers) {
    if (s.type === 'probe') continue;
    if (s.id === 'local-host') {
      curlTargets.push(`${hubUrl}/api/target`);
    } else if (s.type === 'agent') {
      if (viaPublicDomain) {
        curlTargets.push(`${hubUrl}/node-guard/${s.id}`);
      } else {
        let port = 8080;
        try {
          const osObj = s.os_info ? JSON.parse(s.os_info) : {};
          if (osObj && parseInt(osObj.target_port, 10) > 0) port = parseInt(osObj.target_port, 10);
        } catch (_) {}
        const nodeIp = s.private_ip || ((s.public_ip && s.public_ip !== '127.0.0.1') ? s.public_ip : preferredIp);
        if (nodeIp) curlTargets.push(`http://${nodeIp}:${port}/`);
      }
    }
  }

  res.setHeader('Content-Type', 'text/x-shellscript');
  res.send(buildAttackFleetSh({ hubUrl, count, concurrency, recoveryWait, uniqueCurlTargets: [...new Set(curlTargets)] }));
}

function serveAgentScript(fileName) {
  return (req, res) => {
    const bundled = resolveBundledAgentScript(fileName);
    if (bundled) {
      res.setHeader('Content-Type', 'text/x-python; charset=utf-8');
      return res.send(bundled);
    }
    const fallback = path.resolve(__dirname, '..', '..', '..', 'ai_attacker_swarm', fileName);
    if (fs.existsSync(fallback)) return res.sendFile(fallback);
    return res.status(404).json({ error: `${fileName} tidak ditemukan` });
  };
}

module.exports = {
  getInstallSh,
  getInstallPs1,
  getAttackSh,
  getAttackPs1,
  getAttackFleetSh,
  serveAgentScript
};
