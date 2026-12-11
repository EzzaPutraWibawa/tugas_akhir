const { DEFAULT_DEFENSE_POLICY } = require('../types/models');

function parseDefensePolicy(raw) {
  let parsed = {};
  if (raw && typeof raw === 'string') {
    try { parsed = JSON.parse(raw) || {}; } catch (_) {}
  } else if (raw && typeof raw === 'object') {
    parsed = raw;
  }

  const ports = Array.isArray(parsed.protected_ports)
    ? parsed.protected_ports.map((p) => parseInt(p, 10)).filter((p) => p > 0 && p <= 65535)
    : DEFAULT_DEFENSE_POLICY.protected_ports;

  const whitelist = Array.isArray(parsed.whitelist_ips)
    ? parsed.whitelist_ips.map((ip) => String(ip).trim()).filter(Boolean)
    : [];

  const fwMode = ['sandbox', 'auto', 'iptables', 'ufw', 'netsh'].includes(String(parsed.firewall_mode || '').toLowerCase())
    ? String(parsed.firewall_mode).toLowerCase()
    : DEFAULT_DEFENSE_POLICY.firewall_mode;

  const rawServices = Array.isArray(parsed.watched_services)
    ? parsed.watched_services
    : (typeof parsed.watched_services === 'string' ? parsed.watched_services.split(',') : []);
  const watchedServices = [...new Set(
    rawServices
      .map((s) => String(s || '').trim())
      .filter((s) => /^[a-zA-Z0-9._@-]{1,48}$/.test(s))
  )].slice(0, 10);

  return {
    rate_limit_per_10s: Math.max(5, parseInt(parsed.rate_limit_per_10s, 10) || DEFAULT_DEFENSE_POLICY.rate_limit_per_10s),
    syn_burst_threshold: Math.max(5, parseInt(parsed.syn_burst_threshold, 10) || DEFAULT_DEFENSE_POLICY.syn_burst_threshold),
    block_ttl_sec: Math.max(10, parseInt(parsed.block_ttl_sec, 10) || DEFAULT_DEFENSE_POLICY.block_ttl_sec),
    cooldown_sec: Math.max(5, parseInt(parsed.cooldown_sec, 10) || DEFAULT_DEFENSE_POLICY.cooldown_sec),
    firewall_mode: fwMode,
    protected_ports: ports.length > 0 ? ports : [...DEFAULT_DEFENSE_POLICY.protected_ports],
    whitelist_ips: [...new Set(whitelist)],
    watched_services: watchedServices
  };
}

module.exports = { parseDefensePolicy };
