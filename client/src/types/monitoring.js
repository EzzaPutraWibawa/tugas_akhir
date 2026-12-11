/**
 * Frontend domain constants and JSDoc model definitions.
 * @module types/monitoring
 */

export const ADMIN_TABS = [
  { id: 'overview', path: '/admin/overview', label: 'Home' },
  { id: 'fleet', path: '/admin/fleet', label: 'Devices & Servers' },
  { id: 'ddos', path: '/admin/ddos', label: 'Threat Intel' },
  { id: 'mitigation', path: '/admin/mitigation', label: 'Self-Healing' },
  { id: 'incidents', path: '/admin/incidents', label: 'Incidents & SLA' },
  { id: 'settings', path: '/admin/settings', label: 'Settings & Users' }
];

export const DEFAULT_POLICY = {
  rate_limit_per_10s: 20,
  syn_burst_threshold: 15,
  block_ttl_sec: 45,
  cooldown_sec: 15,
  firewall_mode: 'sandbox',
  protected_ports: [80, 443, 8080],
  whitelist_ips: [],
  watched_services: []
};

export const TIME_RANGES = [
  { seconds: -300, label: '5m' },
  { seconds: -900, label: '15m' },
  { seconds: -3600, label: '1h' },
  { seconds: -21600, label: '6h' }
];

export const INDIGO_PIE_PALETTE = [
  '#9FA8DA',
  '#7986CB',
  '#5C6BC0',
  '#3949AB',
  '#283593',
  '#1A237E'
];
