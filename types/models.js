/**
 * Domain models and shared constants for ServerPulse Backend.
 * @module types/models
 */

/**
 * @typedef {Object} DefensePolicy
 * @property {number} rate_limit_per_10s
 * @property {number} syn_burst_threshold
 * @property {number} block_ttl_sec
 * @property {number} cooldown_sec
 * @property {'sandbox'|'auto'|'iptables'|'ufw'|'netsh'} firewall_mode
 * @property {number[]} protected_ports
 * @property {string[]} whitelist_ips
 */

/**
 * @typedef {Object} ServerNode
 * @property {string} id
 * @property {string} name
 * @property {'local-host'|'probe'|'agent'} type
 * @property {string} target
 * @property {string} probe_type
 * @property {string|null} token
 * @property {string} status
 * @property {number|null} last_heartbeat
 * @property {number} created_at
 * @property {string|null} os_info
 * @property {string} tags
 * @property {string} netdata_url
 * @property {string} company_name
 * @property {string} environment
 * @property {string} public_ip
 * @property {string} private_ip
 * @property {'AUTO'|'MANUAL'|'MONITOR_ONLY'} closed_loop_mode
 * @property {string|DefensePolicy} defense_policy
 */

/**
 * @typedef {Object} AdminUser
 * @property {number} id
 * @property {string} username
 * @property {string} full_name
 * @property {'superadmin'|'company_admin'|'viewer'} role
 * @property {string} company_scope
 * @property {number|null} last_login
 */

/**
 * @typedef {Object} AttackerProfile
 * @property {string} incident_id
 * @property {string} server_id
 * @property {string} ip_address
 * @property {string} country
 * @property {string} country_code
 * @property {string} isp
 * @property {number} request_count
 * @property {string} attack_vector
 * @property {string} user_agent
 * @property {string} device_os
 * @property {string} device_type
 * @property {number} target_port
 * @property {string} action_taken
 */

const DEFAULT_DEFENSE_POLICY = {
  rate_limit_per_10s: 20,
  syn_burst_threshold: 15,
  block_ttl_sec: 45,
  cooldown_sec: 15,
  firewall_mode: 'sandbox',
  protected_ports: [80, 443, 8080],
  whitelist_ips: [],
  watched_services: []
};

const DEFAULT_SETTINGS = [
  ['alert_cpu_threshold', '85'],
  ['alert_ram_threshold', '90'],
  ['alert_disk_threshold', '90'],
  ['telegram_bot_token', ''],
  ['telegram_chat_id', ''],
  ['discord_webhook_url', ''],
  ['probe_interval_seconds', '10'],
  ['offline_timeout_seconds', '25'],
  ['closed_loop_mode', 'auto'],
  ['netdata_host', 'http://localhost:19999'],
  ['gemini_api_key', ''],
  ['enrollment_key', '']
];

module.exports = {
  DEFAULT_DEFENSE_POLICY,
  DEFAULT_SETTINGS
};
