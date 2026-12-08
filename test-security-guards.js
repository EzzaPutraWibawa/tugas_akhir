const assert = require('node:assert');
const path = require('node:path');

const TEST_PORT = 3992;
process.env.PORT = TEST_PORT;
process.env.TURSO_DATABASE_URL = `file:${path.join(__dirname, 'tmp_guards_test.db')}`;
process.env.TURSO_AUTH_TOKEN = '';
process.env.ENABLE_BACKGROUND_WORKERS = 'false';
process.env.ENABLE_TAILSCALE_BRIDGE = 'false';

const { inspectWebRequest } = require('./utils/threatPatterns');
const { parseSshAuthLogs, extractAcceptedSshIps } = require('./services/sshMonitorService');
const AnsibleRunner = require('./services/ansible_runner');

async function runSecurityGuardsTest() {
  console.log('====================================================');
  console.log('[WAF+SSH] ServerPulse Non-DDoS Security Guards Test');
  console.log('====================================================');

  // 1. Pure threat pattern checks
  assert.strictEqual(inspectWebRequest('/').matched, false);
  assert.strictEqual(inspectWebRequest('/api/target').matched, false);
  assert.strictEqual(inspectWebRequest('/.env').category, 'SENSITIVE_RECON');
  assert.strictEqual(inspectWebRequest("/api/target?q=' OR 1=1").category, 'SQL_INJECTION');
  assert.strictEqual(inspectWebRequest('/api/target?name=<script>alert(1)</script>').category, 'XSS_INJECTION');
  assert.strictEqual(inspectWebRequest('/api/target?file=../../etc/passwd').category, 'PATH_TRAVERSAL');
  assert.strictEqual(inspectWebRequest('/api/target?promo=slot-gacor').category, 'JUDOL_SPAM');
  console.log('[OK] Test 1 Passed: Threat pattern detector classifies recon, SQLi, XSS, traversal, and judol spam');

  // 2. SSH journalctl/auth parser check
  const sampleSsh = [
    'Dec 08 17:38:42 ServerPulse sshd[9763]: Invalid user admin from 23.145.244.224 port 41100',
    'Dec 08 17:38:42 ServerPulse sshd[9765]: Invalid user admin from 23.145.244.224 port 41122',
    'Dec 08 17:38:43 ServerPulse sshd[9767]: Invalid user root from 23.145.244.224 port 41144',
    'Dec 08 17:38:43 ServerPulse sshd[9770]: Failed password for invalid user pi from 23.145.244.224 port 41168',
    'Dec 08 17:38:43 ServerPulse sshd[9772]: Invalid user ftp from 23.145.244.224 port 41186',
    'Dec 08 17:42:42 ServerPulse sshd[10033]: Accepted publickey for Ezza from 182.253.52.205 port 7085 ssh2'
  ].join('\n');
  const sshOffenders = parseSshAuthLogs(sampleSsh, 5);
  assert.strictEqual(sshOffenders.length, 1);
  assert.strictEqual(sshOffenders[0].ip, '23.145.244.224');
  assert.strictEqual(sshOffenders[0].attempts, 5);
  const trusted = extractAcceptedSshIps(sampleSsh);
  assert.strictEqual(trusted.has('182.253.52.205'), true);
  assert.strictEqual(trusted.has('23.145.244.224'), false);
  const cmdL4 = AnsibleRunner.buildPlaybookCommand('playbook_l4.yml', '70.153.26.64', { sshBlockIp: '23.145.244.224' });
  assert(cmdL4.includes('ssh_block_ip=23.145.244.224') || cmdL4.includes('"ssh_block_ip":"23.145.244.224"'));
  const cmdBad = AnsibleRunner.buildPlaybookCommand('playbook_l7.yml', '70.153.26.64', { wafBlockIp: 'not-an-ip;rm -rf' });
  assert(!cmdBad.includes('waf_block_ip'));
  console.log('[OK] Test 2 Passed: SSH parser, trusted session whitelist, and Ansible IP sanitizer verified');

  // 3. Live Express WAF HTTP 403 + SQLite logging
  const srv = require('./server.js');
  await srv.ready;
  const baseUrl = `http://localhost:${TEST_PORT}`;

  const healthRes = await fetch(`${baseUrl}/api/health`);
  assert.strictEqual(healthRes.status, 200);

  const reconRes = await fetch(`${baseUrl}/.env`);
  assert.strictEqual(reconRes.status, 403);
  const reconData = await reconRes.json();
  assert.strictEqual(reconData.status, 'BLOCKED_WAF_L7');
  assert.strictEqual(reconData.category, 'SENSITIVE_RECON');

  const judolRes = await fetch(`${baseUrl}/api/target?promo=slot-gacor`);
  assert.strictEqual(judolRes.status, 403);
  const judolData = await judolRes.json();
  assert.strictEqual(judolData.category, 'JUDOL_SPAM');

  const sqliRes = await fetch(`${baseUrl}/api/target?id=${encodeURIComponent("1 UNION SELECT password FROM admin_users")}`);
  assert.strictEqual(sqliRes.status, 403);
  const sqliData = await sqliRes.json();
  assert.strictEqual(sqliData.category, 'SQL_INJECTION');

  await new Promise((r) => setTimeout(r, 250));
  const DB = require('./repositories');
  const incs = await DB.getDdosIncidents(10);
  assert(incs.some((i) => i.incident_id.startsWith('WAF-')), 'WAF incident must be logged in ddos_incidents');
  console.log('[OK] Test 3 Passed: Express WAF blocked recon, SQLi, and judol spam with HTTP 403 and logged WAF incident');

  console.log('\n[PASS] Security Guards Test Suite: 3/3 PASSED');
  process.exit(0);
}

runSecurityGuardsTest().catch((err) => {
  console.error('\n[FAIL]', err);
  process.exit(1);
});
