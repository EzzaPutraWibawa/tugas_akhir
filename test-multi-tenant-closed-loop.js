// Automated Test Suite: Multi-Company Centralized Monitoring, Dual-IP Mapping,
// Heartbeat Closed-Loop Policy Sync, Scoped Attack/Recovery & Enterprise Provisioning
const assert = require('node:assert');
const path = require('node:path');
const fs = require('node:fs');

const TEST_PORT = 3997;
const TMP_DB = path.join(__dirname, 'tmp_multi_tenant_test.db');
for (const ext of ['', '-wal', '-shm']) {
  if (fs.existsSync(TMP_DB + ext)) fs.unlinkSync(TMP_DB + ext);
}

process.env.PORT = TEST_PORT;
process.env.DISABLE_AUTO_START = 'true';
process.env.TURSO_DATABASE_URL = `file:${TMP_DB}`;
process.env.TURSO_AUTH_TOKEN = '';
process.env.ENABLE_TAILSCALE_BRIDGE = 'false';
process.env.ENABLE_BACKGROUND_WORKERS = 'false';

async function runMultiTenantTests() {
  console.log('================================================================');
  console.log('[ENTERPRISE] ServerPulse Multi-Company & Closed-Loop Self-Healing Suite');
  console.log('================================================================');

  const { app, initApp } = require('./server');
  await initApp();
  const server = await new Promise((resolve) => {
    const s = app.listen(TEST_PORT, () => resolve(s));
  });
  const baseUrl = `http://localhost:${TEST_PORT}`;

  try {
    // 1. Login Superadmin
    const loginRes = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'admin', password: process.env.ADMIN_DEFAULT_PASSWORD || 'admin123' })
    });
    assert.strictEqual(loginRes.status, 200);
    const { token: adminToken } = await loginRes.json();
    const adminHdr = { Authorization: `Bearer ${adminToken}`, 'Content-Type': 'application/json' };

    // 2. Register 2 servers across 2 distinct companies
    const srvARes = await fetch(`${baseUrl}/api/servers`, {
      method: 'POST',
      headers: adminHdr,
      body: JSON.stringify({
        company_name: 'PT Alpha Nusantara',
        name: 'Alpha Web Prod 01',
        type: 'agent',
        environment: 'production',
        closed_loop_mode: 'AUTO',
        defense_policy: { firewall_mode: 'sandbox', protected_ports: [80, 443] }
      })
    });
    assert.strictEqual(srvARes.status, 201);
    const srvA = await srvARes.json();

    const srvBRes = await fetch(`${baseUrl}/api/servers`, {
      method: 'POST',
      headers: adminHdr,
      body: JSON.stringify({
        company_name: 'CV Beta Solusi',
        name: 'Beta Core API',
        type: 'agent',
        environment: 'production',
        closed_loop_mode: 'AUTO'
      })
    });
    assert.strictEqual(srvBRes.status, 201);
    const srvB = await srvBRes.json();
    console.log('[OK] Test 1 Passed: Server lintas perusahaan terdaftar (PT Alpha & CV Beta)');

    // 3. Push Heartbeat metrics from different Public IPs & Private LAN IPs + verify Dual-IP & Policy Sync
    const hbARes = await fetch(`${baseUrl}/api/metrics`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${srvA.token}`,
        'Content-Type': 'application/json',
        'x-forwarded-for': '103.55.12.10'
      },
      body: JSON.stringify({ cpu_percent: 28.5, memory_percent: 42.1, private_ip: '10.10.1.5' })
    });
    assert.strictEqual(hbARes.status, 200);
    const hbA = await hbARes.json();
    assert.strictEqual(hbA.public_ip, '103.55.12.10');
    assert.strictEqual(hbA.private_ip, '10.10.1.5');
    assert.strictEqual(hbA.policy.closed_loop_mode, 'AUTO');

    const hbBRes = await fetch(`${baseUrl}/api/metrics`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${srvB.token}`,
        'Content-Type': 'application/json',
        'x-forwarded-for': '202.150.88.44'
      },
      body: JSON.stringify({ cpu_percent: 12.0, memory_percent: 31.0, private_ip: '192.168.50.20' })
    });
    assert.strictEqual(hbBRes.status, 200);
    console.log('[OK] Test 2 Passed: Dual-IP (Public IP & LAN IP) otomatis terpetakan tanpa bentrok');

    // 4. Update policy on Server A (MANUAL + Whitelist IP) & confirm next heartbeat syncs it
    const polRes = await fetch(`${baseUrl}/api/servers/${srvA.id}/policy`, {
      method: 'PUT',
      headers: adminHdr,
      body: JSON.stringify({
        closed_loop_mode: 'MANUAL',
        defense_policy: { rate_limit_per_10s: 35, block_ttl_sec: 90, whitelist_ips: ['10.10.1.99'], protected_ports: [80, 443, 8443] }
      })
    });
    assert.strictEqual(polRes.status, 200);

    const hbA2 = await (await fetch(`${baseUrl}/api/metrics`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${srvA.token}`, 'Content-Type': 'application/json', 'x-forwarded-for': '103.55.12.10' },
      body: JSON.stringify({ cpu_percent: 30, memory_percent: 43, private_ip: '10.10.1.5' })
    })).json();
    assert.strictEqual(hbA2.policy.closed_loop_mode, 'MANUAL');
    assert.strictEqual(hbA2.policy.rate_limit_per_10s, 35);
    assert(hbA2.policy.whitelist_ips.includes('10.10.1.99'));
    console.log('[OK] Test 3 Passed: Policy Sync Hub -> Agent bekerja via heartbeat response');

    // 5. Report attack ONLY on PT Alpha -> CV Beta must remain AMAN/NORMAL; then recover PT Alpha specifically
    const alertRes = await fetch(`${baseUrl}/api/node/alert`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${srvA.token}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        incident_id: 'NODE-ALPHA-1',
        attack_type: 'Layer 7 HTTP Request Flood',
        mitigation_level: 3,
        status: 'SELF_HEALED',
        attackers: [{ ip: '185.220.101.9', request_count: 140, device_os: 'Linux Desktop' }]
      })
    });
    assert.strictEqual(alertRes.status, 201);

    const fleet1 = await (await fetch(`${baseUrl}/api/servers`, { headers: adminHdr })).json();
    const rowA1 = fleet1.find(s => s.id === srvA.id);
    const rowB1 = fleet1.find(s => s.id === srvB.id);
    assert.strictEqual(rowA1.is_under_attack, true, 'Alpha server must be flagged under attack');
    assert.strictEqual(rowB1.is_under_attack, false, 'Beta server must stay unaffected/AMAN');

    const recRes = await fetch(`${baseUrl}/api/node/alert`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${srvA.token}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ status: 'NORMAL', mitigation_level: 0 })
    });
    assert.strictEqual(recRes.status, 200);
    const fleet2 = await (await fetch(`${baseUrl}/api/servers`, { headers: adminHdr })).json();
    assert.strictEqual(fleet2.find(s => s.id === srvA.id).is_under_attack, false);
    console.log('[OK] Test 4 Passed: Isolasi deteksi serangan & self-healing recovery per server akurat');

    // 6. RBAC Tenant Company Admin isolation test
    const createOp = await fetch(`${baseUrl}/api/auth/users`, {
      method: 'POST',
      headers: adminHdr,
      body: JSON.stringify({ username: 'it_alpha', password: 'alphaPass123', full_name: 'Admin IT Alpha', role: 'company_admin', company_scope: 'PT Alpha Nusantara' })
    });
    assert.strictEqual(createOp.status, 201);

    const opLogin = await (await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'it_alpha', password: 'alphaPass123' })
    })).json();
    const opHdr = { Authorization: `Bearer ${opLogin.token}` };

    const scopedFleet = await (await fetch(`${baseUrl}/api/servers`, { headers: opHdr })).json();
    assert(scopedFleet.every(s => s.company_name === 'PT Alpha Nusantara'), 'Tenant operator must ONLY see own company servers');
    const forbiddenCheck = await fetch(`${baseUrl}/api/servers/${srvB.id}/check`, { method: 'POST', headers: opHdr });
    assert.strictEqual(forbiddenCheck.status, 403, 'Tenant operator cannot inspect another company server');
    console.log('[OK] Test 5 Passed: Isolasi RBAC Multi-Tenant (company_admin vs superadmin)');

    // 7. Provisioning Kit & Install Script test
    const provRes = await fetch(`${baseUrl}/api/servers/${srvA.id}/provisioning`, { headers: adminHdr });
    assert.strictEqual(provRes.status, 200);
    const prov = await provRes.json();
    assert(prov.install_linux_service.includes('service=1'));
    assert(prov.cloud_init_yaml.includes('#cloud-config'));
    assert(prov.docker_compose_yaml.includes('serverpulse-agent'));

    const shRes = await fetch(`${baseUrl}/install.sh?token=${srvA.token}&service=1&firewall=iptables&ports=80,443`);
    const shText = await shRes.text();
    assert(shText.includes('serverpulse-agent.service') && shText.includes('--firewall-mode "iptables"'));
    console.log('[OK] Test 6 Passed: Enterprise Provisioning Kit (systemd, cloud-init, docker-compose) terverifikasi');

    // 8. Termux Authorized Fleet Tester script & endpoint check (skips external 3rd-party probes)
    const fleetShRes = await fetch(`${baseUrl}/attack-fleet.sh`);
    assert.strictEqual(fleetShRes.status, 200);
    const fleetShText = await fleetShRes.text();
    assert(fleetShText.includes('termux_fleet_tester.py'), '/attack-fleet.sh must invoke termux_fleet_tester.py');
    const targetsMatch = fleetShText.match(/TARGETS=\(([\s\S]*?)\)/);
    const targetsBlock = targetsMatch ? targetsMatch[1] : '';
    assert(!targetsBlock.includes('1.1.1.1') && !targetsBlock.includes('google.com'), 'TARGETS in /attack-fleet.sh must NEVER include external probes');

    const testerPyRes = await fetch(`${baseUrl}/agent/termux_fleet_tester.py`);
    assert.strictEqual(testerPyRes.status, 200);
    console.log('[OK] Test 7 Passed: /attack-fleet.sh & /agent/termux_fleet_tester.py aman tanpa probe eksternal');

    // 9. Public HTTPS cross-network /node-guard/ routing & /api/tailscale/status public_hub_url
    const pubFleetSh = await (await fetch(`${baseUrl}/attack-fleet.sh`, {
      headers: { 'x-forwarded-host': 'demo-hub.trycloudflare.com', 'x-forwarded-proto': 'https' }
    })).text();
    assert(pubFleetSh.includes(`/node-guard/${srvA.id}`), 'Public host /attack-fleet.sh must route remote agents through /node-guard/:id');
    const ngMissing = await fetch(`${baseUrl}/node-guard/probe-cloudflare`);
    assert.strictEqual(ngMissing.status, 404, '/node-guard/ must only allow registered agent servers');
    const tsJson = await (await fetch(`${baseUrl}/api/tailscale/status`)).json();
    assert('public_hub_url' in tsJson, '/api/tailscale/status must expose public_hub_url');
    console.log('[OK] Test 8 Passed: Routing publik HTTPS (/node-guard/:id & public_hub_url) aman & terverifikasi');

    console.log('\n[PASS] Multi-Company Enterprise Closed-Loop Tests: 8/8 PASSED!');
  } finally {
    try { server.close(); } catch (_) {}
    try { require('./db').getClient().close(); } catch (_) {}
    for (const ext of ['', '-wal', '-shm']) {
      try {
        if (fs.existsSync(TMP_DB + ext)) fs.unlinkSync(TMP_DB + ext);
      } catch (_) {}
    }
  }
}

runMultiTenantTests().then(() => process.exit(0)).catch((err) => {
  console.error('[FAIL] TEST GAGAL:', err);
  process.exit(1);
});
