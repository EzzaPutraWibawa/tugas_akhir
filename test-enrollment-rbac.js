const assert = require('node:assert');
const path = require('node:path');
const fs = require('node:fs');

const TEST_PORT = 3998;
const TMP_DB = path.join(__dirname, 'tmp_enroll_rbac_test.db');
for (const ext of ['', '-wal', '-shm']) {
  if (fs.existsSync(TMP_DB + ext)) fs.unlinkSync(TMP_DB + ext);
}

process.env.PORT = TEST_PORT;
process.env.DISABLE_AUTO_START = 'true';
process.env.TURSO_DATABASE_URL = `file:${TMP_DB}`;
process.env.TURSO_AUTH_TOKEN = '';
process.env.ENABLE_TAILSCALE_BRIDGE = 'false';
process.env.ENABLE_BACKGROUND_WORKERS = 'false';

async function runTests() {
  const { app, initApp } = require('./server');
  await initApp();
  const server = await new Promise((resolve) => {
    const s = app.listen(TEST_PORT, '127.0.0.1', () => resolve(s));
  });
  const baseUrl = `http://127.0.0.1:${TEST_PORT}`;

  try {
    console.log('================================================================');
    console.log('[ENROLL+RBAC] Auto-Enrollment & Read-Only Viewer RBAC Test Suite');
    console.log('================================================================');

    // 1. Unauthenticated GET /api/settings succeeds (200) and redacts secrets
    const anonSettingsRes = await fetch(`${baseUrl}/api/settings`);
    assert.strictEqual(anonSettingsRes.status, 200);
    const anonSettings = await anonSettingsRes.json();
    assert.ok(!anonSettings.enrollment_key, 'Unauthenticated GET /api/settings must redact enrollment_key');
    assert.ok(!anonSettings.telegram_bot_token, 'Unauthenticated GET /api/settings must redact telegram_bot_token');

    // 2. Superadmin login & inspect seeded enrollment_key
    const loginRes = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'admin', password: process.env.ADMIN_DEFAULT_PASSWORD || 'admin123' })
    });
    assert.strictEqual(loginRes.status, 200);
    const { token: adminToken } = await loginRes.json();
    const adminHdr = { Authorization: `Bearer ${adminToken}`, 'Content-Type': 'application/json' };

    const adminSettingsRes = await fetch(`${baseUrl}/api/settings`, { headers: adminHdr });
    assert.strictEqual(adminSettingsRes.status, 200);
    const adminSettings = await adminSettingsRes.json();
    assert.ok(
      typeof adminSettings.enrollment_key === 'string' && adminSettings.enrollment_key.startsWith('sp_enroll_'),
      'Superadmin must receive auto-seeded sp_enroll_ key'
    );
    const enrollKey = adminSettings.enrollment_key;

    // 3. Enrollment rejects invalid key with 403
    const badEnrollRes = await fetch(`${baseUrl}/api/node/enroll`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ enroll_key: 'wrong_key', name: 'Bad-Node', company_name: 'PT Maju' })
    });
    assert.strictEqual(badEnrollRes.status, 403);

    // 4. First enrollment creates agent node (201), second re-enrolls idempotently (200)
    const enrollRes = await fetch(`${baseUrl}/api/node/enroll`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        enroll_key: enrollKey,
        name: 'Client-Web-01',
        company_name: 'PT Maju',
        environment: 'production'
      })
    });
    assert.strictEqual(enrollRes.status, 201);
    const enrolled = await enrollRes.json();
    assert.strictEqual(enrolled.success, true);
    assert.strictEqual(enrolled.company_name, 'PT Maju');
    assert.ok(enrolled.server_id && enrolled.token, 'Enrollment must return server_id and token');

    const reEnrollRes = await fetch(`${baseUrl}/api/node/enroll`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        enroll_key: enrollKey,
        name: 'Client-Web-01',
        company_name: 'PT Maju',
        environment: 'production'
      })
    });
    assert.strictEqual(reEnrollRes.status, 200);
    const reEnrolled = await reEnrollRes.json();
    assert.strictEqual(reEnrolled.server_id, enrolled.server_id);
    assert.strictEqual(reEnrolled.re_enrolled, true);

    // Enroll a second company node to verify tenant isolation for viewer
    const otherEnrollRes = await fetch(`${baseUrl}/api/node/enroll`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ enroll_key: enrollKey, name: 'Other-Web-01', company_name: 'PT Sebelah' })
    });
    assert.strictEqual(otherEnrollRes.status, 201);

    // 5. Dynamic install.sh renders enrollment & systemd hardening (chmod 700 / chmod 600)
    const shRes = await fetch(`${baseUrl}/install.sh?enroll_key=TEST_EKEY&company=PT_Maju&service=1`);
    assert.strictEqual(shRes.status, 200);
    const shText = await shRes.text();
    assert.ok(shText.includes('/api/node/enroll'), 'install.sh must call /api/node/enroll when enroll_key is set');
    assert.ok(shText.includes('chmod 700') && shText.includes('chmod 600'), 'install.sh must harden permissions');

    // 6. Create viewer user scoped to PT Maju
    const createViewerRes = await fetch(`${baseUrl}/api/auth/users`, {
      method: 'POST',
      headers: adminHdr,
      body: JSON.stringify({
        username: 'client_maju',
        password: 'ViewerPass123!',
        display_name: 'Client PT Maju',
        role: 'viewer',
        company_scope: 'PT Maju'
      })
    });
    assert.strictEqual(createViewerRes.status, 201);

    const viewerLoginRes = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'client_maju', password: 'ViewerPass123!' })
    });
    assert.strictEqual(viewerLoginRes.status, 200);
    const viewerAuth = await viewerLoginRes.json();
    assert.strictEqual(viewerAuth.user.role, 'viewer');
    const viewerHdr = { Authorization: `Bearer ${viewerAuth.token}`, 'Content-Type': 'application/json' };

    // 7. Viewer can read scoped servers & incidents, but settings redact secrets
    const viewerServersRes = await fetch(`${baseUrl}/api/servers`, { headers: viewerHdr });
    assert.strictEqual(viewerServersRes.status, 200);
    const viewerServers = await viewerServersRes.json();
    assert.ok(viewerServers.some((s) => s.id === enrolled.server_id), 'Viewer must see own company server');
    assert.ok(viewerServers.every((s) => s.company_name === 'PT Maju'), 'Viewer must only see PT Maju servers');

    const viewerIncRes = await fetch(`${baseUrl}/api/incidents`, { headers: viewerHdr });
    assert.strictEqual(viewerIncRes.status, 200);

    const viewerSettingsRes = await fetch(`${baseUrl}/api/settings`, { headers: viewerHdr });
    assert.strictEqual(viewerSettingsRes.status, 200);
    const viewerSettings = await viewerSettingsRes.json();
    assert.ok(!viewerSettings.enrollment_key, 'Viewer must not see enrollment_key');

    // 8. Viewer blocked (403) from all mutating & provisioning endpoints
    const blockedRequests = [
      ['POST', '/api/servers', { name: 'Inject', type: 'agent' }],
      ['PUT', `/api/servers/${enrolled.server_id}/policy`, { rate_limit_per_10s: 99 }],
      ['GET', `/api/servers/${enrolled.server_id}/provisioning`, null],
      ['DELETE', `/api/servers/${enrolled.server_id}`, null],
      ['POST', '/api/ddos/mitigate', { ip: '1.2.3.4' }],
      ['POST', '/api/ddos/reset', {}],
      ['POST', '/api/alerts/test', {}],
      ['POST', '/api/settings', { cpu_threshold: 50 }],
      ['POST', '/api/settings/enrollment-key/rotate', {}],
      ['POST', '/api/auth/users', { username: 'rogue', password: 'x' }]
    ];
    for (const [method, endpoint, body] of blockedRequests) {
      const r = await fetch(`${baseUrl}${endpoint}`, {
        method,
        headers: viewerHdr,
        body: body ? JSON.stringify(body) : undefined
      });
      assert.strictEqual(r.status, 403, `Viewer ${method} ${endpoint} must return 403 (got ${r.status})`);
    }

    // 8b. Multi-tenant analytics & Netdata isolation check (no global/host leak to viewer)
    const incCreateRes = await fetch(`${baseUrl}/api/ddos/incident`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        server_id: 'local-host',
        attack_type: 'Layer 7 Flood Isolation Probe',
        mitigation_level: 3,
        status: 'SELF_HEALED',
        attackers: [{ ip: '203.0.113.55', request_count: 50, device_os: 'Android 14', target_port: 443 }]
      })
    });
    assert.strictEqual(incCreateRes.status, 201);

    const createEmptyViewer = await fetch(`${baseUrl}/api/auth/users`, {
      method: 'POST',
      headers: adminHdr,
      body: JSON.stringify({
        username: 'client_kosong',
        password: 'ViewerPass123!',
        display_name: 'Client Kosong',
        role: 'viewer',
        company_scope: 'PT_Kosong'
      })
    });
    assert.strictEqual(createEmptyViewer.status, 201);

    const emptyLoginRes = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'client_kosong', password: 'ViewerPass123!' })
    });
    const emptyAuth = await emptyLoginRes.json();
    const emptyHdr = { Authorization: `Bearer ${emptyAuth.token}` };

    const [emptyStats, emptyEval, emptyDev, emptyLive, emptyHist, crossHostLive] = await Promise.all([
      fetch(`${baseUrl}/api/ddos/stats`, { headers: emptyHdr }).then((r) => r.json()),
      fetch(`${baseUrl}/api/ddos/evaluation-summary`, { headers: emptyHdr }).then((r) => r.json()),
      fetch(`${baseUrl}/api/ddos/device-stats`, { headers: emptyHdr }).then((r) => r.json()),
      fetch(`${baseUrl}/api/netdata/live`, { headers: emptyHdr }).then((r) => r.json()),
      fetch(`${baseUrl}/api/netdata/history`, { headers: emptyHdr }).then((r) => r.json()),
      fetch(`${baseUrl}/api/netdata/live?server_id=local-host`, { headers: viewerHdr }).then((r) => r.json())
    ]);
    assert.strictEqual(emptyStats.total_incidents, 0, 'Empty tenant must not see global incidents count');
    assert.strictEqual(emptyEval.total_incidents, 0, 'Empty tenant evaluation summary must be 0');
    assert.strictEqual(emptyDev.total, 0, 'Empty tenant device stats total must be 0');
    assert.strictEqual(emptyLive.host_info.online, false, 'Empty tenant must not receive central VPS Netdata');
    assert.deepStrictEqual(emptyHist.labels, [], 'Empty tenant must receive empty telemetry history');
    assert.strictEqual(crossHostLive.host_info.online, false, 'Scoped viewer must not query local-host Netdata');

    // 9b. Admin profile photo upload & viewer 403 check
    const tinyPng = 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==';
    const profRes = await fetch(`${baseUrl}/api/auth/profile`, {
      method: 'POST',
      headers: adminHdr,
      body: JSON.stringify({ avatar_url: tinyPng })
    });
    assert.strictEqual(profRes.status, 200);
    const profJson = await profRes.json();
    assert.strictEqual(profJson.user.avatar_url, tinyPng);

    const meRes = await fetch(`${baseUrl}/api/auth/me`, { headers: adminHdr });
    const meJson = await meRes.json();
    assert.strictEqual(meJson.user.avatar_url, tinyPng);

    const viewerProfRes = await fetch(`${baseUrl}/api/auth/profile`, {
      method: 'POST',
      headers: viewerHdr,
      body: JSON.stringify({ avatar_url: tinyPng })
    });
    assert.strictEqual(viewerProfRes.status, 403);

    // 9. Superadmin can rotate enrollment_key and old key immediately fails
    const rotateRes = await fetch(`${baseUrl}/api/settings/enrollment-key/rotate`, {
      method: 'POST',
      headers: adminHdr
    });
    assert.strictEqual(rotateRes.status, 200);
    const rotated = await rotateRes.json();
    assert.ok(rotated.enrollment_key && rotated.enrollment_key !== enrollKey, 'Rotated key must differ');

    const oldKeyRes = await fetch(`${baseUrl}/api/node/enroll`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ enroll_key: enrollKey, name: 'Stale-Node', company_name: 'PT Maju' })
    });
    assert.strictEqual(oldKeyRes.status, 403);

    console.log('[PASS] All Auto-Enrollment & Read-Only Viewer RBAC assertions succeeded.');
  } finally {
    try { await new Promise((resolve) => server.close(resolve)); } catch (_) {}
    try { require('./db').getClient().close(); } catch (_) {}
    for (const ext of ['', '-wal', '-shm']) {
      try {
        if (fs.existsSync(TMP_DB + ext)) fs.unlinkSync(TMP_DB + ext);
      } catch (_) {}
    }
  }
}

runTests().then(() => process.exit(0)).catch((err) => {
  console.error('[FAIL]', err);
  process.exit(1);
});
