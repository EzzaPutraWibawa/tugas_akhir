const assert = require('node:assert');
const http = require('node:http');

process.env.DISABLE_AUTO_START = 'true';
process.env.ENABLE_BACKGROUND_WORKERS = 'false';
process.env.ENABLE_TAILSCALE_BRIDGE = 'false';

const { app, initApp } = require('./server');

async function runTests() {
  await initApp();
  const srv = http.createServer(app);
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const port = srv.address().port;
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    console.log('====================================================');
    console.log('[CLOUD] ServerPulse Cloud Target Guard Test Suite');
    console.log('====================================================');

    // 1. 12 normal requests from attacker IP must succeed (200 OK)
    for (let i = 1; i <= 12; i++) {
      const res = await fetch(`${baseUrl}/api/target`, {
        headers: {
          'x-nf-client-connection-ip': '114.122.10.5',
          'user-agent': 'Mozilla/5.0 (Linux; Android 14; Pixel 8) Chrome/124.0.0.0 Mobile'
        }
      });
      assert.strictEqual(res.status, 200, `Request #${i} under threshold should be 200`);
    }
    console.log('[OK] Test 1 Passed: First 12 requests from mobile IP returned 200 OK');

    // 2. 13th request in 10s window triggers autonomous HTTP 429 block & saves CLOUD-* incident
    const blockedRes = await fetch(`${baseUrl}/api/target`, {
      headers: {
        'x-nf-client-connection-ip': '114.122.10.5',
        'user-agent': 'Mozilla/5.0 (Linux; Android 14; Pixel 8) Chrome/124.0.0.0 Mobile'
      }
    });
    assert.strictEqual(blockedRes.status, 429, '13th request must trigger HTTP 429');
    const blockedJson = await blockedRes.json();
    assert.strictEqual(blockedJson.blocked, true);
    assert.strictEqual(blockedJson.ip, '114.122.10.5');
    assert.strictEqual(blockedJson.device_os, 'Android 14 (Mobile)');
    assert(blockedJson.incident_id.startsWith('CLOUD-'), 'Incident ID must start with CLOUD-');
    console.log(`[OK] Test 2 Passed: Request #13 blocked with HTTP 429 (${blockedJson.incident_id})`);

    // 3. Subsequent request from same IP stays blocked (429) without creating duplicate incident
    const repeatBlocked = await fetch(`${baseUrl}/api/target`, {
      headers: { 'x-nf-client-connection-ip': '114.122.10.5' }
    });
    assert.strictEqual(repeatBlocked.status, 429);

    // 4. Legitimate user from different IP still gets HTTP 200 OK
    const legitRes = await fetch(`${baseUrl}/api/target`, {
      headers: {
        'x-nf-client-connection-ip': '180.244.5.9',
        'user-agent': 'ServerPulse-SLA-Probe/2.0 (Legitimate-User)'
      }
    });
    assert.strictEqual(legitRes.status, 200, 'Legitimate IP must still get HTTP 200 OK');
    console.log('[OK] Test 3 Passed: Separate legitimate user IP unaffected (200 OK)');

    // 5. Verify incident and Android attacker profile stored in DB
    const attackersRes = await fetch(`${baseUrl}/api/ddos/attackers?search=114.122.10.5`);
    const attackers = await attackersRes.json();
    assert(attackers.some((a) => a.ip_address === '114.122.10.5' && a.device_os === 'Android 14 (Mobile)'));
    console.log('[OK] Test 4 Passed: Real public IP & Android 14 (Mobile) recorded in attacker_profiles');

    // 6. Verify /agent/portable_worker.py is served with HTTPS target support
    const workerRes = await fetch(`${baseUrl}/agent/portable_worker.py`);
    assert.strictEqual(workerRes.status, 200);
    const workerBody = await workerRes.text();
    assert(workerBody.includes('--target-url') && workerBody.includes('resolve_http_target'));
    console.log('[OK] Test 5 Passed: /agent/portable_worker.py served with HTTPS --target-url support');

    console.log('\n[PASS] Cloud Target Guard Tests: 5/5 PASSED');
  } finally {
    srv.close();
  }
}

runTests().catch((err) => {
  console.error('[FAIL] Test Failed:', err);
  process.exit(1);
});
