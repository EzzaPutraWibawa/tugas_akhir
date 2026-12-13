const assert = require('node:assert');
const path = require('node:path');
const fs = require('node:fs');
const { spawnSync } = require('node:child_process');

const TEST_PORT = 3994;
const TMP_DB = path.join(__dirname, 'tmp_watchdog_test.db');
for (const ext of ['', '-wal', '-shm']) {
  if (fs.existsSync(TMP_DB + ext)) fs.unlinkSync(TMP_DB + ext);
}

process.env.PORT = TEST_PORT;
process.env.DISABLE_AUTO_START = 'true';
process.env.TURSO_DATABASE_URL = `file:${TMP_DB}`;
process.env.TURSO_AUTH_TOKEN = '';
process.env.ENABLE_TAILSCALE_BRIDGE = 'false';
process.env.ENABLE_BACKGROUND_WORKERS = 'false';

function runPythonWatchdogUnitTests() {
  const pyCode = `
import sys
sys.path.insert(0, 'agent')
from core.service_watchdog import ServiceWatchdog

w = ServiceWatchdog(restart_cooldown_sec=20, max_failures=2, pause_sec=60)
w.sync(['nginx', 'bad; rm -rf /', 'mariadb'], 'AUTO')
assert w.watched_services == ['nginx', 'mariadb'], f'Sanitizer failed: {w.watched_services}'

state = {'nginx': False, 'mariadb': True}
w._is_active = lambda s: state.get(s, False)
def mock_restart(s):
    state[s] = True
    return True, 350
w._restart_service = mock_restart

statuses, events = w.check_and_heal()
assert statuses == {'nginx': 'active', 'mariadb': 'active'}, f'Unexpected statuses: {statuses}'
assert len(events) == 1 and events[0]['event'] == 'SERVICE_AUTO_RESTARTED', f'Unexpected events: {events}'
assert events[0]['recovery_ms'] == 350

# Manual mode emits SERVICE_DOWN without restarting
w.sync(['nginx'], 'MANUAL')
state['nginx'] = False
statuses2, events2 = w.check_and_heal()
assert statuses2['nginx'] == 'inactive'
assert len(events2) == 1 and events2[0]['event'] == 'SERVICE_DOWN'

# Manual recovery transitions to SERVICE_RECOVERED
state['nginx'] = True
statuses3, events3 = w.check_and_heal()
assert statuses3['nginx'] == 'active'
assert len(events3) == 1 and events3[0]['event'] == 'SERVICE_RECOVERED'
print('PY_WATCHDOG_OK')
`;
  const res = spawnSync('python', ['-c', pyCode], { cwd: __dirname, encoding: 'utf8' });
  assert.strictEqual(res.status, 0, `Python unit test failed: ${res.stderr || res.stdout}`);
  assert.ok(res.stdout.includes('PY_WATCHDOG_OK'), 'Expected PY_WATCHDOG_OK');
  console.log('[OK] Test 1 Passed: Python ServiceWatchdog sanitizer, AUTO restart, and MANUAL recovery verified');
}

async function runTests() {
  console.log('================================================================');
  console.log('[WATCHDOG] Service Watchdog & Process Crash Self-Healing Suite');
  console.log('================================================================');

  runPythonWatchdogUnitTests();

  const { app, initApp } = require('./server');
  await initApp();
  const server = await new Promise((resolve) => {
    const s = app.listen(TEST_PORT, '127.0.0.1', () => resolve(s));
  });
  const baseUrl = `http://127.0.0.1:${TEST_PORT}`;

  try {
    // 2. Verify bundled /agent/agent.py includes ServiceWatchdog
    const agentBundle = await (await fetch(`${baseUrl}/agent/agent.py`)).text();
    assert.ok(agentBundle.includes('class ServiceWatchdog'), 'Bundled agent.py must embed ServiceWatchdog');
    console.log('[OK] Test 2 Passed: Bundled /agent/agent.py includes ServiceWatchdog');

    // 3. Login superadmin, create agent server, and save watched_services policy
    const loginRes = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'admin', password: process.env.ADMIN_DEFAULT_PASSWORD || 'admin123' })
    });
    assert.strictEqual(loginRes.status, 200);
    const { token: adminToken } = await loginRes.json();
    const adminHdr = { Authorization: `Bearer ${adminToken}`, 'Content-Type': 'application/json' };

    const srvRes = await fetch(`${baseUrl}/api/servers`, {
      method: 'POST',
      headers: adminHdr,
      body: JSON.stringify({ name: 'Watchdog-Node-01', type: 'agent', company_name: 'PT Watchdog' })
    });
    assert.strictEqual(srvRes.status, 201);
    const srv = await srvRes.json();

    const polRes = await fetch(`${baseUrl}/api/servers/${srv.id}/policy`, {
      method: 'PUT',
      headers: adminHdr,
      body: JSON.stringify({
        closed_loop_mode: 'AUTO',
        defense_policy: { watched_services: ['nginx', 'bad; whoami', 'mariadb'] }
      })
    });
    assert.strictEqual(polRes.status, 200);
    const polData = await polRes.json();
    assert.deepStrictEqual(polData.server.defense_policy.watched_services, ['nginx', 'mariadb']);

    // 4. Agent heartbeat receives watched_services in policy sync
    const metricsRes = await fetch(`${baseUrl}/api/metrics`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${srv.token}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        cpu_percent: 12.4,
        memory_percent: 45.1,
        os_info: { watched_services: ['nginx', 'mariadb'], service_statuses: { nginx: 'active', mariadb: 'active' } }
      })
    });
    assert.strictEqual(metricsRes.status, 200);
    const metricsJson = await metricsRes.json();
    assert.deepStrictEqual(metricsJson.policy.watched_services, ['nginx', 'mariadb']);
    console.log('[OK] Test 3 Passed: Policy sync & watched_services sanitization verified');

    // 5. Agent posts SERVICE_AUTO_RESTARTED, SERVICE_DOWN, and SERVICE_RECOVERED
    const autoHealRes = await fetch(`${baseUrl}/api/node/alert`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${srv.token}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        category: 'service_watchdog',
        service: 'nginx',
        event: 'SERVICE_AUTO_RESTARTED',
        recovery_ms: 420,
        details: "Layanan 'nginx' crash terdeteksi dan otomatis di-restart dalam 420 ms."
      })
    });
    assert.strictEqual(autoHealRes.status, 200);

    const downRes = await fetch(`${baseUrl}/api/node/alert`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${srv.token}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        category: 'service_watchdog',
        service: 'mariadb',
        event: 'SERVICE_DOWN',
        details: "Layanan 'mariadb' mati/inactive."
      })
    });
    assert.strictEqual(downRes.status, 201);

    const recRes = await fetch(`${baseUrl}/api/node/alert`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${srv.token}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        category: 'service_watchdog',
        service: 'mariadb',
        event: 'SERVICE_RECOVERED',
        details: "Layanan 'mariadb' kembali aktif normal."
      })
    });
    assert.strictEqual(recRes.status, 200);

    const incRes = await fetch(`${baseUrl}/api/incidents`, { headers: adminHdr });
    assert.strictEqual(incRes.status, 200);
    const incidents = await incRes.json();
    assert.ok(incidents.some((i) => i.server_id === srv.id && i.event_type === 'service_auto_restarted'));
    const resolvedDown = incidents.find((i) => i.server_id === srv.id && i.event_type === 'service_down');
    assert.ok(resolvedDown && resolvedDown.resolved_at, 'service_down must resolve on SERVICE_RECOVERED');
    console.log('[OK] Test 4 Passed: Service watchdog auto-restart & availability SLA incidents recorded');

    console.log('\n[PASS] Service Watchdog Test Suite: 4/4 PASSED!');
  } finally {
    try { await new Promise((resolve) => server.close(resolve)); } catch (_) {}
    try { require('./db').getClient().close(); } catch (_) {}
    await new Promise((r) => setTimeout(r, 150));
    for (const ext of ['', '-wal', '-shm']) {
      try {
        if (fs.existsSync(TMP_DB + ext)) fs.unlinkSync(TMP_DB + ext);
      } catch (_) {}
    }
  }
}

runTests().then(() => {
  setTimeout(() => process.exit(0), 50);
}).catch((err) => {
  console.error('[FAIL]', err);
  process.exit(1);
});
