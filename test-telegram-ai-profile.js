const assert = require('node:assert');
const http = require('node:http');
const path = require('node:path');
const fs = require('node:fs');

const TMP_DB = path.join(__dirname, 'tmp_tg_ai_profile_test.db');
for (const ext of ['', '-wal', '-shm']) {
  if (fs.existsSync(TMP_DB + ext)) fs.unlinkSync(TMP_DB + ext);
}

process.env.DISABLE_AUTO_START = 'true';
process.env.ENABLE_BACKGROUND_WORKERS = 'false';
process.env.ENABLE_TAILSCALE_BRIDGE = 'false';
process.env.TURSO_DATABASE_URL = `file:${TMP_DB}`;
process.env.TURSO_AUTH_TOKEN = '';
process.env.TELEGRAM_BOT_TOKEN = '';
process.env.TELEGRAM_CHAT_ID = '';
process.env.GEMINI_API_KEY = '';

const { app, initApp } = require('./server');
const DB = require('./repositories');
const TelegramBot = require('./services/telegram_bot');
const { BOT_COMMANDS, normalizeIncomingCommand, MAIN_REPLY_KEYBOARD } = require('./utils/telegramMenus');
const { analyzeIncident, buildRuleBasedSummary } = require('./services/ai_analyst');
const { buildIncidentsCsv, buildAttackersCsv } = require('./utils/csvExporter');

function cleanupDb() {
  for (const ext of ['', '-wal', '-shm']) {
    if (fs.existsSync(TMP_DB + ext)) {
      try { fs.unlinkSync(TMP_DB + ext); } catch (_) {}
    }
  }
}

async function runTests() {
  let srv;
  try {
    console.log('================================================================');
    console.log('[GAP-SUITE] Telegram Bot, AI Analyst, Admin Profile & CSV Tests');
    console.log('================================================================');

    await initApp();
    srv = http.createServer(app);
    await new Promise((r) => srv.listen(0, '127.0.0.1', r));
    const baseUrl = `http://127.0.0.1:${srv.address().port}`;

    // 1. Telegram Menu Registry & 2-Way Command Routing (Offline)
    assert.strictEqual(BOT_COMMANDS.length, 8, 'Harus ada 8 slash command Telegram terdaftar');
    const quickButtons = (MAIN_REPLY_KEYBOARD.keyboard || []).flat().map((b) => normalizeIncomingCommand(b.text));
    for (const entry of BOT_COMMANDS) {
      assert.ok(
        quickButtons.includes(`/${entry.command}`) || (entry.command === 'mitigate' && quickButtons.includes('/mitigate 3')),
        `Command /${entry.command} harus dipetakan pada keyboard cepat`
      );
    }

    await DB.setSetting('telegram_bot_token', '');
    await DB.setSetting('telegram_chat_id', '777888999');

    const denied = await TelegramBot.handleCommand('/status', '111222333', '');
    assert.ok(denied.includes('Akses ditolak'), 'Chat ID asing harus ditolak');

    const helpReply = await TelegramBot.handleCommand('/help', '777888999', '');
    const statusReply = await TelegramBot.handleCommand('/status', '777888999', '');
    const nodesReply = await TelegramBot.handleCommand('/nodes', '777888999', '');
    const threatsReply = await TelegramBot.handleCommand('/threats', '777888999', '');
    const slaReply = await TelegramBot.handleCommand('/sla', '777888999', '');
    const settingsReply = await TelegramBot.handleCommand('/settings', '777888999', '');
    const mitigateReply = await TelegramBot.handleCommand('/mitigate 3', '777888999', '');
    const recoverReply = await TelegramBot.handleCommand('/recover', '777888999', '');

    assert.ok(helpReply.includes('ServerPulse Cyber-SOC Telegram'));
    assert.ok(statusReply.includes('[STATUS]'));
    assert.ok(nodesReply.includes('[NODES]'));
    assert.ok(threatsReply.includes('[THREATS]'));
    assert.ok(slaReply.includes('[SLA]'));
    assert.ok(settingsReply.includes('[SETTINGS]'));
    assert.ok(mitigateReply.includes('[MITIGATED]'));
    assert.ok(recoverReply.includes('[RECOVERED]'));
    console.log('[OK] Test 1 Passed: Telegram Bot 8 commands & Chat ID ACL verified offline');

    // 2. AI Incident Analyst Rule-Based Fallback
    const directSummary = buildRuleBasedSummary({
      incidentId: 'INC-AI-01',
      attackType: 'HTTP Flood L7',
      level: 3,
      alarmName: 'ddos_l7_http_req_flood',
      playbook: 'playbook_l7.yml',
      attackers: [{ ip_address: '203.0.113.10', request_count: 140, device_os: 'Linux' }],
      mttmMs: 280
    });
    assert.ok(directSummary.includes('[Rule-Based Forensic]'));
    assert.ok(directSummary.includes('203.0.113.10'));

    const aiRes = await analyzeIncident({
      incidentId: 'INC-AI-02',
      attackType: 'TCP SYN Flood',
      level: 2,
      alarmName: 'ddos_l4_tcp_syn_flood',
      playbook: 'playbook_l4.yml',
      attackers: [{ ip_address: '198.51.100.7', request_count: 90, device_os: 'Windows' }],
      mttmMs: 310
    });
    assert.strictEqual(aiRes.source, 'rule-based');
    assert.ok(aiRes.summary.includes('INC-AI-02'));
    console.log('[OK] Test 2 Passed: AI Analyst rule-based forensic fallback verified');

    // 3. Admin Profile Avatar & Full Name API Validation
    const loginRes = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'admin', password: process.env.ADMIN_DEFAULT_PASSWORD || 'admin123' })
    });
    assert.strictEqual(loginRes.status, 200);
    const { token: adminToken } = await loginRes.json();

    const badAvatarRes = await fetch(`${baseUrl}/api/auth/profile`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` },
      body: JSON.stringify({ avatar_url: 'http://insecure.example.com/pic.png' })
    });
    assert.strictEqual(badAvatarRes.status, 400, 'Avatar URL HTTP biasa harus ditolak');

    const samplePngUri = 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=';
    const okProfileRes = await fetch(`${baseUrl}/api/auth/profile`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` },
      body: JSON.stringify({ full_name: 'QA Security Lead', avatar_url: samplePngUri })
    });
    assert.strictEqual(okProfileRes.status, 200);

    const meRes = await fetch(`${baseUrl}/api/auth/me`, {
      headers: { Authorization: `Bearer ${adminToken}` }
    });
    assert.strictEqual(meRes.status, 200);
    const meData = await meRes.json();
    assert.strictEqual(meData.user.full_name, 'QA Security Lead');
    assert.strictEqual(meData.user.avatar_url, samplePngUri);
    console.log('[OK] Test 3 Passed: Admin Profile full_name & avatar_url validation verified');

    // 4. CSV Exporter Escaping & UTF-8 BOM
    const incCsv = buildIncidentsCsv([{
      id: 1, incident_id: 'INC-CSV-1', server_id: 'local-host', server_ip: '70.153.26.64',
      attack_type: 'SQL "Quote" Test', mitigation_level: 3, confidence_score: 0.99,
      status: 'SELF_HEALED', detected_at: 1000, mitigated_at: 1200, recovered_at: 5200,
      mttm_ms: 200, mttr_ms: 4200, playbook_duration_ms: 190, created_at: 1000
    }]);
    assert.ok(incCsv.startsWith('\uFEFF'), 'CSV harus diawali UTF-8 BOM');
    assert.ok(incCsv.includes('"SQL ""Quote"" Test"'), 'Tanda kutip CSV harus di-escape ganda');

    const attCsv = buildAttackersCsv([{
      id: 1, incident_id: 'INC-CSV-1', ip_address: '203.0.113.55', country: 'Indonesia',
      country_code: 'ID', isp: 'TestISP', asn_number: 'AS1234', asn_org: 'TestASN',
      target_port: 443, device_os: 'Linux', device_type: 'Server',
      attack_vector: 'HTTP Flood', request_count: 50, day_name: 'Sabtu',
      attack_date: '2026-12-12', attack_time: '16:00:00', action_taken: 'BLOCKED', user_agent: 'curl/8.0'
    }]);
    assert.ok(attCsv.startsWith('\uFEFF') && attCsv.includes('"203.0.113.55"'));
    console.log('[OK] Test 4 Passed: CSV Exporter BOM & escaping verified');

    console.log('\n[PASS] Telegram, AI Analyst, Profile & CSV Suite: 4/4 PASSED');
  } finally {
    if (srv) await new Promise((r) => srv.close(r));
    try { require('./db').getClient().close(); } catch (_) {}
    await new Promise((r) => setTimeout(r, 150));
    cleanupDb();
  }
}

runTests().then(() => {
  setTimeout(() => process.exit(0), 50);
}).catch((err) => {
  console.error('[FAIL]', err);
  cleanupDb();
  process.exit(1);
});
