const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');

const SUITES = [
  { name: 'Code Standards Audit', file: 'scripts/check_code_standards.js', feature: 'Quality & Line-Count' },
  { name: 'Enrollment & RBAC Isolation', file: 'test-enrollment-rbac.js', feature: 'Multi-Tenant & Viewer Role' },
  { name: 'Multi-Tenant Closed-Loop', file: 'test-multi-tenant-closed-loop.js', feature: 'Dual-IP & Policy Sync' },
  { name: 'Service Watchdog Self-Healing', file: 'test-service-watchdog.js', feature: 'Process Crash Auto-Restart' },
  { name: 'WAF L7 & SSH Brute-Force Guard', file: 'test-security-guards.js', feature: 'Judol/SQLi/XSS/Recon & SSH' },
  { name: 'Cloud Target Rate-Limiter', file: 'test-cloud-guard.js', feature: '/api/target & /node-guard' },
  { name: 'Forensic Log & Socket Parser', file: 'test-forensic.js', feature: 'Nginx & ss Real-IP Extractor' },
  { name: 'Telegram, AI, Profile & CSV', file: 'test-telegram-ai-profile.js', feature: 'Bot 2-Arah, AI, Avatar & CSV' }
];

function cleanupTempDbs() {
  for (const name of fs.readdirSync(ROOT)) {
    if (/^tmp_.*\.db(-wal|-shm)?$/i.test(name)) {
      try { fs.unlinkSync(path.join(ROOT, name)); } catch (_) {}
    }
  }
}

function main() {
  console.log('======================================================================');
  console.log(' ServerPulse Unified Offline Feature Test Runner');
  console.log('======================================================================');

  const results = [];
  for (const suite of SUITES) {
    const tmpDb = path.join(ROOT, `tmp_runner_${Date.now()}.db`);
    const started = Date.now();
    console.log(`\n>>> Running: ${suite.name} (${suite.file})`);

    const res = spawnSync(process.execPath, [path.join(ROOT, suite.file)], {
      cwd: ROOT,
      stdio: 'inherit',
      env: {
        ...process.env,
        TURSO_DATABASE_URL: `file:${tmpDb}`,
        TURSO_AUTH_TOKEN: '',
        ENABLE_BACKGROUND_WORKERS: 'false',
        ENABLE_TAILSCALE_BRIDGE: 'false',
        TELEGRAM_BOT_TOKEN: '',
        TELEGRAM_CHAT_ID: '',
        GEMINI_API_KEY: ''
      }
    });

    const elapsedMs = Date.now() - started;
    const passed = res.status === 0;
    results.push({ ...suite, passed, elapsedMs, code: res.status });
    cleanupTempDbs();
  }

  console.log('\n======================================================================');
  console.log(' RINGKASAN HASIL PENGUJIAN OFFLINE PER FITUR');
  console.log('======================================================================');
  for (const r of results) {
    const tag = r.passed ? '[PASS]' : '[FAIL]';
    console.log(` ${tag} ${r.name.padEnd(34)} | ${r.feature.padEnd(28)} | ${r.elapsedMs} ms`);
  }

  const failedCount = results.filter((r) => !r.passed).length;
  console.log('----------------------------------------------------------------------');
  console.log(` Total: ${results.length} suite | Passed: ${results.length - failedCount} | Failed: ${failedCount}`);
  console.log('======================================================================');

  process.exit(failedCount > 0 ? 1 : 0);
}

main();
