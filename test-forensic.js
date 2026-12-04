const assert = require('node:assert');
const ForensicExtractor = require('./services/forensic_extractor');
const TailscaleBridge = require('./services/tailscale_bridge');
const { parseNginxAccessLog, parseSsSockets, normalizeIp } = ForensicExtractor;

async function runTests() {
  let passed = 0;

  console.log('====================================================');
  console.log('[TEST] ServerPulse Forensic Extractor Test Suite');
  console.log('====================================================');

  // 1. Exclude Netdata /stub_status polling & extract real external/mesh attackers
  {
    const sampleLog = [
      '127.0.0.1 - - [30/Nov/2026:00:01:01 +0800] "GET /stub_status HTTP/1.1" 200 97 "-" "Netdata go.d.plugin/v2.13.0-65-nightly"',
      '127.0.0.1 - - [30/Nov/2026:00:01:02 +0800] "GET /stub_status HTTP/1.1" 200 97 "-" "Netdata go.d.plugin/v2.13.0-65-nightly"',
      '::ffff:100.91.20.103 - - [30/Nov/2026:00:01:03 +0800] "GET / HTTP/1.1" 200 615 "-" "python-requests/2.31.0"',
      '::ffff:100.91.20.103 - - [30/Nov/2026:00:01:03 +0800] "GET /login HTTP/1.1" 404 150 "-" "python-requests/2.31.0"',
      '192.168.56.200 - - [30/Nov/2026:00:01:04 +0800] "GET / HTTP/1.1" 200 615 "-" "curl/8.5.0"',
      '192.168.56.200 - - [30/Nov/2026:00:01:04 +0800] "GET / HTTP/1.1" 200 615 "-" "curl/8.5.0"',
      '192.168.56.200 - - [30/Nov/2026:00:01:04 +0800] "GET / HTTP/1.1" 200 615 "-" "curl/8.5.0"'
    ].join('\n');

    const attackers = parseNginxAccessLog(sampleLog);
    assert.strictEqual(attackers.length, 2, 'Expected 2 non-Netdata external attackers');
    assert.strictEqual(attackers[0].ip, '192.168.56.200');
    assert.strictEqual(attackers[0].request_count, 3);
    assert.strictEqual(attackers[1].ip, '100.91.20.103');
    assert.strictEqual(attackers[1].user_agent, 'python-requests/2.31.0');
    console.log('[OK] Test 1 Passed: Nginx log parser filters Netdata /stub_status and normalizes real IPs');
    passed++;
  }

  // 2. Socket parser (ss -ntu) handles SYN-RECV and IPv6-mapped IPv4
  {
    const sampleSs = [
      'Netid State      Recv-Q Send-Q Local Address:Port  Peer Address:Port Process',
      'tcp   SYN-RECV   0      0      127.0.0.1:80        172.25.10.99:51120',
      'tcp   SYN-RECV   0      0      [::ffff:127.0.0.1]:80 [::ffff:100.82.14.55]:55123',
      'tcp   ESTAB      0      0      127.0.0.1:19999     127.0.0.1:49200'
    ].join('\n');

    const sockAttackers = parseSsSockets(sampleSs);
    assert.strictEqual(sockAttackers.length, 2, 'Expected 2 TCP peer attackers on port 80');
    assert(sockAttackers.some(a => a.ip === '172.25.10.99' && a.attack_vector === 'Layer 4 TCP SYN Flood'));
    assert(sockAttackers.some(a => a.ip === '100.82.14.55' && a.target_port === 80));
    console.log('[OK] Test 2 Passed: ss socket parser detects SYN-RECV attackers and excludes management ports');
    passed++;
  }

  // 3. Loopback burst fallback only triggers on >= 5 real requests, never on /stub_status
  {
    const netdataOnly = [
      '127.0.0.1 - - [30/Nov/2026:00:01:01 +0800] "GET /stub_status HTTP/1.1" 200 97 "-" "Netdata go.d.plugin/v2.13.0"',
      '127.0.0.1 - - [30/Nov/2026:00:01:02 +0800] "GET /stub_status HTTP/1.1" 200 97 "-" "Netdata go.d.plugin/v2.13.0"',
      '127.0.0.1 - - [30/Nov/2026:00:01:03 +0800] "GET /stub_status HTTP/1.1" 200 97 "-" "Netdata go.d.plugin/v2.13.0"',
      '127.0.0.1 - - [30/Nov/2026:00:01:04 +0800] "GET /stub_status HTTP/1.1" 200 97 "-" "Netdata go.d.plugin/v2.13.0"',
      '127.0.0.1 - - [30/Nov/2026:00:01:05 +0800] "GET /stub_status HTTP/1.1" 200 97 "-" "Netdata go.d.plugin/v2.13.0"'
    ].join('\n');

    assert.strictEqual(parseNginxAccessLog(netdataOnly).length, 0);
    assert.strictEqual(normalizeIp('[::ffff:192.168.1.5]'), '192.168.1.5');
    console.log('[OK] Test 3 Passed: Loopback Netdata polling never misclassified as attacker');
    passed++;
  }

  // 4. Live WSL extraction runs safely without crashing or returning hardcoded 192.168.56.105
  {
    const live = await ForensicExtractor.extractTopAttackers({ attackType: 'HTTP Test' });
    assert(Array.isArray(live), 'extractTopAttackers must return an array');
    assert(!live.some(a => a.ip === '192.168.56.105'), 'Must not fabricate hardcoded 192.168.56.105');
    console.log(`[OK] Test 4 Passed: Live forensic extractor executed cleanly (${live.length} active external attacker(s))`);
    passed++;
  }

  // 5. TailscaleBridge injects X-Forwarded-For & X-Real-IP safely for HTTP & Slowloris payloads
  {
    assert.strictEqual(TailscaleBridge.normalizeRemoteIp('::ffff:100.82.14.55'), '100.82.14.55');
    const httpChunk = Buffer.from('GET /?test=1 HTTP/1.1\r\nHost: 100.79.15.102\r\nUser-Agent: Chrome-Android\r\n\r\n');
    const forwarded = TailscaleBridge.injectForwardedHeaders(httpChunk, '100.82.14.55').toString('latin1');
    assert(forwarded.includes('X-Forwarded-For: 100.82.14.55\r\n'));
    assert(forwarded.includes('X-Real-IP: 100.82.14.55\r\n'));

    // Already-forwarded payloads must not be duplicated, and binary payloads stay untouched
    const preForwarded = Buffer.from('GET / HTTP/1.1\r\nX-Forwarded-For: 100.1.2.3\r\n\r\n');
    assert.strictEqual(TailscaleBridge.injectForwardedHeaders(preForwarded, '100.82.14.55').toString('latin1'), preForwarded.toString('latin1'));
    const binaryChunk = Buffer.from([0x16, 0x03, 0x01, 0x00, 0x05]);
    assert.deepStrictEqual(TailscaleBridge.injectForwardedHeaders(binaryChunk, '100.82.14.55'), binaryChunk);

    console.log('[OK] Test 5 Passed: TailscaleBridge real-IP header injection works for HTTP/Slowloris and ignores binary/pre-forwarded chunks');
    passed++;
  }

  console.log(`\n[PASS] Forensic Extractor Tests: ${passed}/5 PASSED`);
}

runTests().catch((err) => {
  console.error('[FAIL] Test Failed:', err);
  process.exit(1);
});
