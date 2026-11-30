/**
 * Tailscale & LAN Mesh Ingress Bridge for Multi-Device DDoS Evaluation
 * Binds Tailscale interface port 80 (and optional BRIDGE_LAN_IP) and bridges TCP streams
 * into WSL 2 Nginx (127.0.0.1:80), injecting X-Forwarded-For so Nginx realip logs real client IPs.
 */

const net = require('net');
const { execSync } = require('child_process');
const fs = require('fs');
const path = require('path');

let tailscaleIp = null;
let bridgeServers = [];
let activeBindings = [];
let isBridgeActive = false;

const HTTP_REQUEST_LINE_RE = /^(GET|POST|HEAD|PUT|DELETE|OPTIONS|PATCH)\s+\S+\s+HTTP\/\d\.\d\r\n/;

/**
 * Normalize socket remote address (strips IPv4-mapped IPv6 prefix ::ffff:).
 * @param {string} addr
 * @returns {string}
 */
function normalizeRemoteIp(addr) {
  if (!addr) return '';
  const trimmed = String(addr).trim();
  if (trimmed.toLowerCase().startsWith('::ffff:')) {
    return trimmed.slice(7);
  }
  return trimmed;
}

/**
 * Inject X-Forwarded-For and X-Real-IP headers right after the HTTP request line.
 * Leaves partial non-HTTP or binary payloads untouched while supporting Slowloris and full HTTP requests.
 * @param {Buffer} chunk
 * @param {string} remoteIp
 * @returns {Buffer}
 */
function injectForwardedHeaders(chunk, remoteIp) {
  if (!Buffer.isBuffer(chunk) || !remoteIp) return chunk;
  const previewLen = Math.min(chunk.length, 4096);
  const preview = chunk.toString('latin1', 0, previewLen);
  const match = preview.match(HTTP_REQUEST_LINE_RE);
  if (!match) return chunk;

  const headerEnd = preview.indexOf('\r\n\r\n');
  const headerSlice = headerEnd !== -1 ? preview.slice(0, headerEnd) : preview;
  if (/^x-forwarded-for:/im.test(headerSlice)) {
    return chunk;
  }

  const insertPos = match[0].length;
  const injected = Buffer.from(
    `X-Forwarded-For: ${remoteIp}\r\nX-Real-IP: ${remoteIp}\r\n`,
    'latin1'
  );
  return Buffer.concat([chunk.subarray(0, insertPos), injected, chunk.subarray(insertPos)]);
}

function detectTailscaleIp() {
  try {
    const cliOutput = execSync('"C:\\Program Files\\Tailscale\\tailscale.exe" ip -4', { timeout: 3000, encoding: 'utf-8' }).trim();
    if (cliOutput && cliOutput.startsWith('100.')) {
      return cliOutput.split('\n')[0].trim();
    }
  } catch (e) {}

  try {
    const psOutput = execSync('powershell.exe -NoProfile -Command "(Get-NetIPAddress -InterfaceAlias *Tailscale* -AddressFamily IPv4 -ErrorAction SilentlyContinue).IPAddress"', { timeout: 3000, encoding: 'utf-8' }).trim();
    if (psOutput && psOutput.startsWith('100.')) {
      return psOutput.split('\r\n')[0].trim();
    }
  } catch (e) {}

  return null;
}

function createForwardingServer(localPort = 80) {
  return net.createServer((clientSocket) => {
    const remoteIp = normalizeRemoteIp(clientSocket.remoteAddress);
    const targetSocket = net.connect({ host: '127.0.0.1', port: localPort });

    clientSocket.on('data', (chunk) => {
      if (targetSocket.destroyed) return;
      const outbound = injectForwardedHeaders(chunk, remoteIp);
      if (!targetSocket.write(outbound)) {
        clientSocket.pause();
      }
    });

    targetSocket.on('drain', () => {
      if (!clientSocket.destroyed) clientSocket.resume();
    });

    targetSocket.on('data', (chunk) => {
      if (clientSocket.destroyed) return;
      if (!clientSocket.write(chunk)) {
        targetSocket.pause();
      }
    });

    clientSocket.on('drain', () => {
      if (!targetSocket.destroyed) targetSocket.resume();
    });

    const teardown = () => {
      if (!clientSocket.destroyed) clientSocket.destroy();
      if (!targetSocket.destroyed) targetSocket.destroy();
    };

    clientSocket.on('end', () => targetSocket.end());
    targetSocket.on('end', () => clientSocket.end());
    clientSocket.on('error', teardown);
    targetSocket.on('error', teardown);
  });
}

function bindListener(bindIp, targetPort, localPort, label) {
  try {
    const srv = createForwardingServer(localPort);
    srv.on('error', (err) => {
      console.warn(`[${label}] Gagal mengikat port ${targetPort} di ${bindIp}: ${err.message}`);
    });
    srv.listen(targetPort, bindIp, () => {
      isBridgeActive = true;
      activeBindings.push(`${bindIp}:${targetPort}`);
      console.log(`🌐 [${label}] Ingress Bridge AKTIF di ${bindIp}:${targetPort} -> WSL 127.0.0.1:${localPort} (Real-IP XFF aktif)`);
    });
    bridgeServers.push(srv);
    return true;
  } catch (err) {
    console.warn(`[${label}] Inisialisasi gagal di ${bindIp}: ${err.message}`);
    return false;
  }
}

function startBridge(targetPort = 80, localPort = 80) {
  stopBridge();
  tailscaleIp = detectTailscaleIp();
  const lanIp = (process.env.BRIDGE_LAN_IP || '').trim();

  if (!tailscaleIp && !lanIp) {
    console.log('[Tailscale Bridge] Interface Tailscale tidak terdeteksi. Berjalan dalam mode Localhost.');
    return { active: false, ip: null };
  }

  if (tailscaleIp) {
    bindListener(tailscaleIp, targetPort, localPort, 'Tailscale Mesh');
    try {
      const swarmDir = path.resolve(__dirname, '..', '..', 'ai_attacker_swarm');
      if (fs.existsSync(swarmDir)) {
        fs.writeFileSync(path.join(swarmDir, 'tailscale_target.txt'), tailscaleIp, 'utf-8');
      }
    } catch (_) {}
  }

  if (lanIp && lanIp !== '127.0.0.1' && lanIp !== tailscaleIp) {
    bindListener(lanIp, targetPort, localPort, 'LAN / Hotspot Bridge');
  }

  return { active: true, ip: tailscaleIp || lanIp, port: targetPort };
}

function getStatus() {
  if (!tailscaleIp) {
    tailscaleIp = detectTailscaleIp();
  }
  return {
    installed: !!tailscaleIp,
    active: isBridgeActive,
    ip: tailscaleIp || null,
    bindings: [...activeBindings],
    target_bridge: isBridgeActive ? `${tailscaleIp || activeBindings[0]}:80 -> 127.0.0.1:80` : null,
    dashboard_url: tailscaleIp ? `http://${tailscaleIp}:3000` : null,
    target_url: tailscaleIp ? `http://${tailscaleIp}:80` : null
  };
}

function stopBridge() {
  for (const srv of bridgeServers) {
    try {
      srv.close();
    } catch (_) {}
  }
  bridgeServers = [];
  activeBindings = [];
  isBridgeActive = false;
}

process.on('exit', () => {
  stopBridge();
});

module.exports = {
  detectTailscaleIp,
  startBridge,
  stopBridge,
  getStatus,
  injectForwardedHeaders,
  normalizeRemoteIp
};
