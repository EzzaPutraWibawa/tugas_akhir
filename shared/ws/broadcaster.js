const { WebSocketServer } = require('ws');

let wssInstance = null;

function initWebSocketServer(httpServer, isServerless = false) {
  if (isServerless) {
    wssInstance = null;
    return null;
  }
  wssInstance = new WebSocketServer({ server: httpServer, path: '/ws' });
  wssInstance.on('connection', (ws) => {
    ws.send(JSON.stringify({
      type: 'connected',
      time: Date.now(),
      server: 'ServerPulse Cyber-SOC'
    }));
  });
  return wssInstance;
}

function broadcast(data) {
  if (!wssInstance) return;
  const msg = JSON.stringify(data);
  wssInstance.clients.forEach((client) => {
    if (client.readyState === 1) {
      client.send(msg);
    }
  });
}

module.exports = {
  initWebSocketServer,
  broadcast
};
