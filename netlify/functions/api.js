process.env.DISABLE_AUTO_START = 'true';
process.env.ENABLE_BACKGROUND_WORKERS = 'false';
process.env.ENABLE_TAILSCALE_BRIDGE = 'false';

const serverless = require('serverless-http');
const { app, initApp } = require('../../server');

let cachedHandler = null;
let initPromise = null;

module.exports.handler = async (event, context) => {
  if (event && typeof event.path === 'string' && event.path.startsWith('/.netlify/functions/api')) {
    const stripped = event.path.slice('/.netlify/functions/api'.length);
    event.path = stripped || '/';
  }

  if (!initPromise) {
    initPromise = initApp().catch((err) => {
      initPromise = null;
      throw err;
    });
  }
  await initPromise;

  if (!cachedHandler) {
    cachedHandler = serverless(app);
  }

  return cachedHandler(event, context);
};
