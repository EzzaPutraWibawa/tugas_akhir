const express = require('express');
const { asyncHandler } = require('../../utils/asyncHandler');
const { authenticateServerToken } = require('../../shared/middleware/authMiddleware');
const publicAuthCtrl = require('../../controllers/public/publicAuthController');
const targetGuardCtrl = require('../../controllers/public/targetGuardController');
const nodeTelemetryCtrl = require('../../controllers/public/nodeTelemetryController');
const scriptDeliveryCtrl = require('../../controllers/public/scriptDeliveryController');
const adminSettingsCtrl = require('../../controllers/admin/adminSettingsController');

const router = express.Router();

// Health & Public Auth Gateway
router.get('/api/health', targetGuardCtrl.getHealth);
router.post('/api/auth/login', asyncHandler(publicAuthCtrl.login));
router.post('/api/auth/logout', asyncHandler(publicAuthCtrl.logout));

// Public Target Protection & Netdata Webhook
router.all('/api/target', asyncHandler(targetGuardCtrl.handleCloudTarget));
router.all('/node-guard/:serverId', asyncHandler(targetGuardCtrl.handleNodeGuard));
router.post('/webhook', asyncHandler(targetGuardCtrl.handleWebhook));
router.post('/api/telegram/webhook', asyncHandler(adminSettingsCtrl.handleTelegramWebhook));
router.post('/api/ddos/telemetry', asyncHandler(targetGuardCtrl.ingestTelemetry));

// Remote Node Agent Enrollment, Telemetry & Command Polling
router.post('/api/node/enroll', asyncHandler(nodeTelemetryCtrl.enrollNode));
router.post('/api/metrics', authenticateServerToken, asyncHandler(nodeTelemetryCtrl.postMetrics));
router.post('/api/node/alert', authenticateServerToken, asyncHandler(nodeTelemetryCtrl.postNodeAlert));
router.get('/api/node/commands', authenticateServerToken, asyncHandler(nodeTelemetryCtrl.getNodeCommands));
router.post('/api/node/commands/:id/ack', authenticateServerToken, asyncHandler(nodeTelemetryCtrl.ackNodeCommand));

// Dynamic Installer & Authorized Device Testing Script Delivery
router.get('/install.sh', scriptDeliveryCtrl.getInstallSh);
router.get('/install.ps1', scriptDeliveryCtrl.getInstallPs1);
router.get('/attack.sh', scriptDeliveryCtrl.getAttackSh);
router.get('/attack.ps1', scriptDeliveryCtrl.getAttackPs1);
router.get('/attack-fleet.sh', asyncHandler(scriptDeliveryCtrl.getAttackFleetSh));
router.get('/agent/agent.py', scriptDeliveryCtrl.serveAgentScript('agent.py'));
router.get('/agent/termux_fleet_tester.py', scriptDeliveryCtrl.serveAgentScript('termux_fleet_tester.py'));
router.get('/agent/portable_worker.py', scriptDeliveryCtrl.serveAgentScript('portable_worker.py'));

module.exports = router;
