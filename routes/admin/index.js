const express = require('express');
const { asyncHandler } = require('../../utils/asyncHandler');
const { requireAdminAuth, requireOperatorWrite, requireSuperAdmin, rejectViewerIfAuthenticated } = require('../../shared/middleware/authMiddleware');
const adminAuthCtrl = require('../../controllers/admin/adminAuthController');
const adminFleetCtrl = require('../../controllers/admin/adminFleetController');
const adminPolicyCtrl = require('../../controllers/admin/adminServerPolicyController');
const adminDdosCtrl = require('../../controllers/admin/adminDdosController');
const adminDdosActionCtrl = require('../../controllers/admin/adminDdosActionController');
const adminSettingsCtrl = require('../../controllers/admin/adminSettingsController');

const router = express.Router();

// Admin Auth & Tenant Operator Management
router.get('/api/auth/me', requireAdminAuth, adminAuthCtrl.getMe);
router.post('/api/auth/change-password', requireAdminAuth, asyncHandler(adminAuthCtrl.changePassword));
router.post('/api/auth/profile', requireAdminAuth, requireOperatorWrite, asyncHandler(adminAuthCtrl.updateProfile));
router.get('/api/auth/users', requireAdminAuth, asyncHandler(adminAuthCtrl.listUsers));
router.post('/api/auth/users', requireAdminAuth, asyncHandler(adminAuthCtrl.createUser));
router.delete('/api/auth/users/:username', requireAdminAuth, asyncHandler(adminAuthCtrl.deleteUser));

// Fleet Overview, Servers CRUD & Policy Sweep
router.get('/api/stats/overview', asyncHandler(adminFleetCtrl.getStatsOverview));
router.get('/api/servers', asyncHandler(adminFleetCtrl.listServers));
router.post('/api/fleet/check-all', requireAdminAuth, requireOperatorWrite, asyncHandler(adminPolicyCtrl.checkAllFleet));
router.post('/api/fleet/policy', requireAdminAuth, requireOperatorWrite, asyncHandler(adminPolicyCtrl.updateFleetPolicy));
router.post('/api/servers/:id/check', requireAdminAuth, requireOperatorWrite, asyncHandler(adminPolicyCtrl.checkServer));
router.put('/api/servers/:id/policy', requireAdminAuth, requireOperatorWrite, asyncHandler(adminPolicyCtrl.updateServerPolicy));
router.get('/api/servers/:id/provisioning', requireAdminAuth, requireOperatorWrite, asyncHandler(adminPolicyCtrl.getProvisioning));
router.post('/api/servers', requireAdminAuth, requireOperatorWrite, asyncHandler(adminFleetCtrl.createServer));
router.get('/api/servers/:id', asyncHandler(adminFleetCtrl.getServerDetail));
router.get('/api/servers/:id/history', asyncHandler(adminFleetCtrl.getServerHistory));
router.delete('/api/servers/:id', requireAdminAuth, requireOperatorWrite, asyncHandler(adminFleetCtrl.deleteServer));

// Cyber-SOC DDoS Intel, Forensics & Closed-Loop Mitigation
router.post('/api/ddos/incident', asyncHandler(adminDdosCtrl.createIncident));
router.get('/api/ddos/incidents', asyncHandler(adminDdosCtrl.listIncidents));
router.get('/api/ddos/attackers', asyncHandler(adminDdosCtrl.listAttackers));
router.get('/api/ddos/device-stats', asyncHandler(adminDdosCtrl.getDeviceStats));
router.get('/api/ddos/hourly-stats', asyncHandler(adminDdosCtrl.getHourlyStats));
router.get('/api/ddos/stats', asyncHandler(adminDdosCtrl.getSummaryStats));
router.get('/api/ddos/evaluation-summary', asyncHandler(adminDdosCtrl.getEvaluationSummary));
router.post('/api/ddos/mode', requireAdminAuth, requireOperatorWrite, asyncHandler(adminDdosCtrl.setMode));
router.post('/api/ddos/mitigate', requireAdminAuth, requireOperatorWrite, asyncHandler(adminDdosActionCtrl.triggerMitigation));
router.post('/api/ddos/recovery', requireAdminAuth, requireOperatorWrite, asyncHandler(adminDdosActionCtrl.triggerRecovery));
router.post('/api/ddos/reset', rejectViewerIfAuthenticated, asyncHandler(adminDdosActionCtrl.resetDefense));
router.get('/api/ddos/logs', adminDdosCtrl.getLogs);
router.post('/api/ddos/simulate', requireAdminAuth, requireOperatorWrite, asyncHandler(adminDdosActionCtrl.simulateAttack));
router.get('/api/ddos/export', asyncHandler(adminDdosCtrl.exportData));

// Incidents, Settings, Alerts, Tailscale & Netdata Telemetry
router.get('/api/incidents', asyncHandler(adminSettingsCtrl.getIncidents));
router.get('/api/settings', asyncHandler(adminSettingsCtrl.getSettings));
router.post('/api/settings', requireAdminAuth, requireSuperAdmin, asyncHandler(adminSettingsCtrl.saveSettings));
router.post('/api/settings/enrollment-key/rotate', requireAdminAuth, requireSuperAdmin, asyncHandler(adminSettingsCtrl.rotateEnrollmentKey));
router.post('/api/alerts/test', rejectViewerIfAuthenticated, asyncHandler(adminSettingsCtrl.testAlert));
router.post('/api/alerts/telegram/detect-chat', requireAdminAuth, requireSuperAdmin, asyncHandler(adminSettingsCtrl.detectTelegramChat));
router.get('/api/tailscale/status', asyncHandler(adminSettingsCtrl.getTailscaleStatus));
router.get('/api/netdata/live', adminSettingsCtrl.getNetdataLive);
router.get('/api/netdata/history', adminSettingsCtrl.getNetdataHistory);

module.exports = router;
