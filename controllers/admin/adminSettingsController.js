const DB = require('../../repositories');
const Notifier = require('../../services/notifier');
const NetdataService = require('../../services/netdata');
const TailscaleBridge = require('../../services/tailscale_bridge');
const TelegramBot = require('../../services/telegram_bot');
const { resolvePublicDashboardUrl } = require('../../utils/ipExtractor');

const PORT = process.env.PORT || 3000;

async function getIncidents(req, res) {
  const limit = parseInt(req.query.limit, 10) || 50;
  const [availIncidents, ddosIncidents, servers] = await Promise.all([
    DB.getIncidents(limit),
    DB.getDdosIncidents(limit),
    DB.getServers()
  ]);

  const serverNames = Object.fromEntries(servers.map((s) => [s.id, s.name]));
  const mappedDdos = ddosIncidents.map((d) => {
    const startedAt = Number(d.detected_at || d.created_at || Date.now());
    const resolvedAt = d.recovered_at
      ? Number(d.recovered_at)
      : ((d.status === 'SELF_HEALED' || d.status === 'NORMAL') ? Number(d.mitigated_at || d.created_at || startedAt) : null);
    const rawDurationMs = Number(d.mttr_ms) > 0 ? Number(d.mttr_ms) : Number(d.mttm_ms || 0);
    return {
      id: `ddos-${d.incident_id}`,
      server_id: d.server_id,
      server_name: serverNames[d.server_id] || d.server_id || 'Azure VPS ServerPulse (Debian 12)',
      event_type: d.attack_type || 'DDoS Incident',
      details: d.ai_summary || `${d.incident_id} (${d.status})`,
      started_at: startedAt,
      resolved_at: resolvedAt,
      duration_seconds: rawDurationMs > 0 ? Math.max(1, Math.round(rawDurationMs / 1000)) : null
    };
  });

  const combined = [...availIncidents, ...mappedDdos]
    .sort((a, b) => Number(b.started_at || 0) - Number(a.started_at || 0))
    .slice(0, limit);
  res.json(combined);
}

async function getSettings(req, res) {
  res.json(await DB.getSettings());
}

async function saveSettings(req, res) {
  const allowedKeys = [
    'alert_cpu_threshold', 'alert_ram_threshold', 'alert_disk_threshold',
    'telegram_bot_token', 'telegram_chat_id', 'discord_webhook_url',
    'probe_interval_seconds', 'offline_timeout_seconds',
    'closed_loop_mode', 'netdata_host', 'gemini_api_key'
  ];

  for (const [key, val] of Object.entries(req.body)) {
    if (allowedKeys.includes(key)) {
      if ((key === 'telegram_bot_token' || key === 'gemini_api_key') && (!val || String(val).includes('...'))) continue;
      await DB.setSetting(key, val);
    }
  }

  TelegramBot.reconfigure().catch(() => {});
  res.json({ message: 'Pengaturan berhasil disimpan', settings: await DB.getSettings() });
}

async function testAlert(req, res) {
  res.json(await Notifier.testNotification(req.body));
}

async function detectTelegramChat(req, res) {
  const result = await TelegramBot.detectRecentChatId(req.body?.telegram_bot_token);
  if (!result.success) return res.status(400).json(result);
  res.json(result);
}

async function handleTelegramWebhook(req, res) {
  await TelegramBot.processUpdate(req.body);
  res.json({ ok: true });
}

async function getTailscaleStatus(req, res) {
  const status = TailscaleBridge.getStatus();
  const lanDashboardUrl = (status.lan_ips && status.lan_ips[0]) ? `http://${status.lan_ips[0]}:${PORT}` : null;
  let publicHubUrl = null;
  try {
    const settings = await DB.getSettings();
    const resolved = resolvePublicDashboardUrl(settings);
    if (resolved && !resolved.includes('localhost') && !resolved.includes('127.0.0.1')) {
      publicHubUrl = resolved;
    }
  } catch (_) {}
  res.json({ success: true, lan_dashboard_url: lanDashboardUrl, public_hub_url: publicHubUrl, ...status });
}

async function getNetdataLive(req, res) {
  const serverId = req.query.server_id || null;
  try {
    const [hostInfo, telemetry] = await Promise.all([
      NetdataService.getHostInfo(serverId),
      NetdataService.getLiveTelemetry(serverId)
    ]);
    res.json({ success: true, server_id: serverId || 'all', host_info: hostInfo, telemetry });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
}

async function getNetdataHistory(req, res) {
  const chart = req.query.chart || 'system.cpu';
  const after = parseInt(req.query.after, 10) || -900;
  const points = parseInt(req.query.points, 10) || 60;
  const serverId = req.query.server_id || null;
  try {
    res.json(await NetdataService.getChartHistory(chart, after, points, serverId));
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
}

module.exports = {
  getIncidents, getSettings, saveSettings, testAlert, detectTelegramChat, handleTelegramWebhook,
  getTailscaleStatus, getNetdataLive, getNetdataHistory
};
