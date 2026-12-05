const DB = require('../repositories');
const { buildAlertInlineKeyboard } = require('../utils/telegramMenus');

const alertCooldowns = new Map();
const COOLDOWN_MS = 5 * 60 * 1000;
const DDOS_COOLDOWN_MS = 15 * 1000;

function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

function resolveDashboardUrl(settings = {}) {
  const raw = settings.public_tunnel_url || process.env.PUBLIC_DASHBOARD_URL || 'http://localhost:3000';
  return String(raw).trim().replace(/\/+$/, '');
}

async function resolveChannels(overrides = {}) {
  const settings = await DB.getSettings();
  return {
    settings,
    token: overrides.telegram_bot_token || settings.telegram_bot_token || process.env.TELEGRAM_BOT_TOKEN || '',
    chatId: overrides.telegram_chat_id || settings.telegram_chat_id || process.env.TELEGRAM_CHAT_ID || '',
    discordUrl: overrides.discord_webhook_url || settings.discord_webhook_url || process.env.DISCORD_WEBHOOK_URL || ''
  };
}

async function dispatchTelegram(token, chatId, text, parseMode = 'HTML', replyMarkup = null) {
  if (!token || !chatId) return false;
  try {
    const payload = {
      chat_id: chatId,
      text,
      parse_mode: parseMode,
      disable_web_page_preview: true
    };
    if (replyMarkup) payload.reply_markup = replyMarkup;
    const res = await fetch(`https://api.telegram.org/bot${token}/sendMessage`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(5000)
    });
    const data = await res.json();
    if (!data.ok) {
      console.error('Telegram API error:', data.description);
    }
    return data.ok === true;
  } catch (err) {
    console.error('Failed to send Telegram alert:', err.message);
    return false;
  }
}

async function dispatchDiscord(discordUrl, body) {
  if (!discordUrl) return false;
  try {
    const res = await fetch(discordUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(5000)
    });
    return res.ok;
  } catch (err) {
    console.error('Failed to send Discord alert:', err.message);
    return false;
  }
}

const Notifier = {
  async sendAlert({ serverId, serverName, eventType, message }) {
    const key = `${serverId}_${eventType}`;
    const now = Date.now();
    const lastSent = alertCooldowns.get(key) || 0;

    if (eventType !== 'recovered' && (now - lastSent < COOLDOWN_MS)) {
      return { skipped: true, reason: 'Cooldown active' };
    }
    alertCooldowns.set(key, now);

    const { settings, token, chatId, discordUrl } = await resolveChannels();
    const results = { telegram: false, discord: false };

    let tag = '[ALERT]';
    let title = 'SERVER ALERT';
    if (eventType === 'offline') {
      tag = '[CRITICAL]';
      title = 'SERVER DOWN / OFFLINE';
    } else if (eventType === 'recovered') {
      tag = '[OK]';
      title = 'SERVER RECOVERED';
    } else if (eventType === 'high_cpu') {
      tag = '[WARN]';
      title = 'HIGH CPU USAGE';
    } else if (eventType === 'high_ram') {
      tag = '[WARN]';
      title = 'HIGH MEMORY USAGE';
    } else if (eventType === 'high_disk') {
      tag = '[WARN]';
      title = 'HIGH DISK USAGE';
    }

    const timestampStr = new Date().toLocaleString('id-ID', { timeZoneName: 'short' });
    const dashboardUrl = resolveDashboardUrl(settings);

    if (token && chatId) {
      const tgText =
        `<b>${escapeHtml(tag)} ${escapeHtml(title)}</b>\n\n` +
        `<b>Server</b>: <code>${escapeHtml(serverName)}</code>\n` +
        `<b>Event</b>: ${escapeHtml(eventType.toUpperCase())}\n` +
        `<b>Detail</b>: ${escapeHtml(message)}\n` +
        `<b>Waktu</b>: ${escapeHtml(timestampStr)}\n` +
        `<a href="${escapeHtml(dashboardUrl)}">Buka ServerPulse Dashboard</a>`;
      results.telegram = await dispatchTelegram(token, chatId, tgText, 'HTML', buildAlertInlineKeyboard(dashboardUrl));
    }

    if (discordUrl) {
      let embedColor = 0xffa500;
      if (eventType === 'offline') embedColor = 0xff0000;
      if (eventType === 'recovered') embedColor = 0x00ff00;

      results.discord = await dispatchDiscord(discordUrl, {
        username: 'ServerPulse Monitor',
        embeds: [{
          title: `${tag} ${title}: ${serverName}`,
          description: message,
          color: embedColor,
          fields: [
            { name: 'Server', value: serverName, inline: true },
            { name: 'Event', value: eventType, inline: true },
            { name: 'Timestamp', value: timestampStr, inline: false }
          ],
          footer: { text: 'ServerPulse Real-Time Observability' }
        }]
      });
    }

    return results;
  },

  async sendDdosAlert({
    incidentId = 'DDOS',
    serverName = 'ServerPulse Node',
    attackType = 'DDoS Anomaly',
    level = 1,
    status = 'SELF_HEALED',
    attackersCount = 0,
    topIp = null,
    mttmMs = 0,
    aiSummary = ''
  }) {
    const key = `ddos_${status}_${level}`;
    const now = Date.now();
    const lastSent = alertCooldowns.get(key) || 0;
    if (status !== 'NORMAL' && now - lastSent < DDOS_COOLDOWN_MS) {
      return { skipped: true, reason: 'DDoS cooldown active' };
    }
    alertCooldowns.set(key, now);

    const { settings, token, chatId, discordUrl } = await resolveChannels();
    if ((!token || !chatId) && !discordUrl) {
      return { telegram: false, discord: false, skipped: true, reason: 'No notification channel configured' };
    }

    const isRecovery = status === 'NORMAL' || level === 0;
    const tag = isRecovery ? '[RECOVERED]' : (status === 'DETECTED' ? '[ALERT]' : '[MITIGATED]');
    const title = isRecovery
      ? 'SELF-HEALING RECOVERY COMPLETE'
      : status === 'DETECTED'
        ? `DDOS ANOMALY DETECTED (LEVEL ${level})`
        : `DDOS MITIGATION TRIGGERED (LEVEL ${level})`;
    const dashboardUrl = resolveDashboardUrl(settings);
    const timestampStr = new Date().toLocaleString('id-ID', { timeZoneName: 'short' });
    const timingStr = mttmMs > 0 ? `${mttmMs} ms` : '-';

    const results = { telegram: false, discord: false };

    if (token && chatId) {
      const attackerLine = attackersCount > 0
        ? `${attackersCount} IP${topIp ? ` (Utama: <code>${escapeHtml(topIp)}</code>)` : ''}`
        : '-';
      const tgText =
        `<b>${escapeHtml(tag)} ${escapeHtml(title)}</b>\n\n` +
        `<b>Insiden</b>: <code>${escapeHtml(incidentId)}</code>\n` +
        `<b>Target</b>: <code>${escapeHtml(serverName)}</code>\n` +
        `<b>Vektor</b>: ${escapeHtml(attackType)}\n` +
        `<b>Penyerang</b>: ${attackerLine}\n` +
        `<b>MTTM</b>: ${escapeHtml(timingStr)}\n` +
        (aiSummary ? `<b>Analisis</b>: ${escapeHtml(aiSummary)}\n` : '') +
        `<b>Waktu</b>: ${escapeHtml(timestampStr)}\n` +
        `<a href="${escapeHtml(dashboardUrl)}">Buka Cyber-SOC</a>`;
      results.telegram = await dispatchTelegram(token, chatId, tgText, 'HTML', buildAlertInlineKeyboard(dashboardUrl));
    }

    if (discordUrl) {
      const embedColor = isRecovery ? 0x10b981 : (level >= 3 ? 0xef4444 : 0xf59e0b);
      results.discord = await dispatchDiscord(discordUrl, {
        username: 'ServerPulse Cyber-SOC',
        embeds: [{
          title: `${tag} ${title}`,
          description: aiSummary || `Status pertahanan pada ${serverName}: ${status}`,
          color: embedColor,
          fields: [
            { name: 'Insiden', value: String(incidentId), inline: true },
            { name: 'Level', value: `Level ${level}`, inline: true },
            { name: 'Vektor', value: attackType, inline: true },
            { name: 'IP Penyerang', value: `${attackersCount} IP${topIp ? ` (${topIp})` : ''}`, inline: true },
            { name: 'MTTM', value: timingStr, inline: true },
            { name: 'Waktu', value: timestampStr, inline: true }
          ],
          footer: { text: 'ServerPulse Closed-Loop Defense' }
        }]
      });
    }

    return results;
  },

  async checkResourceThresholds({ serverId, serverName, cpuPercent = 0, ramPercent = 0, diskPercent = 0 }) {
    const settings = await DB.getSettings();
    const checks = [
      { val: Number(cpuPercent), max: Number(settings.alert_cpu_threshold) || 85, type: 'high_cpu', label: 'CPU' },
      { val: Number(ramPercent), max: Number(settings.alert_ram_threshold) || 90, type: 'high_ram', label: 'RAM' },
      { val: Number(diskPercent), max: Number(settings.alert_disk_threshold) || 90, type: 'high_disk', label: 'Disk' }
    ];
    for (const c of checks) {
      if (c.val >= c.max) {
        await this.sendAlert({
          serverId,
          serverName,
          eventType: c.type,
          message: `Beban ${c.label} mencapai ${c.val}% (batas alert: ${c.max}%).`
        }).catch(() => {});
      }
    }
  },

  async testNotification(params = {}) {
    const { token, chatId, discordUrl } = await resolveChannels(params);
    const results = { telegram: false, discord: false, errors: [] };

    if (token && chatId) {
      try {
        const res = await fetch(`https://api.telegram.org/bot${token}/sendMessage`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            chat_id: chatId,
            text: `<b>[TEST] ServerPulse Bot Aktif</b>\n\nNotifikasi Telegram berhasil terhubung.\nKetik /status atau /help untuk kendali langsung dari HP.\nWaktu: <code>${escapeHtml(new Date().toISOString())}</code>`,
            parse_mode: 'HTML'
          }),
          signal: AbortSignal.timeout(5000)
        });
        const data = await res.json();
        if (data.ok) results.telegram = true;
        else results.errors.push(`Telegram: ${data.description}`);
      } catch (err) {
        results.errors.push(`Telegram Error: ${err.message}`);
      }
    } else if (token || chatId) {
      results.errors.push('Telegram: Isi Bot Token dan Chat ID secara lengkap');
    }

    if (discordUrl) {
      try {
        const res = await fetch(discordUrl, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            content: '**ServerPulse Test Alert**: Koneksi Webhook Discord monitoring berhasil dikonfigurasi.'
          }),
          signal: AbortSignal.timeout(5000)
        });
        if (res.ok) results.discord = true;
        else results.errors.push(`Discord HTTP Status: ${res.status}`);
      } catch (err) {
        results.errors.push(`Discord Error: ${err.message}`);
      }
    }

    return results;
  }
};

Notifier.escapeHtml = escapeHtml;
Notifier.dispatchTelegram = dispatchTelegram;

module.exports = Notifier;
