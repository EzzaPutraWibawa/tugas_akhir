const DB = require('../db');

// Cache to prevent alert spamming (cooldown 5 minutes per server per event)
const alertCooldowns = new Map();
const COOLDOWN_MS = 5 * 60 * 1000;
const DDOS_COOLDOWN_MS = 15 * 1000;

async function resolveChannels(overrides = {}) {
  const settings = await DB.getSettings();
  return {
    token: overrides.telegram_bot_token || settings.telegram_bot_token || process.env.TELEGRAM_BOT_TOKEN || '',
    chatId: overrides.telegram_chat_id || settings.telegram_chat_id || process.env.TELEGRAM_CHAT_ID || '',
    discordUrl: overrides.discord_webhook_url || settings.discord_webhook_url || process.env.DISCORD_WEBHOOK_URL || ''
  };
}

async function dispatchTelegram(token, chatId, text) {
  if (!token || !chatId) return false;
  try {
    const res = await fetch(`https://api.telegram.org/bot${token}/sendMessage`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        chat_id: chatId,
        text,
        parse_mode: 'Markdown'
      }),
      signal: AbortSignal.timeout(5000)
    });
    const data = await res.json();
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
  async sendAlert({ serverId, serverName, eventType, message, level = 'warning' }) {
    const key = `${serverId}_${eventType}`;
    const now = Date.now();
    const lastSent = alertCooldowns.get(key) || 0;

    // Recovery alerts bypass cooldown
    if (eventType !== 'recovered' && (now - lastSent < COOLDOWN_MS)) {
      return { skipped: true, reason: 'Cooldown active' };
    }
    alertCooldowns.set(key, now);

    const { token, chatId, discordUrl } = await resolveChannels();
    const results = { telegram: false, discord: false };

    let icon = '⚠️';
    let title = 'SERVER ALERT';
    if (eventType === 'offline') {
      icon = '🚨';
      title = 'SERVER DOWN / OFFLINE';
    } else if (eventType === 'recovered') {
      icon = '✅';
      title = 'SERVER RECOVERED';
    } else if (eventType === 'high_cpu') {
      icon = '🔥';
      title = 'HIGH CPU USAGE';
    } else if (eventType === 'high_ram') {
      icon = '💾';
      title = 'HIGH MEMORY USAGE';
    }

    const timestampStr = new Date().toLocaleString('id-ID', { timeZoneName: 'short' });
    const dashboardUrl = process.env.PUBLIC_DASHBOARD_URL || 'http://localhost:3000';

    if (token && chatId) {
      const tgText = `${icon} *${title}*\n\n` +
        `🖥️ *Server*: \`${serverName}\`\n` +
        `📌 *Event*: ${eventType.toUpperCase()}\n` +
        `📝 *Detail*: ${message}\n` +
        `⏰ *Waktu*: ${timestampStr}\n` +
        `🌐 *Monitoring*: [ServerPulse Dashboard](${dashboardUrl})`;
      results.telegram = await dispatchTelegram(token, chatId, tgText);
    }

    if (discordUrl) {
      let embedColor = 0xffa500;
      if (eventType === 'offline') embedColor = 0xff0000;
      if (eventType === 'recovered') embedColor = 0x00ff00;

      results.discord = await dispatchDiscord(discordUrl, {
        username: 'ServerPulse Monitor',
        avatar_url: 'https://img.icons8.com/fluency/96/server.png',
        embeds: [
          {
            title: `${icon} ${title}: ${serverName}`,
            description: message,
            color: embedColor,
            fields: [
              { name: 'Server', value: serverName, inline: true },
              { name: 'Event', value: eventType, inline: true },
              { name: 'Timestamp', value: timestampStr, inline: false }
            ],
            footer: { text: 'ServerPulse Real-Time Observability' }
          }
        ]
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

    const { token, chatId, discordUrl } = await resolveChannels();
    if ((!token || !chatId) && !discordUrl) {
      return { telegram: false, discord: false, skipped: true, reason: 'No notification channel configured' };
    }

    const isRecovery = status === 'NORMAL' || level === 0;
    const icon = isRecovery ? '✅' : '🛡️';
    const title = isRecovery
      ? 'SELF-HEALING RECOVERY COMPLETE'
      : `DDOS MITIGATION TRIGGERED (LEVEL ${level})`;
    const dashboardUrl = process.env.PUBLIC_DASHBOARD_URL || 'http://localhost:3000';
    const timestampStr = new Date().toLocaleString('id-ID', { timeZoneName: 'short' });
    const timingStr = mttmMs > 0 ? `${mttmMs} ms` : '-';

    const results = { telegram: false, discord: false };

    if (token && chatId) {
      const tgText = `${icon} *${title}*\n\n` +
        `🆔 *Insiden*: \`${incidentId}\`\n` +
        `🖥️ *Target*: \`${serverName}\`\n` +
        `⚔️ *Vektor*: ${attackType}\n` +
        `👥 *Penyerang*: ${attackersCount} IP${topIp ? ` (Utama: \`${topIp}\`)` : ''}\n` +
        `⏱️ *MTTM*: ${timingStr}\n` +
        (aiSummary ? `🧠 *Analisis*: ${aiSummary}\n` : '') +
        `⏰ *Waktu*: ${timestampStr}\n` +
        `🌐 [Buka Cyber-SOC](${dashboardUrl})`;
      results.telegram = await dispatchTelegram(token, chatId, tgText);
    }

    if (discordUrl) {
      const embedColor = isRecovery ? 0x10b981 : (level >= 3 ? 0xef4444 : 0xf59e0b);
      results.discord = await dispatchDiscord(discordUrl, {
        username: 'ServerPulse Cyber-SOC',
        embeds: [
          {
            title: `${icon} ${title}`,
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
          }
        ]
      });
    }

    return results;
  },

  async testNotification(params = {}) {
    const settings = await DB.getSettings();
    const token = params.telegram_bot_token || settings.telegram_bot_token;
    const chatId = params.telegram_chat_id || settings.telegram_chat_id;
    const discordUrl = params.discord_webhook_url || settings.discord_webhook_url;

    const results = { telegram: false, discord: false, errors: [] };

    if (token && chatId) {
      try {
        const res = await fetch(`https://api.telegram.org/bot${token}/sendMessage`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            chat_id: chatId,
            text: `🔔 *ServerPulse Test Alert*\n\nKoneksi bot Telegram monitoring berhasil dikonfigurasi!\nWaktu: ${new Date().toISOString()}`,
            parse_mode: 'Markdown'
          }),
          signal: AbortSignal.timeout(5000)
        });
        const data = await res.json();
        if (data.ok) results.telegram = true;
        else results.errors.push(`Telegram: ${data.description}`);
      } catch (err) {
        results.errors.push(`Telegram Error: ${err.message}`);
      }
    }

    if (discordUrl) {
      try {
        const res = await fetch(discordUrl, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            content: "🔔 **ServerPulse Test Alert**: Koneksi Webhook Discord monitoring berhasil dikonfigurasi!"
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

module.exports = Notifier;
