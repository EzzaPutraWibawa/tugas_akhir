const DB = require('../repositories');
const Notifier = require('./notifier');
const AnsibleRunner = require('./ansible_runner');
const { broadcast } = require('../shared/ws/broadcaster');
const { resolvePublicDashboardUrl } = require('../utils/ipExtractor');
const {
  BOT_COMMANDS,
  MAIN_REPLY_KEYBOARD,
  buildQuickInlineKeyboard,
  normalizeIncomingCommand,
  callBotMethod
} = require('../utils/telegramMenus');

const isServerless = Boolean(
  process.env.NETLIFY ||
  process.env.AWS_LAMBDA_FUNCTION_NAME ||
  process.env.DISABLE_AUTO_START === 'true'
);

const { escapeHtml, dispatchTelegram } = Notifier;

class TelegramBotService {
  constructor() {
    this.running = false;
    this.offset = 0;
    this.timer = null;
    this.pollAbort = null;
    this.activeToken = '';
    this.lastSeenChat = null;
  }

  async resolveConfig(tokenOverride = '') {
    const settings = await DB.getSettings();
    const rawOverride = String(tokenOverride || '').trim();
    const token = (rawOverride && !rawOverride.includes('...'))
      ? rawOverride
      : (settings.telegram_bot_token || process.env.TELEGRAM_BOT_TOKEN || '');
    const chatId = String(settings.telegram_chat_id || process.env.TELEGRAM_CHAT_ID || '').trim();
    return { token: String(token || '').trim(), chatId, settings };
  }

  async fetchUpdates(token, offset = 0, timeoutSec = 10) {
    this.pollAbort = new AbortController();
    const timeoutHandle = setTimeout(() => this.pollAbort?.abort(), (timeoutSec + 4) * 1000);
    try {
      const url = `https://api.telegram.org/bot${token}/getUpdates?offset=${offset}&timeout=${timeoutSec}&allowed_updates=${encodeURIComponent('["message","callback_query"]')}`;
      const res = await fetch(url, { signal: this.pollAbort.signal });
      const data = await res.json();
      if (!data.ok) return { ok: false, error: data.description || `HTTP ${res.status}`, updates: [] };
      return { ok: true, updates: Array.isArray(data.result) ? data.result : [] };
    } finally {
      clearTimeout(timeoutHandle);
      this.pollAbort = null;
    }
  }

  async syncBotMenu(token) {
    await callBotMethod(token, 'setMyCommands', { commands: BOT_COMMANDS });
    await callBotMethod(token, 'setChatMenuButton', { menu_button: { type: 'commands' } });
  }

  async answerCallbackQuery(token, callbackId) {
    if (callbackId) await callBotMethod(token, 'answerCallbackQuery', { callback_query_id: callbackId }, 3000);
  }

  captureChatFromUpdate(upd) {
    const chat = upd?.message?.chat || upd?.callback_query?.message?.chat;
    if (!chat || !chat.id) return null;
    this.lastSeenChat = {
      chat_id: String(chat.id),
      username: chat.username || '',
      label: chat.first_name || chat.title || chat.username || 'Telegram User',
      seen_at: Date.now()
    };
    return this.lastSeenChat;
  }

  async formatStatusReply(settings) {
    const [servers, ddosStats] = await Promise.all([DB.getServers(), DB.getDdosSummaryStats()]);
    const online = servers.filter((s) => s.status === 'online').length;
    const attacked = servers.filter((s) => s.is_under_attack).length;
    const offline = servers.filter((s) => s.status === 'offline').length;
    const onlineList = servers.filter((s) => s.status === 'online');
    const rankSource = onlineList.length > 0 ? onlineList : servers;
    const topBusy = [...rankSource]
      .sort((a, b) => Number(b.latest_metrics?.cpu_percent || 0) - Number(a.latest_metrics?.cpu_percent || 0))[0];
    const tunnelUrl = resolvePublicDashboardUrl(settings);

    return (
      `<b>[STATUS] ServerPulse Cyber-SOC</b>\n\n` +
      `<b>Armada</b>: ${online}/${servers.length} Online | Diserang: ${attacked} | Offline: ${offline}\n` +
      `<b>Pertahanan</b>: Level ${ddosStats.current_defense_level || 0} (${escapeHtml(ddosStats.current_status || 'NORMAL')})\n` +
      `<b>Mode Closed-Loop</b>: ${escapeHtml(String(settings.closed_loop_mode || 'auto').toUpperCase())}\n` +
      (topBusy ? `<b>Node Terpadat</b>: <code>${escapeHtml(topBusy.name)}</code> (CPU ${Number(topBusy.latest_metrics?.cpu_percent || 0)}% | RAM ${Number(topBusy.latest_metrics?.memory_percent || 0)}%)\n` : '') +
      `<a href="${escapeHtml(tunnelUrl)}">Buka Dashboard</a>`
    );
  }

  async formatNodesReply() {
    const servers = await DB.getServers();
    if (servers.length === 0) return '<b>[NODES]</b> Belum ada server terdaftar.';
    const lines = servers.slice(0, 12).map((s) => {
      const cpu = Number(s.latest_metrics?.cpu_percent || 0);
      const ram = Number(s.latest_metrics?.memory_percent || 0);
      const state = s.is_under_attack ? `DISERANG L${s.defense_level || 3}` : String(s.status || 'offline').toUpperCase();
      return `- <b>${escapeHtml(s.name)}</b> [${escapeHtml(state)}]\n  Tenant: ${escapeHtml(s.company_name || 'Internal')} | CPU ${cpu}% | RAM ${ram}%`;
    });
    return `<b>[NODES] Daftar Armada (${servers.length})</b>\n\n${lines.join('\n')}`;
  }

  async formatThreatsReply() {
    const [incidents, stats] = await Promise.all([DB.getDdosIncidents(5), DB.getDdosSummaryStats()]);
    if (!incidents.length) {
      return `<b>[THREATS]</b> Belum ada insiden DDoS tercatat. Total diblokir: ${stats.total_attackers_blocked || 0}.`;
    }
    const lines = incidents.map((i) => (
      `- <code>${escapeHtml(i.incident_id)}</code> [L${i.mitigation_level || 0} ${escapeHtml(i.status)}]\n  ${escapeHtml(i.attack_type)} (${escapeHtml(i.server_id || 'local-host')})`
    ));
    return `<b>[THREATS] 5 Insiden Terbaru</b>\nTotal Diblokir: ${stats.total_attackers_blocked || 0} IP\n\n${lines.join('\n')}`;
  }

  async formatSlaReply() {
    const sla = await DB.getEvaluationSummary();
    return (
      `<b>[SLA] Evaluasi MTTM dan MTTR</b>\n\n` +
      `<b>Total Insiden DDoS</b>: ${sla?.total_incidents ?? 0}\n` +
      `<b>Rata-rata MTTM</b>: ${sla?.avg_mttm_ms ?? 0} ms\n` +
      `<b>Rata-rata MTTR</b>: ${sla?.avg_mttr_ms ?? 0} ms\n` +
      `<b>Unique Attacker IPs</b>: ${sla?.unique_attacker_ips ?? 0}`
    );
  }

  async handleCommand(rawText, senderChatId, tokenOverride = '') {
    const text = normalizeIncomingCommand(rawText);
    if (!text.startsWith('/')) return null;
    const [rawCmd, arg1] = text.split(/\s+/);
    const cmd = rawCmd.split('@')[0].toLowerCase();
    const { token, chatId: configuredChatId, settings } = await this.resolveConfig(tokenOverride);

    if (cmd === '/start' || cmd === '/help' || cmd === '/id') {
      const reply =
        `<b>[BOT] ServerPulse Cyber-SOC Telegram</b>\n\n` +
        `Chat ID Anda: <code>${escapeHtml(senderChatId)}</code>\n` +
        `Ketuk ikon <b>Menu (/)</b> di kiri kotak ketik atau gunakan tombol cepat di bawah untuk kontrol tanpa mengetik manual.`;
      if (token) await dispatchTelegram(token, senderChatId, reply, 'HTML', MAIN_REPLY_KEYBOARD);
      return reply;
    }

    if (configuredChatId && String(senderChatId) !== configuredChatId) {
      const denied = `Akses ditolak. Chat ID <code>${escapeHtml(senderChatId)}</code> tidak terdaftar sebagai operator ServerPulse.`;
      if (token) await dispatchTelegram(token, senderChatId, denied, 'HTML');
      return denied;
    }

    let reply = '';
    if (cmd === '/status') reply = await this.formatStatusReply(settings);
    else if (cmd === '/nodes') reply = await this.formatNodesReply();
    else if (cmd === '/threats') reply = await this.formatThreatsReply();
    else if (cmd === '/sla') reply = await this.formatSlaReply();
    else if (cmd === '/settings') {
      reply =
        `<b>[SETTINGS] Konfigurasi Alert Aktif</b>\n\n` +
        `CPU Threshold: ${escapeHtml(settings.alert_cpu_threshold || 85)}%\n` +
        `RAM Threshold: ${escapeHtml(settings.alert_ram_threshold || 90)}%\n` +
        `Disk Threshold: ${escapeHtml(settings.alert_disk_threshold || 90)}%\n` +
        `Mode Closed-Loop: ${escapeHtml(String(settings.closed_loop_mode || 'auto').toUpperCase())}`;
    } else if (cmd === '/mitigate') {
      const lvl = Math.min(3, Math.max(1, parseInt(arg1, 10) || 3));
      const execResult = await AnsibleRunner.executeMitigation(lvl, { serverName: 'Telegram Command', serverId: 'local-host' });
      broadcast({ type: 'ddos_mitigation_triggered', data: { level: lvl, execution: execResult, timestamp: Date.now() } });
      reply = `<b>[MITIGATED]</b> Playbook Level ${lvl} (<code>${escapeHtml(execResult.playbook)}</code>) selesai dijalankan dalam ${execResult.duration_ms || 0} ms.`;
    } else if (cmd === '/recover') {
      await AnsibleRunner.executeRecovery({ serverName: 'Telegram Command', serverId: 'local-host' });
      const rec = await DB.markLatestIncidentRecovered(Date.now());
      broadcast({ type: 'ddos_status_reset', data: { status: 'NORMAL', mitigation_level: 0, timestamp: Date.now() } });
      reply = `<b>[RECOVERED]</b> Pertahanan dinormalisasi ke Level 0 (MTTR: ${rec?.mttr_ms || 0} ms).`;
    } else {
      reply = 'Perintah tidak dikenali. Ketik /help untuk daftar perintah.';
    }

    if (token && reply) await dispatchTelegram(token, senderChatId, reply, 'HTML', buildQuickInlineKeyboard());
    return reply;
  }

  async processUpdate(upd, tokenOverride = '') {
    this.captureChatFromUpdate(upd);
    if (upd?.callback_query) {
      const { token } = await this.resolveConfig(tokenOverride);
      const cb = upd.callback_query;
      await this.answerCallbackQuery(token, cb.id);
      const cbChatId = cb.message?.chat?.id || cb.from?.id;
      const dataText = String(cb.data || '');
      if (cbChatId && dataText.startsWith('cmd:')) {
        return this.handleCommand(dataText.slice(4), String(cbChatId), token || tokenOverride);
      }
      return null;
    }
    const msg = upd?.message;
    if (!msg || !msg.text || !msg.chat?.id) return null;
    return this.handleCommand(msg.text, String(msg.chat.id), tokenOverride);
  }

  async detectRecentChatId(tokenOverride = '') {
    const { token } = await this.resolveConfig(tokenOverride);
    if (!token) return { success: false, error: 'Masukkan Bot Token Telegram terlebih dahulu.' };

    const wasRunning = this.running;
    if (wasRunning) {
      this.stopBot();
      await new Promise((r) => setTimeout(r, 150));
    }

    try {
      const res = await this.fetchUpdates(token, Math.max(0, this.offset), 1);
      if (!res.ok) return { success: false, error: `Telegram API: ${res.error}` };
      const latest = [...res.updates].reverse().find((u) => u.message?.chat?.id);
      if (latest) {
        this.offset = Math.max(this.offset, latest.update_id + 1);
        const info = this.captureChatFromUpdate(latest);
        return { success: true, ...info };
      }
      if (this.lastSeenChat && Date.now() - this.lastSeenChat.seen_at < 600000) {
        return { success: true, ...this.lastSeenChat };
      }
      return {
        success: false,
        error: 'Belum ada pesan masuk. Buka bot Telegram di HP lalu kirim /start, kemudian klik Deteksi Chat ID lagi.'
      };
    } finally {
      if (wasRunning) this.startBot();
    }
  }

  async pollOnce() {
    if (!this.running) return;
    let delayMs = 1000;
    try {
      const { token } = await this.resolveConfig();
      if (!token) {
        this.stopBot();
        return;
      }
      this.activeToken = token;
      const res = await this.fetchUpdates(token, this.offset, 12);
      if (res.ok) {
        for (const upd of res.updates) {
          this.offset = Math.max(this.offset, upd.update_id + 1);
          await this.processUpdate(upd, token);
        }
      } else {
        delayMs = 5000;
      }
    } catch (_) {
      delayMs = 5000;
    }
    if (this.running) {
      this.timer = setTimeout(() => this.pollOnce(), delayMs);
    }
  }

  async startBot() {
    if (isServerless || process.env.ENABLE_BACKGROUND_WORKERS === 'false' || process.env.ENABLE_TELEGRAM_BOT === 'false') return false;
    const { token } = await this.resolveConfig();
    if (!token) return false;
    if (this.running && this.activeToken === token) return true;
    this.stopBot();
    this.running = true;
    this.activeToken = token;
    console.log('[TelegramBot] Listener chat bot 2-arah aktif.');
    this.syncBotMenu(token).catch(() => {});
    this.pollOnce();
    return true;
  }

  stopBot() {
    this.running = false;
    if (this.timer) clearTimeout(this.timer);
    this.timer = null;
    try { this.pollAbort?.abort(); } catch (_) {}
  }

  async reconfigure() {
    this.stopBot();
    return this.startBot();
  }
}

module.exports = new TelegramBotService();
