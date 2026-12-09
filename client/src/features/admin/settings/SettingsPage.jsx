import React, { useEffect, useState } from 'react';
import { Save, Bell, Cpu, Download, Search, MessageSquare, Key, RefreshCw, Copy, Check, Clock } from 'lucide-react';
import { OperatorManagerCard } from './OperatorManagerCard';

export function SettingsPage({ user, opsData, onChangePassword, pwa }) {
  const { settings, operators, savingSettings, detectingChat, saveSettings, rotateEnrollmentKey, testAlerts, detectTelegramChat, createOperator, deleteOperator } = opsData;
  const isSuperadmin = user?.role === 'superadmin' || user?.company_scope === '*';
  const hubOrigin = typeof window !== 'undefined' ? window.location.origin : 'https://70-153-26-64.sslip.io';
  const [installOs, setInstallOs] = useState('linux');
  const enrollCmd = settings.enrollment_key
    ? (installOs === 'windows'
      ? `iwr "${hubOrigin}/install.ps1?enroll_key=${settings.enrollment_key}&company=PT_Client&service=1" -UseBasicParsing | iex`
      : `curl -sSL "${hubOrigin}/install.sh?enroll_key=${settings.enrollment_key}&company=PT_Client&service=1" | sudo bash`)
    : '';
  const [copiedTarget, setCopiedTarget] = useState(null);
  const copyValue = (target, text) => {
    if (!text) return;
    navigator.clipboard?.writeText(text);
    setCopiedTarget(target);
    setTimeout(() => setCopiedTarget((prev) => (prev === target ? null : prev)), 2000);
  };
  const [form, setForm] = useState({
    netdata_host: 'http://localhost:19999',
    alert_cpu_threshold: '85',
    alert_ram_threshold: '90',
    alert_disk_threshold: '90',
    telegram_bot_token: '',
    telegram_chat_id: '',
    discord_webhook_url: '',
    offline_timeout_seconds: '25',
    gemini_api_key: ''
  });

  useEffect(() => {
    setForm((prev) => ({
      ...prev,
      netdata_host: settings.netdata_host || 'http://localhost:19999',
      alert_cpu_threshold: settings.alert_cpu_threshold || '85',
      alert_ram_threshold: settings.alert_ram_threshold || '90',
      alert_disk_threshold: settings.alert_disk_threshold || '90',
      telegram_bot_token: settings.telegram_bot_token || '',
      telegram_chat_id: settings.telegram_chat_id || '',
      discord_webhook_url: settings.discord_webhook_url || '',
      offline_timeout_seconds: settings.offline_timeout_seconds || '25',
      gemini_api_key: settings.gemini_api_key || ''
    }));
  }, [settings]);

  const handleSave = async (e) => {
    e.preventDefault();
    await saveSettings(form);
  };

  return (
    <section id="tab-settings" className="w-full space-y-5">
      <div className="tb-card rounded-2xl p-5 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div>
          <h2 className="text-lg font-bold text-slate-900">Settings, Alerts & Operator Access</h2>
          <p className="text-xs text-slate-500 mt-0.5">
            Atur target Netdata, ambang batas alarm, saluran notifikasi Telegram/Discord, akun operator RBAC, dan aplikasi HP (PWA).
          </p>
        </div>
        {pwa && !pwa.isStandalone && (
          <button
            type="button"
            onClick={pwa.promptInstall}
            className="inline-flex items-center justify-center gap-1.5 px-4 py-2 rounded-xl bg-[#4F46E5] hover:bg-[#4338CA] text-white text-xs font-semibold shrink-0 transition"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Pasang Aplikasi HP (PWA)</span>
          </button>
        )}
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-stretch">
        <div className="xl:col-span-6 flex flex-col gap-5 min-w-0">
          <form onSubmit={handleSave} className="flex-1 flex flex-col gap-5 text-xs">
            <div className="tb-card rounded-2xl p-5 space-y-4">
              <div className="flex items-center gap-2">
                <Cpu className="w-4 h-4 text-indigo-600" />
                <h3 className="text-sm font-bold text-slate-900">Netdata Agent & Resource Threshold</h3>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
                <div className="sm:col-span-2 lg:col-span-1">
                  <label className="block text-[11px] text-slate-500 mb-1">Netdata URL</label>
                  <input type="text" value={form.netdata_host} onChange={(e) => setForm({ ...form, netdata_host: e.target.value })} className="w-full px-3 py-2 rounded-xl bg-slate-50 border border-slate-200 font-mono" />
                </div>
                <div>
                  <label className="block text-[11px] text-slate-500 mb-1">CPU Threshold (%)</label>
                  <input type="number" value={form.alert_cpu_threshold} onChange={(e) => setForm({ ...form, alert_cpu_threshold: e.target.value })} className="w-full px-3 py-2 rounded-xl bg-slate-50 border border-slate-200 font-mono" />
                </div>
                <div>
                  <label className="block text-[11px] text-slate-500 mb-1">RAM Threshold (%)</label>
                  <input type="number" value={form.alert_ram_threshold} onChange={(e) => setForm({ ...form, alert_ram_threshold: e.target.value })} className="w-full px-3 py-2 rounded-xl bg-slate-50 border border-slate-200 font-mono" />
                </div>
                <div>
                  <label className="block text-[11px] text-slate-500 mb-1">Disk Threshold (%)</label>
                  <input type="number" value={form.alert_disk_threshold} onChange={(e) => setForm({ ...form, alert_disk_threshold: e.target.value })} className="w-full px-3 py-2 rounded-xl bg-slate-50 border border-slate-200 font-mono" />
                </div>
              </div>
            </div>

            <div className="tb-card rounded-2xl p-5 space-y-4">
              <div className="flex items-center gap-2">
                <Bell className="w-4 h-4 text-indigo-600" />
                <h3 className="text-sm font-bold text-slate-900">Telegram & Discord Alert Channels</h3>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-[11px] text-slate-500 mb-1">Telegram Bot Token</label>
                  <input type="text" placeholder="123456:ABC..." value={form.telegram_bot_token} onChange={(e) => setForm({ ...form, telegram_bot_token: e.target.value })} className="w-full px-3 py-2 rounded-xl bg-slate-50 border border-slate-200 font-mono" />
                </div>
                <div>
                  <label className="block text-[11px] text-slate-500 mb-1">Telegram Chat ID</label>
                  <div className="flex gap-1.5">
                    <input type="text" placeholder="mis. 987654321" value={form.telegram_chat_id} onChange={(e) => setForm({ ...form, telegram_chat_id: e.target.value })} className="flex-1 min-w-0 px-3 py-2 rounded-xl bg-slate-50 border border-slate-200 font-mono" />
                    <button
                      type="button"
                      disabled={detectingChat}
                      onClick={async () => {
                        const detected = await detectTelegramChat(form.telegram_bot_token);
                        if (detected) setForm((prev) => ({ ...prev, telegram_chat_id: detected }));
                      }}
                      className="inline-flex items-center gap-1 px-2.5 py-2 rounded-xl bg-[#ECEFFE] hover:bg-indigo-100 text-[#4348B5] font-semibold shrink-0 disabled:opacity-60"
                      title="Ambil Chat ID otomatis setelah kirim /start"
                    >
                      <Search className="w-3.5 h-3.5" />
                      <span>{detectingChat ? '...' : 'Deteksi'}</span>
                    </button>
                  </div>
                </div>
                <div className="sm:col-span-2">
                  <label className="block text-[11px] text-slate-500 mb-1">Discord Webhook URL</label>
                  <input type="text" placeholder="https://discord.com/api/webhooks/..." value={form.discord_webhook_url} onChange={(e) => setForm({ ...form, discord_webhook_url: e.target.value })} className="w-full px-3 py-2 rounded-xl bg-slate-50 border border-slate-200 font-mono" />
                </div>
              </div>

              <div className="rounded-xl bg-slate-50 border border-slate-200 p-3 space-y-1.5 text-[11px] text-slate-600">
                <div className="flex items-center gap-1.5 font-bold text-slate-800">
                  <MessageSquare className="w-3.5 h-3.5 text-indigo-600 shrink-0" />
                  <span>Panduan Aktivasi Bot Telegram HP (Notifikasi + Perintah 2-Arah)</span>
                </div>
                <div>1. Buat bot di Telegram via @BotFather (/newbot) lalu tempel Token ke kolom di atas.</div>
                <div>2. Buka chat bot baru Anda di HP lalu kirim /start, kemudian klik tombol Deteksi, Simpan Pengaturan, dan Uji Notifikasi.</div>
                <div className="font-mono text-[10px] text-indigo-700 break-words">
                  Perintah Bot HP: /status | /nodes | /threats | /sla | /settings | /mitigate 3 | /recover
                </div>
              </div>

              <div className="flex flex-col sm:flex-row sm:justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => testAlerts(form)}
                  className="w-full sm:w-auto px-4 py-2 rounded-xl border border-[#E5E9F2] bg-white hover:bg-slate-50 text-slate-700 font-semibold"
                >
                  Uji Notifikasi
                </button>
                <button
                  type="submit"
                  disabled={savingSettings}
                  className="w-full sm:w-auto inline-flex items-center justify-center gap-1.5 px-4 py-2 rounded-xl bg-[#4F46E5] hover:bg-[#4338CA] text-white font-semibold disabled:opacity-60"
                >
                  <Save className="w-3.5 h-3.5" />
                  <span>{savingSettings ? 'Menyimpan...' : 'Simpan Pengaturan'}</span>
                </button>
              </div>
            </div>

            <div className="tb-card rounded-2xl p-5 flex-1 flex flex-col justify-between gap-3">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Clock className="w-4 h-4 text-indigo-600" />
                  <h3 className="text-sm font-bold text-slate-900">Heartbeat Timeout & AI Forensic</h3>
                </div>
                <span className="text-[11px] text-slate-400">Opsional Gemini AI</span>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-12 gap-3 items-end">
                <div className="sm:col-span-4">
                  <label className="block text-[11px] text-slate-500 mb-1">Offline Timeout (detik)</label>
                  <input type="number" min="10" max="300" value={form.offline_timeout_seconds} onChange={(e) => setForm({ ...form, offline_timeout_seconds: e.target.value })} className="w-full px-3 py-2 rounded-xl bg-slate-50 border border-slate-200 font-mono" />
                </div>
                <div className="sm:col-span-5">
                  <label className="block text-[11px] text-slate-500 mb-1">Gemini API Key (Opsional)</label>
                  <input type="password" autoComplete="new-password" placeholder="AIza... (kosong = Rule-Based)" value={form.gemini_api_key} onChange={(e) => setForm({ ...form, gemini_api_key: e.target.value })} className="w-full px-3 py-2 rounded-xl bg-slate-50 border border-slate-200 font-mono" />
                </div>
                <div className="sm:col-span-3">
                  <button type="submit" disabled={savingSettings} className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-xl bg-slate-900 hover:bg-slate-800 text-white font-semibold disabled:opacity-60">
                    <Save className="w-3.5 h-3.5" />
                    <span>{savingSettings ? '...' : 'Simpan'}</span>
                  </button>
                </div>
              </div>
            </div>
          </form>
        </div>

        <div className="xl:col-span-6 flex flex-col gap-5 min-w-0">
          <OperatorManagerCard
            user={user}
            operators={operators}
            onCreateOperator={createOperator}
            onDeleteOperator={deleteOperator}
            onChangePassword={onChangePassword}
            portalUrl={hubOrigin}
            copiedPortal={copiedTarget === 'portal'}
            onCopyPortal={() => copyValue('portal', hubOrigin)}
          />
        </div>

        {isSuperadmin && (
          <div className="xl:col-span-12 tb-card rounded-2xl p-5 space-y-3 text-xs min-w-0">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Key className="w-4 h-4 text-indigo-600" />
                <h3 className="text-sm font-bold text-slate-900">Client Auto-Enrollment Key (Pasang Langsung di Client)</h3>
              </div>
              <button
                type="button"
                onClick={rotateEnrollmentKey}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-[#ECEFFE] hover:bg-indigo-100 text-[#4348B5] font-semibold"
              >
                <RefreshCw className="w-3 h-3" /> Putar Key
              </button>
            </div>
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-center">
              <div className="lg:col-span-5 space-y-2.5 min-w-0">
                <p className="text-slate-500">
                  Jalankan perintah ini langsung di server client untuk mendaftar otomatis ke VPS tanpa membuka dashboard lebih dulu (ganti <code className="font-mono">PT_Client</code>).
                </p>
                <div className="flex items-center gap-2">
                  <input type="text" readOnly value={settings.enrollment_key || 'Memuat key...'} className="flex-1 min-w-0 px-3 py-2 rounded-xl bg-slate-50 border border-slate-200 font-mono text-[11px]" />
                  <button
                    type="button"
                    onClick={() => copyValue('key', settings.enrollment_key)}
                    className="inline-flex items-center gap-1 px-3 py-2 rounded-xl bg-white hover:bg-slate-50 border border-slate-200 text-slate-700 font-semibold shrink-0"
                  >
                    {copiedTarget === 'key' ? <Check className="w-3.5 h-3.5 text-emerald-600" /> : <Copy className="w-3.5 h-3.5" />}
                    <span>{copiedTarget === 'key' ? 'Tersalin!' : 'Salin Key'}</span>
                  </button>
                </div>
              </div>
              {enrollCmd && (
                <div className="lg:col-span-7 rounded-xl bg-slate-900 p-3.5 space-y-2 min-w-0">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="inline-flex items-center gap-1 rounded-lg bg-slate-800 p-0.5">
                      <button type="button" onClick={() => setInstallOs('linux')} className={`px-2 py-0.5 rounded-md text-[10px] font-semibold ${installOs === 'linux' ? 'bg-indigo-600 text-white' : 'text-slate-300 hover:text-white'}`}>Linux (.sh)</button>
                      <button type="button" onClick={() => setInstallOs('windows')} className={`px-2 py-0.5 rounded-md text-[10px] font-semibold ${installOs === 'windows' ? 'bg-indigo-600 text-white' : 'text-slate-300 hover:text-white'}`}>Windows (.ps1)</button>
                    </div>
                    <button
                      type="button"
                      onClick={() => copyValue('cmd', enrollCmd)}
                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white text-[11px] font-semibold shrink-0"
                    >
                      {copiedTarget === 'cmd' ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                      <span>{copiedTarget === 'cmd' ? 'Tersalin!' : 'Salin Install'}</span>
                    </button>
                  </div>
                  <pre className="text-slate-100 text-[11px] font-mono overflow-x-auto whitespace-pre-wrap break-all">
                    {enrollCmd}
                  </pre>
                </div>
              )}
            </div>
          </div>
        )}
      </div>
    </section>
  );
}
