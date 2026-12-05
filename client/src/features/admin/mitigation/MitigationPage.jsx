import React, { useState } from 'react';
import { Shield, Zap, Flame, RotateCcw, Terminal, RefreshCw } from 'lucide-react';

const MITIGATION_LEVELS = [
  {
    level: 1,
    title: 'Level 1: ICMP & Packet Rate Guard',
    playbook: 'playbook_l3.yml',
    desc: 'Membatasi ping flood & packet rate burst menggunakan chain SERVERPULSE_DDOS.',
    badge: 'Layer 3',
    accent: 'border-amber-200 bg-amber-50/40',
    btn: 'bg-amber-600 hover:bg-amber-700',
    Icon: Shield
  },
  {
    level: 2,
    title: 'Level 2: TCP SYN & Connection Shield',
    playbook: 'playbook_l4.yml',
    desc: 'Mengaktifkan SYN cookies & pembatasan koneksi paralel TCP pada port sasaran.',
    badge: 'Layer 4',
    accent: 'border-orange-200 bg-orange-50/40',
    btn: 'bg-orange-600 hover:bg-orange-700',
    Icon: Zap
  },
  {
    level: 3,
    title: 'Level 3: HTTP Request Rate Limiter',
    playbook: 'playbook_l7.yml',
    desc: 'Mengaktifkan blokir HTTP 429 & rate limit Nginx/Edge tanpa mengganggu telemetry.',
    badge: 'Layer 7',
    accent: 'border-rose-200 bg-rose-50/40',
    btn: 'bg-rose-600 hover:bg-rose-700',
    Icon: Flame
  }
];

export function MitigationPage({ servers, ddosData }) {
  const [targetServerId, setTargetServerId] = useState('local-host');
  const { stats, ansibleLogs, triggerMitigation, triggerRecovery, fetchIntel } = ddosData;
  const activeLevel = stats?.current_defense_level ?? 0;

  return (
    <section id="tab-mitigation" className="space-y-5">
      <div className="tb-card rounded-2xl p-5 flex flex-col md:flex-row md:items-center md:justify-between gap-4">
        <div>
          <h2 className="text-lg font-bold text-slate-900">Closed-Loop 3-Level Mitigation Control</h2>
          <p className="text-xs text-slate-500 mt-0.5">
            Eksekusi manual playbook Ansible atau pengiriman perintah mitigasi ke Remote Agent.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 w-full md:w-auto max-w-full min-w-0">
          <select
            aria-label="Target node mitigasi"
            value={targetServerId}
            onChange={(e) => setTargetServerId(e.target.value)}
            className="w-full sm:w-auto max-w-full min-w-0 truncate px-3 py-2 rounded-xl bg-slate-50 border border-slate-200 text-xs font-semibold text-slate-800"
          >
            {servers.map((s) => (
              <option key={s.id} value={s.id}>
                {s.name} ({s.id})
              </option>
            ))}
          </select>

          <span className="px-3 py-2 rounded-xl bg-[#ECEFFE] text-[#4348B5] text-xs font-mono font-bold">
            Active: Level {activeLevel}
          </span>
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        {MITIGATION_LEVELS.map((item) => {
          const IconComp = item.Icon;
          return (
            <div key={item.level} className={`tb-card rounded-2xl p-5 border flex flex-col justify-between gap-4 ${item.accent}`}>
              <div>
                <div className="flex items-center justify-between gap-2">
                  <span className="px-2.5 py-0.5 rounded-full text-[11px] font-bold bg-white border border-slate-200 text-slate-700">
                    {item.badge}
                  </span>
                  <IconComp className="w-5 h-5 text-slate-700" />
                </div>
                <h3 className="text-sm font-bold text-slate-900 mt-3">{item.title}</h3>
                <p className="text-xs text-slate-600 mt-1 leading-relaxed">{item.desc}</p>
                <div className="mt-2 font-mono text-[11px] text-slate-500">Playbook: {item.playbook}</div>
              </div>

              <button
                type="button"
                onClick={() => triggerMitigation(item.level, targetServerId)}
                className={`w-full py-2 px-3 rounded-xl text-white text-xs font-semibold transition ${item.btn}`}
              >
                Aktifkan Mitigasi L{item.level}
              </button>
            </div>
          );
        })}
      </div>

      <div className="tb-card rounded-2xl p-4 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 bg-emerald-50/40 border-emerald-200">
        <div>
          <div className="text-sm font-bold text-slate-900">Self-Healing Recovery & Normalisasi</div>
          <div className="text-xs text-slate-600">Menjalankan playbook_recovery.yml untuk membersihkan chain blokir dan kembali ke Level 0.</div>
        </div>
        <button
          type="button"
          onClick={() => triggerRecovery(targetServerId)}
          className="w-full sm:w-auto inline-flex items-center justify-center gap-1.5 px-4 py-2.5 sm:py-2 rounded-xl bg-emerald-600 hover:bg-emerald-700 text-white text-xs font-semibold shrink-0 transition"
        >
          <RotateCcw className="w-3.5 h-3.5" /> Normalisasi ke Level 0
        </button>
      </div>

      <div className="tb-card rounded-2xl overflow-hidden">
        <div className="px-5 py-3.5 border-b border-[#E5E9F2] flex items-center justify-between">
          <div className="flex items-center gap-2 text-xs font-bold text-slate-800">
            <Terminal className="w-4 h-4 text-indigo-600" />
            <span>Live Ansible & Closed-Loop Execution Console</span>
          </div>
          <button
            type="button"
            onClick={fetchIntel}
            className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg border border-slate-200 text-xs text-slate-600 hover:bg-slate-50"
          >
            <RefreshCw className="w-3 h-3" /> Refresh Log
          </button>
        </div>
        <div className="terminal-window p-3.5 sm:p-4 max-h-72 overflow-y-auto overflow-x-auto text-[11px] sm:text-xs break-words space-y-1">
          {!ansibleLogs || ansibleLogs.length === 0 ? (
            <div className="text-slate-400">Belum ada eksekusi playbook tercatat pada sesi ini.</div>
          ) : (
            ansibleLogs.map((log, idx) => (
              <div key={idx} className="whitespace-pre-wrap">
                <span className="text-indigo-300">[{log.timestamp || 'LOG'}]</span>{' '}
                <span className="text-emerald-300">[L{log.level ?? 0}]</span>{' '}
                <span>{log.message || JSON.stringify(log)}</span>
              </div>
            ))
          )}
        </div>
      </div>
    </section>
  );
}
