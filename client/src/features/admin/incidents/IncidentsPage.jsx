import React from 'react';
import { RefreshCw, Clock, ShieldCheck, Activity, CheckCircle2 } from 'lucide-react';
import { formatDateTime, formatDurationMs } from '../../../utils/formatters';

export function IncidentsPage({ incidents, evalSummary, onRefresh }) {
  const mttm = formatDurationMs(evalSummary?.avg_mttm_ms);
  const mttr = formatDurationMs(evalSummary?.avg_mttr_ms);

  return (
    <section id="tab-incidents" className="space-y-5">
      <div className="tb-card rounded-2xl p-5 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h2 className="text-lg font-bold text-slate-900">Availability Incidents & SLA Evaluation</h2>
          <p className="text-xs text-slate-500 mt-0.5">
            Metrik ilmiah Mean Time to Mitigate (MTTM), Mean Time to Recovery (MTTR), serta riwayat downtime node.
          </p>
        </div>
        <button
          type="button"
          onClick={onRefresh}
          className="inline-flex items-center justify-center gap-1.5 px-3.5 py-2 rounded-xl bg-white border border-[#E5E9F2] hover:bg-slate-50 text-xs font-semibold text-slate-700"
        >
          <RefreshCw className="w-3.5 h-3.5" /> Refresh Riwayat
        </button>
      </div>

      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 sm:gap-4">
        <div className="tb-card rounded-2xl p-3.5 sm:p-4 min-w-0 overflow-hidden">
          <div className="text-[11px] sm:text-xs text-slate-500 flex items-center gap-1.5 min-w-0">
            <ShieldCheck className="w-3.5 h-3.5 text-indigo-600 shrink-0" />
            <span className="truncate">Total Insiden DDoS</span>
          </div>
          <div className="text-xl sm:text-2xl font-bold text-slate-900 mt-1 truncate">{evalSummary?.total_incidents ?? 0}</div>
        </div>
        <div className="tb-card rounded-2xl p-3.5 sm:p-4 min-w-0 overflow-hidden">
          <div className="text-[11px] sm:text-xs text-slate-500 flex items-center gap-1.5 min-w-0">
            <Clock className="w-3.5 h-3.5 text-amber-600 shrink-0" />
            <span className="truncate">Rata-rata MTTM</span>
          </div>
          <div className="text-lg sm:text-2xl font-bold text-slate-900 mt-1 flex items-baseline gap-1 min-w-0">
            <span className="truncate">{mttm.value}</span>
            <span className="text-[11px] sm:text-xs text-slate-500 shrink-0">{mttm.unit}</span>
          </div>
          {mttm.rawLabel && <div className="text-[10px] text-slate-400 mt-0.5 truncate font-mono">{mttm.rawLabel}</div>}
        </div>
        <div className="tb-card rounded-2xl p-3.5 sm:p-4 min-w-0 overflow-hidden">
          <div className="text-[11px] sm:text-xs text-slate-500 flex items-center gap-1.5 min-w-0">
            <Activity className="w-3.5 h-3.5 text-emerald-600 shrink-0" />
            <span className="truncate">Rata-rata MTTR</span>
          </div>
          <div className="text-lg sm:text-2xl font-bold text-slate-900 mt-1 flex items-baseline gap-1 min-w-0">
            <span className="truncate">{mttr.value}</span>
            <span className="text-[11px] sm:text-xs text-slate-500 shrink-0">{mttr.unit}</span>
          </div>
          {mttr.rawLabel && <div className="text-[10px] text-slate-400 mt-0.5 truncate font-mono">{mttr.rawLabel}</div>}
        </div>
        <div className="tb-card rounded-2xl p-3.5 sm:p-4 min-w-0 overflow-hidden">
          <div className="text-[11px] sm:text-xs text-slate-500 truncate">Unique Attacker IPs</div>
          <div className="text-xl sm:text-2xl font-bold text-[#4348B5] mt-1 truncate">{evalSummary?.unique_attacker_ips ?? 0}</div>
        </div>
      </div>

      <div className="tb-card rounded-2xl overflow-hidden">
        <div className="px-5 py-3.5 border-b border-[#E5E9F2]">
          <h3 className="text-sm font-bold text-slate-900">Riwayat Insiden Ketersediaan Server</h3>
        </div>

        <div className="md:hidden divide-y divide-slate-100">
          {incidents.length === 0 ? (
            <div className="px-4 py-8 text-center text-xs text-slate-400">
              Tidak ada insiden downtime atau alert tercatat.
            </div>
          ) : (
            incidents.map((inc, idx) => (
              <div key={inc.id || idx} className="p-4 space-y-2 text-xs bg-white">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-bold text-slate-900 truncate">{inc.server_name}</span>
                  {inc.resolved_at ? (
                    <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-bold bg-emerald-50 text-emerald-700 border border-emerald-200 shrink-0">
                      <CheckCircle2 className="w-3 h-3" /> Resolved
                    </span>
                  ) : (
                    <span className="px-2 py-0.5 rounded-full text-[10px] font-bold bg-rose-50 text-rose-700 border border-rose-200 shrink-0">
                      Active
                    </span>
                  )}
                </div>
                <div className="text-slate-600">{inc.details}</div>
                <div className="flex items-center justify-between text-[11px] font-mono text-slate-400">
                  <span>{inc.event_type} | {formatDateTime(inc.started_at)}</span>
                  <span>{inc.duration_seconds ? `${inc.duration_seconds}s` : 'Aktif'}</span>
                </div>
              </div>
            ))
          )}
        </div>

        <div className="hidden md:block overflow-x-auto">
          <table className="w-full text-left border-collapse soc-table">
            <thead>
              <tr>
                <th className="px-4 py-3">Server</th>
                <th className="px-4 py-3">Tipe Event</th>
                <th className="px-4 py-3">Detail</th>
                <th className="px-4 py-3">Waktu Mulai</th>
                <th className="px-4 py-3">Durasi</th>
                <th className="px-4 py-3">Status</th>
              </tr>
            </thead>
            <tbody className="text-xs">
              {incidents.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-8 text-center text-slate-400">
                    Tidak ada insiden downtime atau alert tercatat.
                  </td>
                </tr>
              ) : (
                incidents.map((inc, idx) => (
                  <tr key={inc.id || idx}>
                    <td className="px-4 py-3 font-semibold text-slate-900">{inc.server_name}</td>
                    <td className="px-4 py-3 font-mono text-[11px]">{inc.event_type}</td>
                    <td className="px-4 py-3 text-slate-600">{inc.details}</td>
                    <td className="px-4 py-3 text-[11px] font-mono">{formatDateTime(inc.started_at)}</td>
                    <td className="px-4 py-3 font-mono">{inc.duration_seconds ? `${inc.duration_seconds}s` : 'Aktif'}</td>
                    <td className="px-4 py-3">
                      {inc.resolved_at ? (
                        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-bold bg-emerald-50 text-emerald-700 border border-emerald-200">
                          <CheckCircle2 className="w-3 h-3" /> Resolved
                        </span>
                      ) : (
                        <span className="px-2 py-0.5 rounded-full text-[10px] font-bold bg-rose-50 text-rose-700 border border-rose-200">
                          Active
                        </span>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </section>
  );
}
