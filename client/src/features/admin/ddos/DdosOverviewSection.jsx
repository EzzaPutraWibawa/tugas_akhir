import React from 'react';
import { ShieldCheck, Smartphone, RefreshCw, RotateCcw, Ban, AlertOctagon, Monitor } from 'lucide-react';

export function DdosOverviewSection({
  stats,
  deviceStats,
  onToggleMode,
  onOpenTermuxModal,
  onRefresh,
  onResetL0,
  isReadOnly = false
}) {
  const isAuto = (stats?.closed_loop_mode || 'auto') === 'auto';
  const totalIncidents = stats?.total_incidents ?? 0;
  const totalBlocked = stats?.total_attackers_blocked ?? 0;
  const level = stats?.current_defense_level ?? 0;
  const dominantOs = deviceStats?.distribution?.[0]?.os || 'Belum ada data';

  return (
    <div className="space-y-5">
      <div className="tb-card rounded-2xl p-5 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4 bg-gradient-to-r from-white via-indigo-50/50 to-rose-50/40">
        <div className="flex items-start gap-3.5">
          <div className="w-11 h-11 rounded-xl bg-[#ECEFFE] border border-indigo-200 flex items-center justify-center shrink-0">
            <ShieldCheck className="w-6 h-6 text-[#4348B5]" />
          </div>
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="text-lg font-bold text-slate-900">Threat Intelligence & Device Forensics</h2>
              <button
                type="button"
                disabled={isReadOnly}
                onClick={() => !isReadOnly && onToggleMode()}
                className={`px-2.5 py-0.5 rounded-full text-[11px] font-bold border transition disabled:opacity-80 disabled:cursor-default ${
                  isAuto
                    ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                    : 'bg-amber-50 text-amber-700 border-amber-200'
                }`}
              >
                MODE: {isAuto ? 'AUTO CLOSED-LOOP' : 'MANUAL OPERATOR'}
              </button>
            </div>
            <p className="text-xs text-slate-500 mt-1">
              Identifikasi IP penyerang nyata, sidik jari OS/User-Agent, port sasaran, dan metrik mitigasi DDoS L3/L4/L7.
            </p>
          </div>
        </div>

        <div className="grid grid-cols-2 sm:flex sm:flex-wrap items-center gap-2 w-full lg:w-auto">
          {!isReadOnly && (
            <button
              type="button"
              onClick={onOpenTermuxModal}
              className="col-span-2 sm:col-auto inline-flex items-center justify-center gap-1.5 px-3.5 py-2 rounded-xl bg-[#4F46E5] hover:bg-[#4338CA] text-white text-xs font-semibold transition"
            >
              <Smartphone className="w-3.5 h-3.5 shrink-0" />
              <span>Uji via Termux HP</span>
            </button>
          )}
          <button
            type="button"
            onClick={onRefresh}
            className="inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-xl bg-white border border-[#E5E9F2] text-slate-700 hover:bg-slate-50 text-xs font-semibold transition"
          >
            <RefreshCw className="w-3.5 h-3.5 shrink-0" /> Refresh
          </button>
          {!isReadOnly && (
            <button
              type="button"
              onClick={onResetL0}
              className="inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-xl bg-emerald-50 border border-emerald-200 text-emerald-700 hover:bg-emerald-100 text-xs font-semibold transition"
            >
              <RotateCcw className="w-3.5 h-3.5 shrink-0" /> Reset L0
            </button>
          )}
        </div>
      </div>

      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 sm:gap-4">
        <div className="tb-card rounded-2xl p-4 flex items-center justify-between gap-2 min-w-0 overflow-hidden">
          <div className="min-w-0">
            <div className="text-xs text-slate-500 truncate">Total Insiden DDoS</div>
            <div className="text-xl sm:text-2xl font-bold text-slate-900 mt-1 truncate">{totalIncidents}</div>
          </div>
          <div className="w-10 h-10 rounded-full bg-rose-50 flex items-center justify-center">
            <AlertOctagon className="w-5 h-5 text-rose-500" />
          </div>
        </div>

        <div className="tb-card rounded-2xl p-4 flex items-center justify-between gap-2 min-w-0 overflow-hidden">
          <div>
            <div className="text-xs text-slate-500">IP Penyerang Diblokir</div>
            <div className="text-2xl font-bold text-slate-900 mt-1">{totalBlocked}</div>
          </div>
          <div className="w-10 h-10 rounded-full bg-indigo-50 flex items-center justify-center">
            <Ban className="w-5 h-5 text-indigo-600" />
          </div>
        </div>

        <div className="tb-card rounded-2xl p-4 flex items-center justify-between gap-2 min-w-0 overflow-hidden">
          <div className="min-w-0 pr-2">
            <div className="text-xs text-slate-500">Dominasi OS Penyerang</div>
            <div className="text-base font-bold text-slate-900 mt-1 truncate">{dominantOs}</div>
          </div>
          <div className="w-10 h-10 rounded-full bg-amber-50 flex items-center justify-center shrink-0">
            <Monitor className="w-5 h-5 text-amber-600" />
          </div>
        </div>

        <div className="tb-card rounded-2xl p-4 flex items-center justify-between gap-2 min-w-0 overflow-hidden">
          <div className="min-w-0">
            <div className="text-xs text-slate-500 truncate">Level Pertahanan Aktif</div>
            <div className="text-xl sm:text-2xl font-bold text-[#4348B5] mt-1 truncate">Level {level}</div>
          </div>
          <div className="w-10 h-10 rounded-full bg-[#ECEFFE] flex items-center justify-center">
            <ShieldCheck className="w-5 h-5 text-[#4348B5]" />
          </div>
        </div>
      </div>
    </div>
  );
}
