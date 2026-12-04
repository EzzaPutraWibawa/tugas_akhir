import React from 'react';
import { Cpu, HardDrive, Network, Activity } from 'lucide-react';
import { formatKbps } from '../../../utils/formatters';

export function OverviewKpiCards({ telemetry, servers }) {
  const cpuTotal = Number(telemetry?.cpu?.total || 0);
  const cpuUser = Number(telemetry?.cpu?.user || 0);
  const ramPct = Number(telemetry?.ram?.percent || 0);
  const ramUsed = Number(telemetry?.ram?.used_gb || 0);
  const ramTotal = Number(telemetry?.ram?.total_gb || 0);
  const rxKbps = Number(telemetry?.net?.rx_kbps || 0);
  const txKbps = Number(telemetry?.net?.tx_kbps || 0);
  const hasLiveTelemetry = Boolean(telemetry?.online || ramTotal > 0);

  const totalSrv = servers.length;
  const onlineSrv = servers.filter((s) => s.status === 'online').length;
  const attackedSrv = servers.filter((s) => s.is_under_attack).length;
  const healthPct = totalSrv > 0
    ? Math.max(0, Math.round(((onlineSrv - attackedSrv * 0.5) / totalSrv) * 100))
    : 100;

  const radius = 26;
  const circumference = 2 * Math.PI * radius;
  const dashOffset = circumference - (healthPct / 100) * circumference;

  return (
    <div className="grid grid-cols-2 xl:grid-cols-4 gap-3 sm:gap-4 min-w-0">
      <div className="tb-card rounded-2xl p-3.5 sm:p-4 flex items-center justify-between gap-2 min-w-0 overflow-hidden">
        <div className="min-w-0">
          <div className="text-xs font-medium text-slate-500 truncate">CPU Load</div>
          <div className="text-xl sm:text-2xl font-bold text-slate-900 mt-1">
            {hasLiveTelemetry ? cpuTotal : '--'}
            {hasLiveTelemetry && <span className="text-sm font-medium text-slate-500 ml-0.5">%</span>}
          </div>
          <div className="text-[11px] text-slate-400 mt-1 truncate">
            {hasLiveTelemetry ? `User space: ${cpuUser}%` : 'Menunggu telemetri...'}
          </div>
        </div>
        <div className="w-10 h-10 sm:w-11 sm:h-11 rounded-full bg-rose-50 border border-rose-100 flex items-center justify-center shrink-0">
          <Cpu className="w-5 h-5 text-rose-500" />
        </div>
      </div>

      <div className="tb-card rounded-2xl p-3.5 sm:p-4 flex items-center justify-between gap-2 min-w-0 overflow-hidden">
        <div className="min-w-0">
          <div className="text-xs font-medium text-slate-500 truncate">Memory RAM</div>
          <div className="text-xl sm:text-2xl font-bold text-slate-900 mt-1">
            {hasLiveTelemetry && ramTotal > 0 ? ramPct : '--'}
            {hasLiveTelemetry && ramTotal > 0 && <span className="text-sm font-medium text-slate-500 ml-0.5">%</span>}
          </div>
          <div className="text-[11px] text-slate-400 mt-1 truncate">
            {hasLiveTelemetry && ramTotal > 0 ? `${ramUsed} / ${ramTotal} GB` : 'Menunggu telemetri...'}
          </div>
        </div>
        <div className="w-10 h-10 sm:w-11 sm:h-11 rounded-full bg-indigo-50 border border-indigo-100 flex items-center justify-center shrink-0">
          <HardDrive className="w-5 h-5 text-indigo-600" />
        </div>
      </div>

      <div className="tb-card rounded-2xl p-3.5 sm:p-4 flex items-center justify-between gap-2 min-w-0 overflow-hidden">
        <div className="min-w-0">
          <div className="text-xs font-medium text-slate-500 truncate">Network I/O</div>
          <div className="text-lg sm:text-2xl font-bold text-slate-900 mt-1 truncate">
            {hasLiveTelemetry ? formatKbps(rxKbps + txKbps) : '--'}
          </div>
          <div className="text-[11px] text-slate-400 mt-1 truncate">
            {hasLiveTelemetry ? `RX ${Math.round(rxKbps)} / TX ${Math.round(txKbps)}` : 'Menunggu telemetri...'}
          </div>
        </div>
        <div className="w-10 h-10 sm:w-11 sm:h-11 rounded-full bg-slate-100 border border-slate-200 flex items-center justify-center shrink-0">
          <Network className="w-5 h-5 text-slate-600" />
        </div>
      </div>

      <div className="tb-card rounded-2xl p-3.5 sm:p-4 flex items-center gap-2.5 sm:gap-3.5 min-w-0 overflow-hidden">
        <div className="relative w-12 h-12 sm:w-16 sm:h-16 shrink-0 flex items-center justify-center">
          <svg className="w-12 h-12 sm:w-16 sm:h-16 -rotate-90" viewBox="0 0 64 64">
            <circle cx="32" cy="32" r={radius} stroke="#ECEFFE" strokeWidth="6" fill="none" />
            <circle
              cx="32"
              cy="32"
              r={radius}
              stroke="#4F46E5"
              strokeWidth="6"
              strokeLinecap="round"
              fill="none"
              strokeDasharray={circumference}
              strokeDashoffset={dashOffset}
            />
          </svg>
          <Activity className="w-3.5 h-3.5 sm:w-4 sm:h-4 text-[#4F46E5] absolute" />
        </div>
        <div className="min-w-0">
          <div className="text-xs font-medium text-slate-500 truncate">Fleet Health</div>
          <div className="text-xl sm:text-2xl font-bold text-[#4348B5] leading-tight">
            {healthPct}%
          </div>
          <div className="text-[11px] text-slate-400 mt-0.5 truncate">
            {onlineSrv}/{totalSrv} Online
          </div>
        </div>
      </div>
    </div>
  );
}
