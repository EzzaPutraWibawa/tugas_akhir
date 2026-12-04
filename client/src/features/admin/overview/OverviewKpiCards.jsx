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
    <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
      <div className="tb-card rounded-2xl p-4 flex items-center justify-between gap-3">
        <div>
          <div className="text-xs font-medium text-slate-500">CPU Load</div>
          <div className="text-2xl font-bold text-slate-900 mt-1">
            {cpuTotal}<span className="text-sm font-medium text-slate-500 ml-0.5">%</span>
          </div>
          <div className="text-[11px] text-slate-400 mt-1">User space: {cpuUser}%</div>
        </div>
        <div className="w-11 h-11 rounded-full bg-rose-50 border border-rose-100 flex items-center justify-center shrink-0">
          <Cpu className="w-5 h-5 text-rose-500" />
        </div>
      </div>

      <div className="tb-card rounded-2xl p-4 flex items-center justify-between gap-3">
        <div>
          <div className="text-xs font-medium text-slate-500">Memory RAM</div>
          <div className="text-2xl font-bold text-slate-900 mt-1">
            {ramPct}<span className="text-sm font-medium text-slate-500 ml-0.5">%</span>
          </div>
          <div className="text-[11px] text-slate-400 mt-1">
            {ramUsed} / {ramTotal} GB
          </div>
        </div>
        <div className="w-11 h-11 rounded-full bg-indigo-50 border border-indigo-100 flex items-center justify-center shrink-0">
          <HardDrive className="w-5 h-5 text-indigo-600" />
        </div>
      </div>

      <div className="tb-card rounded-2xl p-4 flex items-center justify-between gap-3">
        <div>
          <div className="text-xs font-medium text-slate-500">Network I/O</div>
          <div className="text-2xl font-bold text-slate-900 mt-1">
            {formatKbps(rxKbps + txKbps)}
          </div>
          <div className="text-[11px] text-slate-400 mt-1">
            RX {Math.round(rxKbps)} / TX {Math.round(txKbps)} KB/s
          </div>
        </div>
        <div className="w-11 h-11 rounded-full bg-slate-100 border border-slate-200 flex items-center justify-center shrink-0">
          <Network className="w-5 h-5 text-slate-600" />
        </div>
      </div>

      <div className="tb-card rounded-2xl p-4 flex items-center gap-3.5">
        <div className="relative w-16 h-16 shrink-0 flex items-center justify-center">
          <svg className="w-16 h-16 -rotate-90" viewBox="0 0 64 64">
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
          <Activity className="w-4 h-4 text-[#4F46E5] absolute" />
        </div>
        <div>
          <div className="text-xs font-medium text-slate-500">Fleet Health</div>
          <div className="text-2xl font-bold text-[#4348B5] leading-tight">
            {healthPct}%
          </div>
          <div className="text-[11px] text-slate-400 mt-0.5">
            {onlineSrv}/{totalSrv} Online
          </div>
        </div>
      </div>
    </div>
  );
}
