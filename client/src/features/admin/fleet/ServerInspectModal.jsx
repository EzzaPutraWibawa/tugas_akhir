import React, { useMemo } from 'react';
import { ShieldAlert, RotateCcw, RefreshCw } from 'lucide-react';
import { ModalShell } from '../../../shared/components/ModalShell';
import { ChartCanvas } from '../../../shared/components/ChartCanvas';
import { buildTelemetryLineOptions } from '../../../utils/chartOptions';
import { InspectPolicyPanel } from './InspectPolicyPanel';

export function ServerInspectModal({
  open,
  onClose,
  loading,
  data,
  onRefresh,
  onSavePolicy,
  onMitigateL3,
  onRecoveryL0,
  isReadOnly = false
}) {
  const srv = data?.server || null;
  const m = data?.latest_metrics || srv?.latest_metrics || {};
  const history = data?.history || [];
  const topProcesses = m?.top_processes || [];

  const perfChartData = useMemo(() => ({
    labels: history.map((h) => new Date(Number(h.timestamp)).toLocaleTimeString('id-ID')),
    datasets: [
      {
        label: 'CPU %',
        data: history.map((h) => Number(h.cpu_percent || 0)),
        borderColor: '#5C6BC0',
        backgroundColor: 'rgba(92, 107, 192, 0.1)',
        borderWidth: 2,
        tension: 0.3,
        fill: true
      },
      {
        label: 'RAM %',
        data: history.map((h) => Number(h.memory_percent || 0)),
        borderColor: '#334155',
        borderWidth: 2,
        tension: 0.3,
        fill: false
      }
    ]
  }), [history]);

  const perfChartOptions = useMemo(() => buildTelemetryLineOptions('%', 100), []);

  return (
    <ModalShell
      open={open}
      onClose={onClose}
      maxWidth="max-w-5xl"
      title={srv ? `Remote Inspect: ${srv.name}` : 'Remote Node Inspection'}
      subtitle={srv ? `${srv.company_name || 'Internal'} | Pub: ${srv.public_ip || '-'} | LAN: ${srv.private_ip || '-'}` : 'Memuat data node...'}
      headerExtra={
        srv && (
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => onRefresh(srv.id)}
              className="inline-flex items-center gap-1 px-2.5 py-1.5 sm:py-1 rounded-lg bg-white/15 hover:bg-white/25 text-xs font-semibold text-white"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
              <span className="hidden sm:inline">Refresh</span>
            </button>
            {!isReadOnly && (
              <>
                <button
                  type="button"
                  onClick={() => onMitigateL3(srv.id)}
                  className="hidden sm:inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-rose-500 hover:bg-rose-600 text-xs font-semibold text-white"
                >
                  <ShieldAlert className="w-3.5 h-3.5" /> Mitigasi L3
                </button>
                <button
                  type="button"
                  onClick={() => onRecoveryL0(srv.id)}
                  className="hidden sm:inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-emerald-500 hover:bg-emerald-600 text-xs font-semibold text-white"
                >
                  <RotateCcw className="w-3.5 h-3.5" /> Reset L0
                </button>
              </>
            )}
          </div>
        )
      }
    >
      {!srv ? (
        <div className="py-12 text-center text-sm text-slate-500">Memuat telemetri inspeksi server...</div>
      ) : (
        <div className="space-y-4 sm:space-y-5">
          <div className="grid grid-cols-3 gap-2 sm:hidden">
            <button type="button" onClick={() => onRefresh(srv.id)} className="inline-flex items-center justify-center gap-1 py-2 px-2 rounded-xl bg-slate-100 text-slate-700 text-xs font-semibold">
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} /> Refresh
            </button>
            {!isReadOnly && (
              <>
                <button type="button" onClick={() => onMitigateL3(srv.id)} className="inline-flex items-center justify-center gap-1 py-2 px-2 rounded-xl bg-rose-600 text-white text-xs font-semibold">
                  <ShieldAlert className="w-3.5 h-3.5" /> Mitigasi L3
                </button>
                <button type="button" onClick={() => onRecoveryL0(srv.id)} className="inline-flex items-center justify-center gap-1 py-2 px-2 rounded-xl bg-emerald-600 text-white text-xs font-semibold">
                  <RotateCcw className="w-3.5 h-3.5" /> Reset L0
                </button>
              </>
            )}
          </div>

          <div className="grid grid-cols-2 md:grid-cols-4 gap-3 sm:gap-3.5">
            <div className="rounded-xl border border-[#E5E9F2] p-3.5 bg-slate-50">
              <div className="text-[11px] text-slate-500">CPU Utilization</div>
              <div className="text-xl font-bold text-slate-900 mt-0.5">{Number(m.cpu_percent || 0)}%</div>
            </div>
            <div className="rounded-xl border border-[#E5E9F2] p-3.5 bg-slate-50">
              <div className="text-[11px] text-slate-500">Memory RAM</div>
              <div className="text-xl font-bold text-slate-900 mt-0.5">{Number(m.memory_percent || 0)}%</div>
            </div>
            <div className="rounded-xl border border-[#E5E9F2] p-3.5 bg-slate-50">
              <div className="text-[11px] text-slate-500">Disk Used</div>
              <div className="text-xl font-bold text-slate-900 mt-0.5">{Number(m.disk_percent || 0)}%</div>
            </div>
            <div className="rounded-xl border border-[#E5E9F2] p-3.5 bg-slate-50">
              <div className="text-[11px] text-slate-500">Uptime SLA</div>
              <div className="text-xl font-bold text-[#4348B5] mt-0.5">{srv.uptime_percent ?? 100}%</div>
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
            <div className="lg:col-span-7 rounded-xl border border-[#E5E9F2] p-4 bg-white">
              <div className="text-xs font-bold text-slate-800 mb-2">Riwayat CPU & RAM (30 Sampel)</div>
              <div className="h-52">
                <ChartCanvas type="line" data={perfChartData} options={perfChartOptions} />
              </div>
            </div>

            <div className="lg:col-span-5 rounded-xl border border-[#E5E9F2] p-4 bg-white">
              <div className="text-xs font-bold text-slate-800 mb-2">Top Running Processes</div>
              <div className="overflow-x-auto max-h-52">
                <table className="w-full text-left text-[11px] soc-table">
                  <thead>
                    <tr>
                      <th className="py-1.5 px-2">Process</th>
                      <th className="py-1.5 px-2">PID</th>
                      <th className="py-1.5 px-2">CPU</th>
                      <th className="py-1.5 px-2">Mem</th>
                    </tr>
                  </thead>
                  <tbody>
                    {topProcesses.length === 0 ? (
                      <tr><td colSpan={4} className="py-6 text-center text-slate-400">Tidak ada data proses</td></tr>
                    ) : (
                      topProcesses.map((p, idx) => (
                        <tr key={`${p.pid}-${idx}`}>
                          <td className="py-1.5 px-2 font-mono truncate max-w-[120px]">{p.name}</td>
                          <td className="py-1.5 px-2 font-mono">{p.pid}</td>
                          <td className="py-1.5 px-2 font-mono">{p.cpu_percent}%</td>
                          <td className="py-1.5 px-2 font-mono">{p.memory_percent}%</td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          </div>

          <InspectPolicyPanel
            server={srv}
            attackers={data?.attackers || []}
            availabilityIncidents={data?.availability_incidents || []}
            onSavePolicy={onSavePolicy}
            isReadOnly={isReadOnly}
          />
        </div>
      )}
    </ModalShell>
  );
}
