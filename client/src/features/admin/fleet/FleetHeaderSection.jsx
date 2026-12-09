import React from 'react';
import { RefreshCw, ShieldCheck, ShieldAlert, Building2, Server, Cpu, Activity, Plus } from 'lucide-react';

export function FleetHeaderSection({
  servers,
  companySummary,
  companyFilter,
  onSelectCompany,
  sweeping,
  onRunSweep,
  onBulkMode,
  onOpenAdd,
  isReadOnly = false
}) {
  const total = servers.length;
  const online = servers.filter((s) => s.status === 'online').length;
  const attacked = servers.filter((s) => s.is_under_attack).length;

  let cpuSum = 0;
  let count = 0;
  for (const s of servers) {
    if (s.latest_metrics) {
      cpuSum += Number(s.latest_metrics.cpu_percent || 0);
      count += 1;
    }
  }
  const avgCpu = count > 0 ? Math.round((cpuSum / count) * 10) / 10 : 0;
  const healthScore = total > 0 ? Math.round((online / total) * 100) : 100;

  return (
    <div className="space-y-5">
      <div className="tb-card rounded-2xl p-5 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
        <div>
          <h2 className="text-lg font-bold text-slate-900">Multi-Company Fleet & Remote Inspection</h2>
          <p className="text-xs text-slate-500 mt-0.5">
            Kontrol penuh armada server lintas tenant, pemetaan Dual-IP, dan sinkronisasi kebijakan Closed-Loop.
          </p>
        </div>

        {!isReadOnly && (
          <div className="grid grid-cols-2 sm:flex sm:flex-wrap items-center gap-2 w-full lg:w-auto">
            <button
              type="button"
              onClick={onRunSweep}
              disabled={sweeping}
              className="inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-xl bg-[#4F46E5] hover:bg-[#4338CA] text-white text-xs font-semibold transition disabled:opacity-60"
            >
              <RefreshCw className={`w-3.5 h-3.5 shrink-0 ${sweeping ? 'animate-spin' : ''}`} />
              <span className="truncate">{sweeping ? 'Memeriksa...' : 'Cek Armada'}</span>
            </button>

            <button
              type="button"
              onClick={() => onBulkMode('AUTO')}
              className="inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-xl bg-emerald-50 border border-emerald-200 text-emerald-700 hover:bg-emerald-100 text-xs font-semibold transition"
            >
              <ShieldCheck className="w-3.5 h-3.5 shrink-0" />
              <span className="truncate">Auto Semua</span>
            </button>

            <button
              type="button"
              onClick={() => onBulkMode('MANUAL')}
              className="inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-xl bg-amber-50 border border-amber-200 text-amber-700 hover:bg-amber-100 text-xs font-semibold transition"
            >
              <ShieldAlert className="w-3.5 h-3.5 shrink-0" />
              <span className="truncate">Manual Semua</span>
            </button>

            <button
              type="button"
              onClick={onOpenAdd}
              className="inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-xl bg-white border border-[#E5E9F2] text-slate-700 hover:bg-slate-50 text-xs font-semibold transition"
            >
              <Plus className="w-3.5 h-3.5 text-indigo-600 shrink-0" />
              <span className="truncate">Tambah Node</span>
            </button>
          </div>
        )}
      </div>

      <div id="fleet-company-matrix" className="flex items-center gap-2 overflow-x-auto no-scrollbar pb-1 sm:pb-0 sm:flex-wrap">
        <button
          type="button"
          onClick={() => onSelectCompany('all')}
          className={`shrink-0 inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-semibold border transition ${
            companyFilter === 'all'
              ? 'bg-[#4F46E5] text-white border-[#4F46E5]'
              : 'bg-white text-slate-600 border-[#E5E9F2] hover:bg-slate-50'
          }`}
        >
          <Building2 className="w-3.5 h-3.5" />
          <span>Semua Perusahaan ({total})</span>
        </button>

        {companySummary.map((c) => {
          const active = companyFilter === c.name;
          const styleClass = c.attacked > 0
            ? (active ? 'bg-rose-600 text-white border-rose-500' : 'bg-rose-50 text-rose-700 border-rose-200 hover:bg-rose-100')
            : (active ? 'bg-[#4F46E5] text-white border-[#4F46E5]' : 'bg-white text-slate-600 border-[#E5E9F2] hover:bg-slate-50');
          return (
            <button
              key={c.name}
              type="button"
              onClick={() => onSelectCompany(c.name)}
              className={`shrink-0 px-3 py-1.5 rounded-xl text-xs font-mono border transition ${styleClass}`}
            >
              {c.name} | {c.attacked > 0 ? `${c.attacked} DISERANG` : `${c.online}/${c.total} Online`}
            </button>
          );
        })}
      </div>

      <div className="grid grid-cols-2 lg:grid-cols-5 gap-3 sm:gap-3.5">
        <div className="tb-card rounded-xl p-3.5 min-w-0 overflow-hidden">
          <div className="text-[11px] text-slate-500 flex items-center gap-1.5"><Server className="w-3.5 h-3.5 text-indigo-600" /> Total Node</div>
          <div className="text-xl font-bold text-slate-900 mt-1">{total}</div>
        </div>
        <div className="tb-card rounded-xl p-3.5 min-w-0 overflow-hidden">
          <div className="text-[11px] text-slate-500">Node Online</div>
          <div className="text-xl font-bold text-emerald-600 mt-1">{online}</div>
        </div>
        <div className="tb-card rounded-xl p-3.5 min-w-0 overflow-hidden">
          <div className="text-[11px] text-slate-500">Sedang Diserang</div>
          <div className={`text-xl font-bold mt-1 ${attacked > 0 ? 'text-rose-600' : 'text-slate-900'}`}>{attacked}</div>
        </div>
        <div className="tb-card rounded-xl p-3.5 min-w-0 overflow-hidden">
          <div className="text-[11px] text-slate-500 flex items-center gap-1.5"><Cpu className="w-3.5 h-3.5 text-indigo-600" /> Rata-rata CPU</div>
          <div className="text-xl font-bold text-slate-900 mt-1">{avgCpu}%</div>
        </div>
        <div className="tb-card rounded-xl p-3.5 col-span-2 lg:col-span-1 min-w-0 overflow-hidden">
          <div className="text-[11px] text-slate-500 flex items-center gap-1.5"><Activity className="w-3.5 h-3.5 text-indigo-600" /> Health Score</div>
          <div className="text-xl font-bold text-[#4348B5] mt-1">{healthScore}%</div>
        </div>
      </div>
    </div>
  );
}
