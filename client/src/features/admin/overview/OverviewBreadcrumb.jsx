import React from 'react';
import { ChevronRight, Plus, Radar, Server } from 'lucide-react';

export function OverviewBreadcrumb({
  servers,
  selectedNodeId,
  onSelectNode,
  onOpenFleet,
  onOpenAddServer,
  hostInfo
}) {
  const activeLabel =
    selectedNodeId === 'all'
      ? 'All Fleet Nodes'
      : servers.find((s) => s.id === selectedNodeId)?.name || selectedNodeId;

  const isOnline = Boolean(hostInfo?.online);

  return (
    <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4">
      <div>
        <div className="flex items-center gap-2.5">
          <h1 className="text-xl font-bold text-slate-900 tracking-tight">
            {activeLabel}
          </h1>
          <span
            className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[11px] font-semibold border ${
              isOnline
                ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                : 'bg-slate-100 text-slate-600 border-slate-200'
            }`}
          >
            <span className={`w-1.5 h-1.5 rounded-full ${isOnline ? 'bg-emerald-500' : 'bg-slate-400'}`} />
            {isOnline ? (hostInfo?.remote_agent ? 'REMOTE AGENT' : 'NETDATA LIVE') : 'OFFLINE'}
          </span>
        </div>

        <div className="mt-1 flex items-center gap-1.5 text-xs text-slate-500">
          <span>Operations Dashboard</span>
          <ChevronRight className="w-3.5 h-3.5 text-slate-400" />
          <span>Managed Fleet</span>
          <ChevronRight className="w-3.5 h-3.5 text-slate-400" />
          <span className="font-semibold text-[#4348B5] underline underline-offset-4">
            {activeLabel}
          </span>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2.5">
        <div className="inline-flex items-center gap-2 bg-white border border-[#E5E9F2] rounded-xl px-3 py-1.5 shadow-xs">
          <Server className="w-3.5 h-3.5 text-indigo-600" />
          <select
            aria-label="Pilih node monitoring"
            value={selectedNodeId}
            onChange={(e) => onSelectNode(e.target.value)}
            className="text-xs font-semibold text-slate-700 bg-transparent focus:outline-none pr-2"
          >
            <option value="all">Semua Node Aktif</option>
            {servers.map((srv) => (
              <option key={srv.id} value={srv.id}>
                {srv.name} ({srv.company_name || 'Internal'})
              </option>
            ))}
          </select>
        </div>

        <button
          type="button"
          onClick={onOpenFleet}
          className="inline-flex items-center gap-1.5 px-3 py-2 rounded-xl bg-white border border-[#E5E9F2] text-xs font-semibold text-slate-700 hover:bg-slate-50 transition"
        >
          <Radar className="w-3.5 h-3.5 text-indigo-600" />
          <span>Kelola Armada</span>
        </button>

        <button
          type="button"
          onClick={onOpenAddServer}
          className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-[#4F46E5] hover:bg-[#4338CA] text-white text-xs font-semibold transition shadow-xs"
        >
          <Plus className="w-3.5 h-3.5" />
          <span>Tambah Server</span>
        </button>
      </div>
    </div>
  );
}
