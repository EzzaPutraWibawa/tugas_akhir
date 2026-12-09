import React from 'react';
import { ChevronRight, Plus, Radar, Server } from 'lucide-react';

export function OverviewBreadcrumb({
  servers,
  selectedNodeId,
  onSelectNode,
  onOpenFleet,
  onOpenAddServer,
  hostInfo,
  isReadOnly = false
}) {
  const activeLabel =
    selectedNodeId === 'all'
      ? 'All Fleet Nodes'
      : servers.find((s) => s.id === selectedNodeId)?.name || selectedNodeId;

  const isOnline = Boolean(hostInfo?.online);

  return (
    <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4 min-w-0">
      <div className="min-w-0">
        <div className="flex flex-wrap items-center gap-2">
          <h1 className="text-lg sm:text-xl font-bold text-slate-900 tracking-tight break-words">
            {activeLabel}
          </h1>
          <span
            className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[11px] font-semibold border shrink-0 ${
              isOnline
                ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                : 'bg-slate-100 text-slate-600 border-slate-200'
            }`}
          >
            <span className={`w-1.5 h-1.5 rounded-full ${isOnline ? 'bg-emerald-500' : 'bg-slate-400'}`} />
            {isOnline ? (hostInfo?.remote_agent ? 'REMOTE AGENT' : 'NETDATA LIVE') : 'OFFLINE'}
          </span>
        </div>

        <div className="mt-1 flex flex-wrap items-center gap-1.5 text-xs text-slate-500 min-w-0">
          <span>Operations Dashboard</span>
          <ChevronRight className="w-3.5 h-3.5 text-slate-400 shrink-0" />
          <span>Managed Fleet</span>
          <ChevronRight className="w-3.5 h-3.5 text-slate-400 shrink-0" />
          <span className="font-semibold text-[#4348B5] underline underline-offset-4 truncate max-w-[200px] sm:max-w-none">
            {activeLabel}
          </span>
        </div>
      </div>

      <div className="flex flex-col sm:flex-row sm:flex-wrap sm:items-center gap-2.5 w-full md:w-auto min-w-0">
        <div className="flex items-center gap-2 bg-white border border-[#E5E9F2] rounded-xl px-3 py-2 shadow-xs w-full sm:w-auto max-w-full min-w-0">
          <Server className="w-3.5 h-3.5 text-indigo-600 shrink-0" />
          <select
            aria-label="Pilih node monitoring"
            value={selectedNodeId}
            onChange={(e) => onSelectNode(e.target.value)}
            className="w-full min-w-0 truncate text-xs font-semibold text-slate-700 bg-transparent focus:outline-none"
          >
            <option value="all">Semua Node Aktif</option>
            {servers.map((srv) => (
              <option key={srv.id} value={srv.id}>
                {srv.name} ({srv.company_name || 'Internal'})
              </option>
            ))}
          </select>
        </div>

        {!isReadOnly && (
          <div className="grid grid-cols-2 sm:flex items-center gap-2 w-full sm:w-auto">
            <button
              type="button"
              onClick={onOpenFleet}
              className="inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-xl bg-white border border-[#E5E9F2] text-xs font-semibold text-slate-700 hover:bg-slate-50 transition"
            >
              <Radar className="w-3.5 h-3.5 text-indigo-600 shrink-0" />
              <span className="truncate">Kelola Armada</span>
            </button>

            <button
              type="button"
              onClick={onOpenAddServer}
              className="inline-flex items-center justify-center gap-1.5 px-3.5 py-2 rounded-xl bg-[#4F46E5] hover:bg-[#4338CA] text-white text-xs font-semibold transition shadow-xs"
            >
              <Plus className="w-3.5 h-3.5 shrink-0" />
              <span className="truncate">Tambah Server</span>
            </button>
          </div>
        )}
      </div>
    </div>
  );
}
