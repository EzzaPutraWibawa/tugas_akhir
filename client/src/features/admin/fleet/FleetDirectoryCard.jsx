import React from 'react';
import { Search, Activity, Terminal, Trash2 } from 'lucide-react';
import { FleetMobileCardList } from './FleetMobileCardList';

const STATUS_TABS = [
  { id: 'all', label: 'Semua' },
  { id: 'online', label: 'Online' },
  { id: 'attack', label: 'Sedang Diserang' },
  { id: 'offline', label: 'Offline' }
];

export function FleetDirectoryCard({
  servers,
  statusFilter,
  onChangeStatus,
  searchQuery,
  onChangeSearch,
  onInspect,
  onSetup,
  onDelete,
  isReadOnly = false
}) {
  return (
    <div className="tb-card rounded-2xl overflow-hidden">
      <div className="p-4 border-b border-[#E5E9F2] flex flex-col md:flex-row md:items-center md:justify-between gap-3 bg-white">
        <div className="flex items-center gap-1.5 overflow-x-auto no-scrollbar pb-1 sm:pb-0 sm:flex-wrap">
          {STATUS_TABS.map((tab) => (
            <button
              key={tab.id}
              id={`flt-btn-${tab.id}`}
              type="button"
              onClick={() => onChangeStatus(tab.id)}
              className={`shrink-0 px-3 py-1.5 rounded-xl text-xs font-semibold border transition ${
                statusFilter === tab.id
                  ? 'bg-[#4F46E5] text-white border-[#4F46E5]'
                  : 'bg-white text-slate-600 border-[#E5E9F2] hover:bg-slate-50'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>

        <div className="relative w-full md:w-72">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => onChangeSearch(e.target.value)}
            placeholder="Cari host, IP publik/LAN, company..."
            className="w-full pl-9 pr-3 py-1.5 text-xs rounded-xl bg-slate-50 border border-slate-200 text-slate-800 focus:outline-none focus:ring-2 focus:ring-indigo-500 focus:bg-white"
          />
        </div>
      </div>

      <FleetMobileCardList
        servers={servers}
        onInspect={onInspect}
        onSetup={onSetup}
        onDelete={onDelete}
        isReadOnly={isReadOnly}
      />

      <div className="hidden md:block overflow-x-auto">
        <table className="w-full text-left border-collapse soc-table">
          <thead>
            <tr>
              <th className="px-4 py-3">Node & Tenant</th>
              <th className="px-4 py-3">Dual-IP Mapping</th>
              <th className="px-4 py-3">Status & Mode</th>
              <th className="px-4 py-3">CPU / RAM</th>
              <th className="px-4 py-3 text-right">Aksi</th>
            </tr>
          </thead>
          <tbody id="fleet-directory-tbody" className="text-xs">
            {servers.length === 0 ? (
              <tr>
                <td colSpan={5} className="px-4 py-8 text-center text-slate-400">
                  Tidak ada server yang cocok dengan filter saat ini.
                </td>
              </tr>
            ) : (
              servers.map((srv) => {
                const cpu = Number(srv.latest_metrics?.cpu_percent || 0);
                const ram = Number(srv.latest_metrics?.memory_percent || 0);
                const isOnline = srv.status === 'online';
                return (
                  <tr key={srv.id}>
                    <td className="px-4 py-3">
                      <div className="font-bold text-slate-900">{srv.name}</div>
                      <div className="text-[11px] text-slate-500 font-mono">
                        {srv.company_name || 'Internal Infrastructure'} | {srv.environment || 'production'}
                      </div>
                    </td>
                    <td className="px-4 py-3 font-mono text-[11px]">
                      <div className="text-slate-800">Pub: {srv.public_ip || srv.target || '-'}</div>
                      <div className="text-slate-500">LAN: {srv.private_ip || '-'}</div>
                    </td>
                    <td className="px-4 py-3">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span
                          className={`px-2 py-0.5 rounded-full text-[10px] font-bold border ${
                            srv.is_under_attack
                              ? 'bg-rose-50 text-rose-700 border-rose-200'
                              : isOnline
                                ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                                : 'bg-slate-100 text-slate-600 border-slate-200'
                          }`}
                        >
                          {srv.is_under_attack ? `DISERANG L${srv.defense_level}` : srv.status.toUpperCase()}
                        </span>
                        <span className="px-2 py-0.5 rounded-md text-[10px] font-mono bg-[#ECEFFE] text-[#4348B5]">
                          {srv.closed_loop_mode || 'AUTO'}
                        </span>
                      </div>
                    </td>
                    <td className="px-4 py-3 font-mono">
                      <span className="font-semibold text-slate-900">{cpu}%</span>
                      <span className="text-slate-400 mx-1">/</span>
                      <span className="text-slate-700">{ram}%</span>
                    </td>
                    <td className="px-4 py-3 text-right">
                      <div className="inline-flex items-center gap-1.5">
                        <button
                          type="button"
                          onClick={() => onInspect(srv.id)}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-[#ECEFFE] hover:bg-indigo-100 text-[#4348B5] font-semibold transition"
                        >
                          <Activity className="w-3.5 h-3.5" /> Inspect
                        </button>
                        {!isReadOnly && srv.type === 'agent' && (
                          <button
                            type="button"
                            onClick={() => onSetup(srv.id)}
                            className="p-1.5 rounded-lg border border-slate-200 text-slate-600 hover:bg-slate-50"
                            title="Setup Agent"
                          >
                            <Terminal className="w-3.5 h-3.5" />
                          </button>
                        )}
                        {!isReadOnly && srv.id !== 'local-host' && (
                          <button
                            type="button"
                            onClick={() => onDelete(srv.id, srv.name)}
                            className="p-1.5 rounded-lg border border-rose-200 text-rose-600 hover:bg-rose-50"
                            title="Hapus"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
