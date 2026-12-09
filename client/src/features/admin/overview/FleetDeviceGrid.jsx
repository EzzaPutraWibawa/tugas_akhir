import React from 'react';
import { Server, Activity, ShieldAlert, Trash2, Terminal, Building2 } from 'lucide-react';

export function FleetDeviceGrid({ servers, onInspect, onSetupAgent, onDelete, isReadOnly = false }) {
  return (
    <div className="tb-card rounded-2xl p-5">
      <div className="flex items-center justify-between gap-3 mb-4">
        <div>
          <h3 className="text-sm font-bold text-slate-900">Managed Fleet Nodes</h3>
          <p className="text-xs text-slate-500">Status langsung seluruh agent, probe HTTP/TCP, dan host lokal</p>
        </div>
        <span className="text-xs font-mono font-semibold px-2.5 py-1 rounded-lg bg-[#ECEFFE] text-[#4348B5]">
          {servers.length} Node
        </span>
      </div>

      {servers.length === 0 ? (
        <div className="text-center py-8 text-xs text-slate-400">
          {isReadOnly
            ? 'Belum ada server yang terdaftar untuk perusahaan Anda. Hubungi administrator untuk pemasangan agent.'
            : 'Belum ada server di armada. Klik Tambah Server untuk memulai.'}
        </div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
          {servers.map((srv) => {
            const cpu = Number(srv.latest_metrics?.cpu_percent || 0);
            const ram = Number(srv.latest_metrics?.memory_percent || 0);
            const isOnline = srv.status === 'online';
            const isAttack = Boolean(srv.is_under_attack);

            return (
              <div
                key={srv.id}
                className={`rounded-xl border p-4 bg-white transition hover:shadow-sm ${
                  isAttack ? 'border-rose-300 bg-rose-50/30' : 'border-[#E5E9F2]'
                }`}
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <Server className="w-4 h-4 text-indigo-600 shrink-0" />
                      <span className="text-sm font-bold text-slate-900 truncate">{srv.name}</span>
                    </div>
                    <div className="flex items-center gap-1.5 text-[11px] text-slate-500 mt-1">
                      <Building2 className="w-3 h-3" />
                      <span className="truncate">{srv.company_name || 'Internal Infrastructure'}</span>
                    </div>
                  </div>

                  {isAttack ? (
                    <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-bold bg-rose-100 text-rose-700 border border-rose-200 shrink-0">
                      <ShieldAlert className="w-3 h-3" /> L{srv.defense_level || 3}
                    </span>
                  ) : (
                    <span
                      className={`px-2 py-0.5 rounded-full text-[10px] font-bold border shrink-0 ${
                        isOnline
                          ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                          : 'bg-slate-100 text-slate-600 border-slate-200'
                      }`}
                    >
                      {srv.status.toUpperCase()}
                    </span>
                  )}
                </div>

                <div className="mt-3 grid grid-cols-2 gap-2 text-xs bg-slate-50 rounded-lg p-2.5 border border-slate-100">
                  <div>
                    <div className="text-[10px] text-slate-400">CPU Load</div>
                    <div className="font-mono font-bold text-slate-800">{cpu}%</div>
                  </div>
                  <div>
                    <div className="text-[10px] text-slate-400">RAM Used</div>
                    <div className="font-mono font-bold text-slate-800">{ram}%</div>
                  </div>
                </div>

                <div className="mt-3 flex items-center justify-between gap-2 pt-2.5 border-t border-slate-100">
                  <button
                    type="button"
                    onClick={() => onInspect(srv.id)}
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-[#ECEFFE] hover:bg-indigo-100 text-[#4348B5] text-xs font-semibold transition"
                  >
                    <Activity className="w-3.5 h-3.5" /> Inspect
                  </button>
                  {!isReadOnly && (
                    <div className="flex items-center gap-1.5">
                      {srv.type === 'agent' && (
                        <button
                          type="button"
                          onClick={() => onSetupAgent(srv.id)}
                          className="p-1.5 rounded-lg border border-slate-200 text-slate-600 hover:bg-slate-50"
                          title="Provisioning Agent"
                        >
                          <Terminal className="w-3.5 h-3.5" />
                        </button>
                      )}
                      {srv.id !== 'local-host' && (
                        <button
                          type="button"
                          onClick={() => onDelete(srv.id, srv.name)}
                          className="p-1.5 rounded-lg border border-rose-200 text-rose-600 hover:bg-rose-50"
                          title="Hapus Server"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      )}
                    </div>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
