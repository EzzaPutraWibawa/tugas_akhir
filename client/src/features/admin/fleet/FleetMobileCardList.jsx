import React from 'react';
import { Activity, Terminal, Trash2, Server, Building2 } from 'lucide-react';

export function FleetMobileCardList({ servers, onInspect, onSetup, onDelete, isReadOnly = false }) {
  if (servers.length === 0) {
    return (
      <div className="md:hidden px-4 py-8 text-center text-xs text-slate-400">
        Tidak ada server yang cocok dengan filter saat ini.
      </div>
    );
  }

  return (
    <div className="md:hidden divide-y divide-slate-100">
      {servers.map((srv) => {
        const cpu = Number(srv.latest_metrics?.cpu_percent || 0);
        const ram = Number(srv.latest_metrics?.memory_percent || 0);
        const isOnline = srv.status === 'online';

        return (
          <div key={srv.id} className="p-4 space-y-3 bg-white">
            <div className="flex items-start justify-between gap-2">
              <div className="min-w-0">
                <div className="flex items-center gap-1.5">
                  <Server className="w-4 h-4 text-indigo-600 shrink-0" />
                  <span className="text-sm font-bold text-slate-900 truncate">{srv.name}</span>
                </div>
                <div className="flex items-center gap-1.5 text-[11px] text-slate-500 mt-0.5">
                  <Building2 className="w-3 h-3 shrink-0" />
                  <span className="truncate">{srv.company_name || 'Internal Infrastructure'}</span>
                </div>
              </div>

              <span
                className={`px-2 py-0.5 rounded-full text-[10px] font-bold border shrink-0 ${
                  srv.is_under_attack
                    ? 'bg-rose-50 text-rose-700 border-rose-200'
                    : isOnline
                      ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                      : 'bg-slate-100 text-slate-600 border-slate-200'
                }`}
              >
                {srv.is_under_attack ? `DISERANG L${srv.defense_level}` : srv.status.toUpperCase()}
              </span>
            </div>

            <div className="grid grid-cols-2 gap-2 text-[11px] bg-slate-50 rounded-xl p-2.5 border border-slate-100 font-mono">
              <div>
                <div className="text-[10px] text-slate-400">CPU / RAM</div>
                <div className="font-bold text-slate-900">{cpu}% / {ram}%</div>
              </div>
              <div>
                <div className="text-[10px] text-slate-400">IP / Mode</div>
                <div className="truncate text-slate-700">
                  {srv.private_ip || srv.public_ip || '-'} | {srv.closed_loop_mode || 'AUTO'}
                </div>
              </div>
            </div>

            <div className="flex items-center justify-between gap-2">
              <button
                type="button"
                onClick={() => onInspect(srv.id)}
                className="flex-1 inline-flex items-center justify-center gap-1.5 py-2 px-3 rounded-xl bg-[#ECEFFE] text-[#4348B5] text-xs font-semibold"
              >
                <Activity className="w-3.5 h-3.5" />
                <span>Inspect Node</span>
              </button>

              {!isReadOnly && srv.type === 'agent' && (
                <button
                  type="button"
                  onClick={() => onSetup(srv.id)}
                  className="p-2 rounded-xl border border-slate-200 text-slate-600"
                  aria-label="Setup Agent"
                >
                  <Terminal className="w-4 h-4" />
                </button>
              )}

              {!isReadOnly && srv.id !== 'local-host' && (
                <button
                  type="button"
                  onClick={() => onDelete(srv.id, srv.name)}
                  className="p-2 rounded-xl border border-rose-200 text-rose-600"
                  aria-label="Hapus Server"
                >
                  <Trash2 className="w-4 h-4" />
                </button>
              )}
            </div>
          </div>
        );
      })}
    </div>
  );
}
