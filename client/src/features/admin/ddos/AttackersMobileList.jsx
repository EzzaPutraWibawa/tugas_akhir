import React from 'react';
import { ShieldAlert, Globe, Clock, Terminal, Server } from 'lucide-react';
import { classifyOsBadge, getCountryCodeLabel } from '../../../utils/formatters';

export function AttackersMobileList({ attackers }) {
  if (!attackers || attackers.length === 0) {
    return (
      <div className="md:hidden px-4 py-10 text-center space-y-2">
        <div className="w-10 h-10 rounded-full bg-slate-100 mx-auto flex items-center justify-center">
          <ShieldAlert className="w-5 h-5 text-slate-400" />
        </div>
        <div className="text-xs font-semibold text-slate-600">
          Belum ada log penyerang yang cocok dengan filter
        </div>
        <p className="text-[11px] text-slate-400">
          Coba ubah filter OS atau bersihkan kolom pencarian di atas.
        </p>
      </div>
    );
  }

  return (
    <div className="md:hidden divide-y divide-slate-100">
      {attackers.map((a) => (
        <div key={a.id} className="p-4 space-y-3 bg-white text-xs">
          <div className="flex items-start justify-between gap-2">
            <div className="min-w-0">
              <div className="flex items-center gap-1.5 font-mono font-bold text-slate-900">
                <ShieldAlert className="w-3.5 h-3.5 text-rose-500 shrink-0" />
                <span className="truncate">{a.ip_address}</span>
              </div>
              <div className="flex items-center gap-1 text-[11px] text-slate-500 mt-1">
                <Globe className="w-3 h-3 shrink-0 text-slate-400" />
                <span className="truncate">
                  [{getCountryCodeLabel(a.country_code)}] {a.country || 'Unknown'} | {a.isp || 'Unknown'}
                </span>
              </div>
            </div>
            <span
              className={`px-2 py-0.5 rounded-md text-[10px] font-semibold border shrink-0 ${classifyOsBadge(a.device_os)}`}
            >
              {a.device_os}
            </span>
          </div>

          <div className="bg-slate-50 rounded-xl p-3 border border-slate-100 space-y-2">
            <div className="flex items-center justify-between gap-2">
              <span className="font-semibold text-slate-800 truncate">
                {a.attack_vector || 'HTTP Flood'}
              </span>
              <span className="font-mono font-bold text-slate-900 shrink-0">
                {a.request_count} hits
              </span>
            </div>

            <div className="flex items-center justify-between gap-2 text-[11px] font-mono text-slate-500">
              <span className="inline-flex items-center gap-1 truncate">
                <Server className="w-3 h-3 text-indigo-500 shrink-0" />
                {a.server_name || a.server_id || 'Azure VPS ServerPulse'} :{a.target_port || 80}
              </span>
              <span className="px-2 py-0.5 rounded-full text-[10px] font-bold bg-rose-50 text-rose-700 border border-rose-200 shrink-0">
                {a.action_taken}
              </span>
            </div>

            {a.user_agent && (
              <div className="flex items-center gap-1.5 text-[10px] font-mono text-slate-400 pt-1 border-t border-slate-200/70 truncate">
                <Terminal className="w-3 h-3 shrink-0" />
                <span className="truncate">{a.user_agent}</span>
              </div>
            )}
          </div>

          <div className="flex items-center justify-between text-[11px] text-slate-400">
            <span className="inline-flex items-center gap-1.5">
              <Clock className="w-3 h-3 shrink-0" />
              {a.day_name}, {a.attack_date} | {a.attack_time}
            </span>
            <span className="font-mono">{a.asn_number || 'AS-UNKNOWN'}</span>
          </div>
        </div>
      ))}
    </div>
  );
}
