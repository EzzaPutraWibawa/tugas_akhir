import React from 'react';
import { Download, Search } from 'lucide-react';
import { classifyOsBadge, getCountryCodeLabel } from '../../../utils/formatters';
import { AttackersMobileList } from './AttackersMobileList';

const OS_FILTER_BUTTONS = [
  { id: 'all', label: 'Semua OS' },
  { id: 'Windows', label: 'Windows' },
  { id: 'Linux', label: 'Linux' },
  { id: 'Ubuntu', label: 'Ubuntu' },
  { id: 'Android', label: 'Android' },
  { id: 'macOS', label: 'macOS' },
  { id: 'Bot', label: 'Bot / Script' }
];

export function AttackersForensicTable({
  attackers,
  osFilter,
  onChangeOsFilter,
  searchTerm,
  onChangeSearch,
  onExport
}) {
  return (
    <div className="tb-card rounded-2xl overflow-hidden">
      <div className="p-5 border-b border-[#E5E9F2] flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3">
        <div>
          <h3 className="text-sm font-bold text-slate-900">Forensic Attacker Ledger</h3>
          <p className="text-xs text-slate-500 mt-0.5">Rekam jejak IP pengirim, ASN/ISP, OS/User-Agent, dan tindakan blokir otomatis</p>
        </div>

        <div className="flex flex-wrap items-center gap-2 w-full lg:w-auto">
          <button
            type="button"
            onClick={() => onExport('csv', 'attackers')}
            className="flex-1 sm:flex-initial inline-flex items-center justify-center gap-1.5 px-3 py-1.5 rounded-xl bg-white border border-[#E5E9F2] hover:bg-slate-50 text-xs font-semibold text-slate-700"
          >
            <Download className="w-3.5 h-3.5 text-indigo-600 shrink-0" /> Attackers CSV
          </button>
          <button
            type="button"
            onClick={() => onExport('csv', 'incidents')}
            className="flex-1 sm:flex-initial inline-flex items-center justify-center gap-1.5 px-3 py-1.5 rounded-xl bg-white border border-[#E5E9F2] hover:bg-slate-50 text-xs font-semibold text-slate-700"
          >
            <Download className="w-3.5 h-3.5 text-emerald-600 shrink-0" /> MTTM/MTTR CSV
          </button>
          <button
            type="button"
            onClick={() => onExport('json', 'attackers')}
            className="inline-flex items-center justify-center gap-1.5 px-3 py-1.5 rounded-xl bg-[#ECEFFE] text-[#4348B5] text-xs font-semibold"
          >
            JSON
          </button>
        </div>
      </div>

      <div className="p-4 bg-slate-50/70 border-b border-[#E5E9F2] flex flex-col md:flex-row md:items-center md:justify-between gap-3">
        <div className="flex items-center gap-1.5 overflow-x-auto no-scrollbar pb-1 sm:pb-0 sm:flex-wrap">
          {OS_FILTER_BUTTONS.map((btn) => (
            <button
              key={btn.id}
              type="button"
              onClick={() => onChangeOsFilter(btn.id)}
              className={`shrink-0 px-3 py-1.5 sm:py-1 rounded-lg text-xs font-semibold border transition ${
                osFilter === btn.id
                  ? 'bg-[#4F46E5] text-white border-[#4F46E5]'
                  : 'bg-white text-slate-600 border-[#E5E9F2] hover:bg-slate-50'
              }`}
            >
              {btn.label}
            </button>
          ))}
        </div>

        <div className="relative w-full md:w-72">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={searchTerm}
            onChange={(e) => onChangeSearch(e.target.value)}
            placeholder="Cari IP, negara, ISP, atau vektor..."
            className="w-full pl-9 pr-3 py-1.5 text-xs rounded-xl bg-white border border-slate-200 text-slate-800"
          />
        </div>
      </div>

      <AttackersMobileList attackers={attackers} />

      <div className="hidden md:block overflow-x-auto">
        <table className="w-full text-left border-collapse soc-table">
          <thead>
            <tr>
              <th className="px-4 py-3">IP Penyerang & Negara</th>
              <th className="px-4 py-3">Device / OS</th>
              <th className="px-4 py-3">ISP / ASN</th>
              <th className="px-4 py-3">Target Node & Vector</th>
              <th className="px-4 py-3">Hits</th>
              <th className="px-4 py-3">Waktu (WIB)</th>
              <th className="px-4 py-3">Tindakan</th>
            </tr>
          </thead>
          <tbody className="text-xs">
            {attackers.length === 0 ? (
              <tr>
                <td colSpan={7} className="px-4 py-8 text-center text-slate-400">
                  Belum ada log penyerang yang cocok dengan filter.
                </td>
              </tr>
            ) : (
              attackers.map((a) => (
                <tr key={a.id}>
                  <td className="px-4 py-3">
                    <div className="font-mono font-bold text-slate-900">{a.ip_address}</div>
                    <div className="text-[11px] text-slate-500">
                      [{getCountryCodeLabel(a.country_code)}] {a.country || 'Unknown'}
                    </div>
                  </td>
                  <td className="px-4 py-3">
                    <span className={`inline-block px-2 py-0.5 rounded-md text-[11px] font-semibold border ${classifyOsBadge(a.device_os)}`}>
                      {a.device_os}
                    </span>
                  </td>
                  <td className="px-4 py-3">
                    <div className="text-slate-800">{a.isp || 'Unknown'}</div>
                    <div className="text-[11px] font-mono text-slate-400">{a.asn_number || 'AS-UNKNOWN'}</div>
                  </td>
                  <td className="px-4 py-3">
                    <div className="font-semibold text-slate-800">{a.attack_vector || 'HTTP Flood'}</div>
                    <div className="text-[11px] font-mono text-slate-500">{a.server_name || a.server_id || 'Azure VPS ServerPulse'} :{a.target_port || 80}</div>
                  </td>
                  <td className="px-4 py-3 font-mono font-bold text-slate-900">{a.request_count}</td>
                  <td className="px-4 py-3 text-[11px] text-slate-600">
                    <div>{a.day_name}, {a.attack_date}</div>
                    <div className="font-mono text-slate-400">{a.attack_time}</div>
                  </td>
                  <td className="px-4 py-3">
                    <span className="px-2 py-0.5 rounded-full text-[10px] font-bold bg-rose-50 text-rose-700 border border-rose-200">
                      {a.action_taken}
                    </span>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
