import React, { useEffect, useState } from 'react';
import { Save, ShieldAlert } from 'lucide-react';
import { DEFAULT_POLICY } from '../../../types/monitoring';

export function InspectPolicyPanel({ server, attackers = [], availabilityIncidents = [], onSavePolicy, isReadOnly = false }) {
  const [companyName, setCompanyName] = useState(server?.company_name || 'Internal Infrastructure');
  const [environment, setEnvironment] = useState(server?.environment || 'production');
  const [closedLoopMode, setClosedLoopMode] = useState(server?.closed_loop_mode || 'AUTO');
  const [rateLimit, setRateLimit] = useState(DEFAULT_POLICY.rate_limit_per_10s);
  const [firewallMode, setFirewallMode] = useState(DEFAULT_POLICY.firewall_mode);
  const [portsCsv, setPortsCsv] = useState('80,443,8080');
  const [servicesCsv, setServicesCsv] = useState('');

  useEffect(() => {
    if (!server) return;
    const pol = server.defense_policy || DEFAULT_POLICY;
    setCompanyName(server.company_name || 'Internal Infrastructure');
    setEnvironment(server.environment || 'production');
    setClosedLoopMode(server.closed_loop_mode || 'AUTO');
    setRateLimit(pol.rate_limit_per_10s || 20);
    setFirewallMode(pol.firewall_mode || 'sandbox');
    setPortsCsv(Array.isArray(pol.protected_ports) ? pol.protected_ports.join(',') : '80,443,8080');
    setServicesCsv(Array.isArray(pol.watched_services) ? pol.watched_services.join(',') : '');
  }, [server]);

  const handleSave = async (e) => {
    e.preventDefault();
    const parsedPorts = portsCsv.split(',').map((s) => parseInt(s.trim(), 10)).filter((n) => n > 0 && n <= 65535);
    const parsedServices = servicesCsv.split(',').map((s) => s.trim()).filter(Boolean);
    await onSavePolicy(server.id, {
      company_name: companyName.trim(),
      environment: environment.trim(),
      closed_loop_mode: closedLoopMode,
      defense_policy: {
        rate_limit_per_10s: Number(rateLimit) || 20,
        firewall_mode: firewallMode,
        protected_ports: parsedPorts.length > 0 ? parsedPorts : [80, 443, 8080],
        watched_services: parsedServices
      }
    });
  };
  const serviceStatuses = server?.os_info?.service_statuses || {};

  return (
    <div className="space-y-4">
      <form onSubmit={handleSave} className="rounded-xl border border-[#E5E9F2] bg-slate-50/70 p-4 space-y-3">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <h4 className="text-xs font-bold uppercase tracking-wider text-slate-700">
            Kebijakan Tenant & Closed-Loop Self-Healing
          </h4>
          {!isReadOnly && (
            <button type="submit" className="w-full sm:w-auto inline-flex items-center justify-center gap-1.5 px-3 py-2 sm:py-1.5 rounded-lg bg-[#4F46E5] hover:bg-[#4338CA] text-white text-xs font-semibold transition">
              <Save className="w-3.5 h-3.5" /> Simpan Policy
            </button>
          )}
        </div>
        <fieldset disabled={isReadOnly} className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs disabled:opacity-80">
          <div>
            <label className="block text-[11px] text-slate-500 mb-1">Perusahaan / Tenant</label>
            <input type="text" value={companyName} onChange={(e) => setCompanyName(e.target.value)} className="w-full px-2.5 py-1.5 rounded-lg bg-white border border-slate-200 text-slate-800" />
          </div>
          <div>
            <label className="block text-[11px] text-slate-500 mb-1">Environment</label>
            <input type="text" value={environment} onChange={(e) => setEnvironment(e.target.value)} className="w-full px-2.5 py-1.5 rounded-lg bg-white border border-slate-200 text-slate-800" />
          </div>
          <div>
            <label className="block text-[11px] text-slate-500 mb-1">Closed-Loop Mode</label>
            <select value={closedLoopMode} onChange={(e) => setClosedLoopMode(e.target.value)} className="w-full px-2.5 py-1.5 rounded-lg bg-white border border-slate-200 text-slate-800">
              <option value="AUTO">AUTO (Self-Healing)</option>
              <option value="MANUAL">MANUAL</option>
              <option value="MONITOR_ONLY">MONITOR_ONLY</option>
            </select>
          </div>
          <div>
            <label className="block text-[11px] text-slate-500 mb-1">Rate Limit (req / 10s)</label>
            <input type="number" min={5} value={rateLimit} onChange={(e) => setRateLimit(e.target.value)} className="w-full px-2.5 py-1.5 rounded-lg bg-white border border-slate-200 text-slate-800 font-mono" />
          </div>
          <div>
            <label className="block text-[11px] text-slate-500 mb-1">Firewall Driver</label>
            <select value={firewallMode} onChange={(e) => setFirewallMode(e.target.value)} className="w-full px-2.5 py-1.5 rounded-lg bg-white border border-slate-200 text-slate-800">
              <option value="sandbox">Sandbox Safe Guard</option>
              <option value="auto">Auto OS Firewall</option>
              <option value="iptables">Linux iptables</option>
              <option value="ufw">Linux UFW</option>
              <option value="netsh">Windows netsh</option>
            </select>
          </div>
          <div>
            <label className="block text-[11px] text-slate-500 mb-1">Protected Ports</label>
            <input type="text" value={portsCsv} onChange={(e) => setPortsCsv(e.target.value)} className="w-full px-2.5 py-1.5 rounded-lg bg-white border border-slate-200 text-slate-800 font-mono" />
          </div>
          <div className="sm:col-span-3">
            <label className="block text-[11px] text-slate-500 mb-1">Watched Services (Auto-Restart saat Crash, pisah koma)</label>
            <input type="text" placeholder="mis. nginx,mariadb,redis-server" value={servicesCsv} onChange={(e) => setServicesCsv(e.target.value)} className="w-full px-2.5 py-1.5 rounded-lg bg-white border border-slate-200 text-slate-800 font-mono" />
            {Object.keys(serviceStatuses).length > 0 && (
              <div className="mt-2 flex flex-wrap gap-1.5">
                {Object.entries(serviceStatuses).map(([svc, st]) => (
                  <span key={svc} className={`px-2 py-0.5 rounded-full text-[10px] font-mono font-semibold border ${st === 'active' ? 'bg-emerald-50 text-emerald-700 border-emerald-200' : 'bg-rose-50 text-rose-700 border-rose-200'}`}>
                    {svc}: {st}
                  </span>
                ))}
              </div>
            )}
          </div>
        </fieldset>
      </form>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <div className="rounded-xl border border-[#E5E9F2] p-3.5 bg-white">
          <div className="flex items-center gap-1.5 text-xs font-bold text-slate-800 mb-2">
            <ShieldAlert className="w-3.5 h-3.5 text-rose-500" />
            <span>Penyerang Terakhir pada Node Ini ({attackers.length})</span>
          </div>
          <div className="space-y-1.5 max-h-40 overflow-y-auto text-[11px]">
            {attackers.length === 0 ? (
              <div className="text-slate-400">Belum ada serangan tercatat pada node ini.</div>
            ) : (
              attackers.map((a, idx) => (
                <div key={`${a.ip_address}-${idx}`} className="flex items-center justify-between gap-2 py-1 border-b border-slate-100">
                  <span className="font-mono font-semibold text-slate-800 break-all">{a.ip_address}</span>
                  <span className="text-slate-500 shrink-0">{a.device_os} ({a.request_count} hits)</span>
                </div>
              ))
            )}
          </div>
        </div>

        <div className="rounded-xl border border-[#E5E9F2] p-3.5 bg-white">
          <div className="text-xs font-bold text-slate-800 mb-2">
            Riwayat Availability Node ({availabilityIncidents.length})
          </div>
          <div className="space-y-1.5 max-h-40 overflow-y-auto text-[11px]">
            {availabilityIncidents.length === 0 ? (
              <div className="text-slate-400">Tidak ada downtime tercatat.</div>
            ) : (
              availabilityIncidents.map((inc, idx) => (
                <div key={`${inc.id || idx}`} className="flex items-center justify-between py-1 border-b border-slate-100">
                  <span className="font-semibold text-slate-700">{inc.event_type}</span>
                  <span className="text-slate-500 truncate max-w-[180px]">{inc.details}</span>
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
