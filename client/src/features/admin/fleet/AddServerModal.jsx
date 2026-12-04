import React, { useState } from 'react';
import { Copy, Check, Plus } from 'lucide-react';
import { ModalShell } from '../../../shared/components/ModalShell';
import { KIT_TABS, ENVIRONMENT_OPTIONS, buildCompanyOptions } from '../../../utils/fleetOptions';

export function AddServerModal({ open, onClose, provisioning, onCreateServer, companySummary = [] }) {
  const [name, setName] = useState('');
  const [companyName, setCompanyName] = useState('Internal Infrastructure');
  const [isCustomCompany, setIsCustomCompany] = useState(false);
  const [customCompany, setCustomCompany] = useState('');
  const [environment, setEnvironment] = useState('production');
  const [isCustomEnvironment, setIsCustomEnvironment] = useState(false);
  const [customEnvironment, setCustomEnvironment] = useState('');
  const [type, setType] = useState('agent');
  const [target, setTarget] = useState('');
  const [closedLoopMode, setClosedLoopMode] = useState('AUTO');
  const [firewallMode, setFirewallMode] = useState('sandbox');
  const [rateLimit, setRateLimit] = useState(20);
  const [kitTab, setKitTab] = useState('linux');
  const [copied, setCopied] = useState(false);
  const companyOptions = buildCompanyOptions(companySummary);

  const handleSubmit = async (e) => {
    e.preventDefault();
    if (!name.trim()) return;
    const resolvedCompany = (isCustomCompany ? customCompany : companyName).trim() || 'Internal Infrastructure';
    const resolvedEnv = (isCustomEnvironment ? customEnvironment : environment).trim() || 'production';
    await onCreateServer({
      name: name.trim(),
      company_name: resolvedCompany,
      environment: resolvedEnv,
      type,
      target: target.trim(),
      closed_loop_mode: closedLoopMode,
      defense_policy: {
        firewall_mode: firewallMode,
        rate_limit_per_10s: Number(rateLimit) || 20
      }
    });
  };

  const getKitContent = () => {
    if (!provisioning) return '';
    if (kitTab === 'linux') return provisioning.install_linux || provisioning.install_command_linux || '';
    if (kitTab === 'linux_svc') return provisioning.install_linux_service || provisioning.install_command_linux_service || '';
    if (kitTab === 'win') return provisioning.install_windows || provisioning.install_command_windows || '';
    if (kitTab === 'cloud') return provisioning.cloud_init_yaml || '';
    return provisioning.docker_compose_yaml || '';
  };

  const handleCopy = async () => {
    const text = getKitContent();
    if (!text) return;
    await navigator.clipboard?.writeText(text);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  return (
    <ModalShell
      open={open}
      onClose={onClose}
      maxWidth="max-w-3xl"
      title={provisioning ? 'Provisioning Kit Server Agent' : 'Tambah Node Server Baru'}
      subtitle="Daftarkan server target atau salin skrip provisioning sekali jalan"
    >
      {!provisioning ? (
        <form onSubmit={handleSubmit} className="space-y-4 text-xs">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
            <div>
              <label className="block font-semibold text-slate-700 mb-1">Nama Server / Node</label>
              <input type="text" required value={name} onChange={(e) => setName(e.target.value)} placeholder="mis. Web-Prod-Jakarta-01" className="w-full px-3 py-2 rounded-xl bg-slate-50 border border-slate-200" />
            </div>
            <div>
              <label className="block font-semibold text-slate-700 mb-1">Tipe Pemantauan</label>
              <select value={type} onChange={(e) => setType(e.target.value)} className="w-full px-3 py-2 rounded-xl bg-slate-50 border border-slate-200">
                <option value="agent">Remote Python Agent (Full Telemetri + Guard)</option>
                <option value="probe">Active HTTP / TCP Probe</option>
              </select>
            </div>
            <div className="space-y-1.5 min-w-0">
              <label className="block font-semibold text-slate-700">Perusahaan / Tenant</label>
              <select value={isCustomCompany ? '__custom__' : companyName} onChange={(e) => { const v = e.target.value; setIsCustomCompany(v === '__custom__'); if (v !== '__custom__') setCompanyName(v); }} className="w-full max-w-full min-w-0 truncate px-3 py-2 rounded-xl bg-slate-50 border border-slate-200">
                {companyOptions.map((c) => <option key={c} value={c}>{c}</option>)}
                <option value="__custom__">+ Perusahaan / Tenant Baru...</option>
              </select>
              {isCustomCompany && (
                <input type="text" required value={customCompany} onChange={(e) => setCustomCompany(e.target.value)} placeholder="Nama perusahaan baru" className="w-full px-3 py-2 rounded-xl bg-slate-50 border border-slate-200" />
              )}
            </div>
            <div className="space-y-1.5 min-w-0">
              <label className="block font-semibold text-slate-700">Environment</label>
              <select value={isCustomEnvironment ? '__custom__' : environment} onChange={(e) => { const v = e.target.value; setIsCustomEnvironment(v === '__custom__'); if (v !== '__custom__') setEnvironment(v); }} className="w-full max-w-full min-w-0 truncate px-3 py-2 rounded-xl bg-slate-50 border border-slate-200">
                {ENVIRONMENT_OPTIONS.map((env) => <option key={env.value} value={env.value}>{env.label}</option>)}
                <option value="__custom__">+ Environment Kustom...</option>
              </select>
              {isCustomEnvironment && (
                <input type="text" required value={customEnvironment} onChange={(e) => setCustomEnvironment(e.target.value)} placeholder="mis. sandbox / qa" className="w-full px-3 py-2 rounded-xl bg-slate-50 border border-slate-200" />
              )}
            </div>
            {type === 'probe' && (
              <div className="sm:col-span-2">
                <label className="block font-semibold text-slate-700 mb-1">URL / Host Target Probe</label>
                <input type="text" required value={target} onChange={(e) => setTarget(e.target.value)} placeholder="https://api.company.com atau 192.168.1.50:80" className="w-full px-3 py-2 rounded-xl bg-slate-50 border border-slate-200 font-mono" />
              </div>
            )}
            <div>
              <label className="block font-semibold text-slate-700 mb-1">Mode Closed-Loop</label>
              <select value={closedLoopMode} onChange={(e) => setClosedLoopMode(e.target.value)} className="w-full px-3 py-2 rounded-xl bg-slate-50 border border-slate-200">
                <option value="AUTO">AUTO (Mitigasi Otonom)</option>
                <option value="MANUAL">MANUAL</option>
                <option value="MONITOR_ONLY">MONITOR_ONLY</option>
              </select>
            </div>
            <div>
              <label className="block font-semibold text-slate-700 mb-1">Firewall Driver & Limit (req/10s)</label>
              <div className="flex gap-2">
                <select value={firewallMode} onChange={(e) => setFirewallMode(e.target.value)} className="flex-1 px-2.5 py-2 rounded-xl bg-slate-50 border border-slate-200">
                  <option value="sandbox">sandbox</option>
                  <option value="auto">auto</option>
                  <option value="iptables">iptables</option>
                  <option value="netsh">netsh</option>
                </select>
                <input type="number" min={5} value={rateLimit} onChange={(e) => setRateLimit(e.target.value)} className="w-20 px-2.5 py-2 rounded-xl bg-slate-50 border border-slate-200 font-mono" />
              </div>
            </div>
          </div>

          <div className="flex justify-end gap-2 pt-2">
            <button type="button" onClick={onClose} className="px-4 py-2 rounded-xl border border-slate-200 text-slate-600 font-semibold">Batal</button>
            <button type="submit" className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-[#4F46E5] text-white font-semibold hover:bg-[#4338CA]">
              <Plus className="w-4 h-4" /> Daftarkan Node
            </button>
          </div>
        </form>
      ) : (
        <div className="space-y-4">
          <div className="flex flex-wrap gap-1.5">
            {KIT_TABS.map((t) => (
              <button
                key={t.id}
                type="button"
                onClick={() => setKitTab(t.id)}
                className={`px-3 py-1.5 rounded-lg text-xs font-semibold border transition ${
                  kitTab === t.id ? 'bg-[#ECEFFE] text-[#4348B5] border-indigo-200' : 'bg-white text-slate-600 border-slate-200'
                }`}
              >
                {t.label}
              </button>
            ))}
          </div>

          <div className="relative">
            <pre className="p-4 rounded-xl bg-slate-900 text-slate-100 text-xs font-mono overflow-x-auto whitespace-pre-wrap">
              {getKitContent()}
            </pre>
            <button
              type="button"
              onClick={handleCopy}
              className="absolute top-3 right-3 inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-white/10 hover:bg-white/20 text-white text-xs"
            >
              {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
              <span>{copied ? 'Tersalin' : 'Salin'}</span>
            </button>
          </div>

          <div className="flex justify-end">
            <button type="button" onClick={onClose} className="px-4 py-2 rounded-xl bg-[#4F46E5] text-white text-xs font-semibold">Selesai</button>
          </div>
        </div>
      )}
    </ModalShell>
  );
}
