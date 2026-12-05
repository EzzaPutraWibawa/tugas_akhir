import React, { useState } from 'react';
import { Copy, Check, Smartphone, ShieldCheck } from 'lucide-react';
import { ModalShell } from '../../../shared/components/ModalShell';
import { getApiConfig } from '../../../shared/services/apiClient';

export function TermuxTesterModal({ open, onClose, tailscaleInfo, servers = [] }) {
  const [copiedId, setCopiedId] = useState('');

  const { API_BASE } = getApiConfig();
  const hubBase = tailscaleInfo?.public_hub_url || tailscaleInfo?.lan_dashboard_url || API_BASE || window.location.origin;

  const fleetCmd = `curl -sSL "${hubBase}/attack-fleet.sh" | bash`;
  const singleTargetCmd = `curl -sSL "${hubBase}/attack.sh" | bash`;
  const winPsCmd = `iwr "${hubBase}/attack.ps1" -UseBasicParsing | iex`;

  const agentTargets = servers.filter((s) => s.type !== 'probe');

  const copyCommand = async (id, text) => {
    await navigator.clipboard?.writeText(text);
    setCopiedId(id);
    setTimeout(() => setCopiedId(''), 1800);
  };

  const renderCommandBox = (id, title, cmd) => (
    <div className="space-y-1.5">
      <div className="text-xs font-bold text-slate-700">{title}</div>
      <div className="relative">
        <pre className="p-3 pt-11 sm:pt-3 sm:pr-24 rounded-xl bg-slate-900 text-indigo-100 text-[11px] sm:text-xs font-mono overflow-x-auto">
          {cmd}
        </pre>
        <button
          type="button"
          onClick={() => copyCommand(id, cmd)}
          className="absolute top-2 right-2 inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-white/15 hover:bg-white/25 text-white text-[11px]"
        >
          {copiedId === id ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
          <span>{copiedId === id ? 'Tersalin' : 'Salin'}</span>
        </button>
      </div>
    </div>
  );

  return (
    <ModalShell
      open={open}
      onClose={onClose}
      maxWidth="max-w-3xl"
      title="Authorized Multi-Device Tester (Termux / PowerShell)"
      subtitle={`Hub Target Aktif: ${hubBase}`}
    >
      <div className="space-y-4">
        <div className="rounded-xl bg-[#ECEFFE] border border-indigo-200 p-3.5 text-xs text-slate-700 flex items-start gap-2.5">
          <ShieldCheck className="w-4 h-4 text-[#4348B5] shrink-0 mt-0.5" />
          <div>
            <strong>Authorized Target Policy:</strong> Pengujian otomatis hanya menargetkan node milik sendiri (Cloud Hub & Remote Agent) dan melewati probe eksternal pihak ketiga seperti Cloudflare/Google.
          </div>
        </div>

        <div className="rounded-xl border border-[#E5E9F2] p-3.5 bg-slate-50 text-xs space-y-1">
          <div className="flex items-center gap-1.5 font-bold text-slate-800">
            <Smartphone className="w-4 h-4 text-indigo-600" />
            <span>Konektivitas Jaringan Aktif</span>
          </div>
          <div className="font-mono text-[11px] text-slate-600 break-all">
            Public Tunnel: {tailscaleInfo?.public_hub_url || 'Belum terdeteksi (jalankan start-public-tunnel.ps1)'}
          </div>
          <div className="font-mono text-[11px] text-slate-600 break-all">
            LAN Dashboard: {tailscaleInfo?.lan_dashboard_url || '-'} | Tailscale IP: {tailscaleInfo?.ip || '-'}
          </div>
        </div>

        {renderCommandBox('fleet', '1. Termux / Linux Multi-Server Authorized Tester (Semua Agent + Hub)', fleetCmd)}
        {renderCommandBox('single', '2. Termux / Linux / macOS Zero-Install Tester (Cloud Guard /api/target)', singleTargetCmd)}
        {renderCommandBox('win', '3. Windows PC Lain (PowerShell Tanpa Python)', winPsCmd)}

        <div className="rounded-xl border border-[#E5E9F2] p-3.5 bg-white text-xs">
          <div className="font-bold text-slate-800 mb-2">Target Terotorisasi Terdaftar ({agentTargets.length} Node)</div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
            {agentTargets.map((s) => (
              <div key={s.id} className="px-2.5 py-1.5 rounded-lg bg-slate-50 border border-slate-200 flex items-center justify-between">
                <span className="font-semibold text-slate-800 truncate">{s.name}</span>
                <span className="font-mono text-[10px] text-indigo-600 ml-2">{s.id}</span>
              </div>
            ))}
          </div>
        </div>
      </div>
    </ModalShell>
  );
}
