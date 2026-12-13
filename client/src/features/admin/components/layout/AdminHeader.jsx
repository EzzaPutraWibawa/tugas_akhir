import React from 'react';
import {
  ShieldCheck,
  RefreshCw,
  Maximize2,
  LogOut,
  Wifi,
  WifiOff,
  Download
} from 'lucide-react';
import { ADMIN_TABS } from '../../../../types/monitoring';
import { resolveAvatarSrc } from '../../../../utils/avatarHelper';
import { AlertBellMenu } from './AlertBellMenu';

export function AdminHeader({
  user,
  activeTab,
  wsConnected,
  wsLabel,
  syncing,
  onSyncNow,
  onLogout,
  isReadOnly = false,
  pwa,
  liveAlerts,
  onOpenIntel
}) {
  const activeTabMeta = ADMIN_TABS.find((t) => t.id === activeTab) || ADMIN_TABS[0];
  const avatarSrc = resolveAvatarSrc(user);
  const roleLabel = user?.role === 'superadmin'
    ? 'System Administrator'
    : (isReadOnly ? `${user?.company_scope || 'Client'} (Hanya Lihat)` : (user?.company_scope || 'Tenant Admin'));

  const toggleFullscreen = () => {
    if (!document.fullscreenElement) {
      document.documentElement.requestFullscreen?.().catch(() => {});
    } else {
      document.exitFullscreen?.().catch(() => {});
    }
  };

  return (
    <header className="sticky top-0 z-20 bg-white/95 backdrop-blur border-b border-[#E5E9F2] shadow-2xs">
      <div className="px-3 sm:px-6 lg:px-8 h-14 flex items-center justify-between gap-3">
        <div className="flex items-center gap-2.5 min-w-0">
          <div className="md:hidden w-9 h-9 rounded-xl bg-[#2B335B] flex items-center justify-center shrink-0">
            <ShieldCheck className="w-5 h-5 text-indigo-200" />
          </div>
          <div className="min-w-0">
            <div className="md:hidden text-sm font-bold text-slate-900 tracking-tight truncate">ServerPulse</div>
            <div className="hidden md:flex items-center gap-2">
              <span className="text-sm font-bold text-slate-900 tracking-tight">{activeTabMeta.label}</span>
              <span className="text-[11px] text-slate-400">|</span>
              <span className="text-[11px] text-slate-500">Enterprise Cyber-SOC & Self-Healing Hub</span>
            </div>
          </div>
        </div>

        <div className="flex items-center gap-1.5 sm:gap-2.5 shrink-0">
          {pwa?.canPromptNative && !pwa?.isStandalone && (
            <button
              type="button"
              onClick={pwa.promptInstall}
              className="inline-flex items-center justify-center gap-1.5 min-h-[36px] min-w-[36px] px-2.5 py-1.5 rounded-lg bg-[#4F46E5] hover:bg-[#4338CA] text-xs font-semibold text-white transition"
              title="Install ke Home Screen"
            >
              <Download className="w-3.5 h-3.5" />
              <span className="hidden sm:inline">Install App</span>
            </button>
          )}

          <AlertBellMenu
            alerts={liveAlerts?.alerts || []}
            unreadCount={liveAlerts?.unreadCount || 0}
            open={Boolean(liveAlerts?.bellOpen)}
            onToggle={() => {
              const next = !liveAlerts?.bellOpen;
              liveAlerts?.setBellOpen(next);
              if (next) liveAlerts?.markAllRead();
            }}
            onClose={() => liveAlerts?.setBellOpen(false)}
            onOpenIntel={onOpenIntel}
          />

          <button
            type="button"
            onClick={onSyncNow}
            className="inline-flex items-center justify-center gap-1.5 min-h-[36px] min-w-[36px] px-2.5 sm:px-3 py-1.5 rounded-lg bg-slate-100 hover:bg-slate-200 text-xs font-semibold text-slate-700 transition"
            title="Sinkronkan metrik sekarang"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${syncing ? 'animate-spin' : ''}`} />
            <span className="hidden md:inline">Sync</span>
          </button>

          <div
            className={`md:hidden inline-flex items-center justify-center gap-1.5 min-h-[34px] px-2 py-1 rounded-full text-[11px] font-medium border ${
              wsConnected
                ? 'bg-emerald-50 border-emerald-200 text-emerald-700'
                : 'bg-amber-50 border-amber-200 text-amber-700'
            }`}
          >
            {wsConnected ? <Wifi className="w-3 h-3" /> : <WifiOff className="w-3 h-3" />}
          </div>

          <button
            type="button"
            onClick={toggleFullscreen}
            className="p-1.5 rounded-lg text-slate-500 hover:text-slate-900 hover:bg-slate-100 transition hidden sm:inline-flex"
            aria-label="Layar penuh"
          >
            <Maximize2 className="w-4 h-4" />
          </button>

          <div className="hidden md:flex items-center gap-2.5 pl-2.5 border-l border-[#E5E9F2]">
            <img
              src={avatarSrc}
              alt={user?.full_name || 'Admin'}
              className="w-8 h-8 rounded-full object-cover ring-2 ring-indigo-200 bg-indigo-50 shrink-0"
            />
            <div className="leading-tight text-left">
              <div className="text-xs font-bold text-slate-900">{user?.full_name || user?.username || 'Admin'}</div>
              <div className="text-[10px] text-slate-500 font-mono">{roleLabel}</div>
            </div>
          </div>

          <button
            type="button"
            onClick={onLogout}
            className="md:hidden inline-flex items-center justify-center gap-1.5 min-h-[36px] min-w-[36px] px-2.5 py-1.5 rounded-lg bg-rose-50 hover:bg-rose-100 text-rose-700 text-xs font-semibold transition"
            title="Keluar"
          >
            <LogOut className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>
    </header>
  );
}
