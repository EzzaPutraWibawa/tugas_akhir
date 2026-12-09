import React from 'react';
import {
  ShieldCheck,
  RefreshCw,
  Maximize2,
  LogOut,
  Home,
  Server,
  Radar,
  ShieldAlert,
  FileWarning,
  Settings,
  Wifi,
  WifiOff,
  UserCircle2,
  Download
} from 'lucide-react';
import { ADMIN_TABS } from '../../../../types/monitoring';

const TAB_ICONS = {
  overview: Home,
  fleet: Server,
  ddos: Radar,
  mitigation: ShieldAlert,
  incidents: FileWarning,
  settings: Settings
};

export function AdminHeader({
  user,
  activeTab,
  onSelectTab,
  wsConnected,
  wsLabel,
  syncing,
  onSyncNow,
  onLogout,
  attackCount = 0,
  isReadOnly = false,
  pwa
}) {
  const visibleTabs = isReadOnly
    ? ADMIN_TABS.filter((t) => t.id !== 'mitigation' && t.id !== 'settings')
    : ADMIN_TABS;
  const toggleFullscreen = () => {
    if (!document.fullscreenElement) {
      document.documentElement.requestFullscreen?.().catch(() => {});
    } else {
      document.exitFullscreen?.().catch(() => {});
    }
  };

  return (
    <header className="sticky top-0 z-30 shadow-sm">
      <div className="bg-[#2B335B] text-white px-3 sm:px-6 lg:px-8 h-14 flex items-center justify-between gap-3">
        <div className="flex items-center gap-2.5 sm:gap-3 min-w-0">
          <div className="w-9 h-9 rounded-xl bg-white/15 border border-white/20 flex items-center justify-center shrink-0">
            <ShieldCheck className="w-5 h-5 text-indigo-200" />
          </div>
          <div className="min-w-0">
            <div className="text-sm font-bold tracking-tight truncate">ServerPulse</div>
            <div className="text-[11px] text-indigo-200 hidden sm:block truncate">
              Enterprise Cyber-SOC & Self-Healing Hub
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

          <button
            type="button"
            onClick={onSyncNow}
            className="inline-flex items-center justify-center gap-1.5 min-h-[36px] min-w-[36px] px-2.5 sm:px-3 py-1.5 rounded-lg bg-white/10 hover:bg-white/20 text-xs font-medium text-white transition"
            title="Sinkronkan metrik sekarang"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${syncing ? 'animate-spin' : ''}`} />
            <span className="hidden md:inline">Sync</span>
          </button>

          <div
            className={`inline-flex items-center justify-center gap-1.5 min-h-[34px] px-2 sm:px-2.5 py-1 rounded-full text-[11px] font-medium border ${
              wsConnected
                ? 'bg-emerald-500/15 border-emerald-400/30 text-emerald-200'
                : 'bg-amber-500/15 border-amber-400/30 text-amber-200'
            }`}
          >
            {wsConnected ? <Wifi className="w-3 h-3" /> : <WifiOff className="w-3 h-3" />}
            <span className="hidden sm:inline">{wsLabel}</span>
          </div>

          <button
            type="button"
            onClick={toggleFullscreen}
            className="p-1.5 rounded-lg text-indigo-200 hover:text-white hover:bg-white/10 transition hidden sm:inline-flex"
            aria-label="Layar penuh"
          >
            <Maximize2 className="w-4 h-4" />
          </button>

          <div className="hidden md:flex items-center gap-2 pl-2 border-l border-white/15">
            <UserCircle2 className="w-7 h-7 text-indigo-200" />
            <div className="leading-tight text-left">
              <div className="text-xs font-semibold text-white">{user?.full_name || user?.username || 'Admin'}</div>
              <div className="text-[10px] text-indigo-200 font-mono">
                {user?.role === 'superadmin' ? 'System Administrator' : isReadOnly ? `${user?.company_scope || 'Client'} (Read-Only)` : user?.company_scope || 'Tenant Admin'}
              </div>
            </div>
          </div>

          <button
            type="button"
            onClick={onLogout}
            className="inline-flex items-center justify-center gap-1.5 min-h-[36px] min-w-[36px] px-2.5 py-1.5 rounded-lg bg-rose-500/20 hover:bg-rose-500/35 text-rose-100 text-xs font-semibold transition"
            title="Sign Out"
          >
            <LogOut className="w-3.5 h-3.5" />
            <span className="hidden md:inline">Keluar</span>
          </button>
        </div>
      </div>

      <nav className="hidden md:block bg-white border-b border-[#E5E9F2] px-3 sm:px-6 lg:px-8 py-2 overflow-x-auto">
        <div className="flex items-center gap-1.5 min-w-max">
          {visibleTabs.map((tab) => {
            const IconComp = TAB_ICONS[tab.id] || Home;
            const active = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                id={`nav-${tab.id}`}
                type="button"
                onClick={() => onSelectTab(tab.id)}
                className={`inline-flex items-center gap-2 px-3.5 py-1.5 rounded-lg text-xs font-semibold transition ${
                  active
                    ? 'bg-[#ECEFFE] text-[#4348B5]'
                    : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'
                }`}
              >
                <IconComp className="w-3.5 h-3.5" />
                <span>{tab.label}</span>
                {tab.id === 'fleet' && attackCount > 0 && (
                  <span className="ml-0.5 px-1.5 py-0.5 rounded-full bg-rose-600 text-white text-[10px] font-bold">
                    {attackCount}
                  </span>
                )}
              </button>
            );
          })}
        </div>
      </nav>
    </header>
  );
}
