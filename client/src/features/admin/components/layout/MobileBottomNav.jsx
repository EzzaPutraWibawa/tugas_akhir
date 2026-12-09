import React, { useState } from 'react';
import {
  Home,
  Server,
  Radar,
  ShieldAlert,
  Menu,
  FileWarning,
  Settings,
  Download,
  X
} from 'lucide-react';

const PRIMARY_MOBILE_TABS = [
  { id: 'overview', label: 'Home', Icon: Home },
  { id: 'fleet', label: 'Fleet', Icon: Server },
  { id: 'ddos', label: 'Intel', Icon: Radar },
  { id: 'mitigation', label: 'Defense', Icon: ShieldAlert }
];

export function MobileBottomNav({ activeTab, onSelectTab, attackCount = 0, isReadOnly = false, pwa }) {
  const [drawerOpen, setDrawerOpen] = useState(false);
  const mobileTabs = isReadOnly ? PRIMARY_MOBILE_TABS.filter((t) => t.id !== 'mitigation') : PRIMARY_MOBILE_TABS;

  const handleSelect = (id) => {
    setDrawerOpen(false);
    onSelectTab(id);
  };

  const isMoreActive = activeTab === 'incidents' || activeTab === 'settings';

  return (
    <>
      {drawerOpen && (
        <div
          className="md:hidden fixed inset-0 z-40 bg-slate-900/40 backdrop-blur-[1px]"
          onClick={() => setDrawerOpen(false)}
        >
          <div
            className="absolute bottom-[68px] right-3 left-3 bg-white border border-[#E5E9F2] rounded-2xl shadow-2xl p-3 space-y-1.5 animate-scaleUp"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between px-2 py-1 border-b border-slate-100">
              <span className="text-xs font-bold text-slate-800">Menu Tambahan</span>
              <button
                type="button"
                onClick={() => setDrawerOpen(false)}
                className="p-1 text-slate-400 hover:text-slate-700"
                aria-label="Tutup menu"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <button
              type="button"
              onClick={() => handleSelect('incidents')}
              className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-xl text-xs font-semibold ${
                activeTab === 'incidents' ? 'bg-[#ECEFFE] text-[#4348B5]' : 'text-slate-700 hover:bg-slate-50'
              }`}
            >
              <FileWarning className="w-4 h-4" />
              <span>Incidents & SLA Evaluation</span>
            </button>

            {!isReadOnly && (
              <button
                type="button"
                onClick={() => handleSelect('settings')}
                className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-xl text-xs font-semibold ${
                  activeTab === 'settings' ? 'bg-[#ECEFFE] text-[#4348B5]' : 'text-slate-700 hover:bg-slate-50'
                }`}
              >
                <Settings className="w-4 h-4" />
                <span>Settings & Tenant Users</span>
              </button>
            )}

            {pwa && !pwa.isStandalone && (
              <button
                type="button"
                onClick={() => {
                  setDrawerOpen(false);
                  pwa.promptInstall();
                }}
                className="w-full flex items-center gap-3 px-3 py-2.5 rounded-xl text-xs font-semibold bg-[#4F46E5] text-white"
              >
                <Download className="w-4 h-4" />
                <span>Install ServerPulse ke Layar Utama HP</span>
              </button>
            )}
          </div>
        </div>
      )}

      <nav
        aria-label="Navigasi Mobile"
        className="md:hidden fixed bottom-0 inset-x-0 z-40 bg-white/95 backdrop-blur-md border-t border-[#E5E9F2] shadow-[0_-4px_20px_rgba(15,23,42,0.06)] safe-bottom-nav"
      >
        <div className={`grid ${isReadOnly ? 'grid-cols-4' : 'grid-cols-5'} h-16 px-1`}>
          {mobileTabs.map((item) => {
            const IconComp = item.Icon;
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => handleSelect(item.id)}
                className={`relative flex flex-col items-center justify-center gap-0.5 text-[11px] font-semibold active:scale-95 transition ${
                  active ? 'text-[#4348B5]' : 'text-slate-500'
                }`}
              >
                <div className={`px-3 py-1 rounded-full transition ${active ? 'bg-[#ECEFFE]' : ''}`}>
                  <IconComp className="w-4 h-4" />
                </div>
                <span>{item.label}</span>
                {item.id === 'fleet' && attackCount > 0 && (
                  <span className="absolute top-1 right-3 px-1.5 py-0.2 rounded-full bg-rose-600 text-white text-[9px] font-bold">
                    {attackCount}
                  </span>
                )}
              </button>
            );
          })}

          <button
            type="button"
            onClick={() => setDrawerOpen((v) => !v)}
            className={`flex flex-col items-center justify-center gap-0.5 text-[11px] font-semibold active:scale-95 transition ${
              isMoreActive || drawerOpen ? 'text-[#4348B5]' : 'text-slate-500'
            }`}
          >
            <div className={`px-3 py-1 rounded-full transition ${isMoreActive || drawerOpen ? 'bg-[#ECEFFE]' : ''}`}>
              <Menu className="w-4 h-4" />
            </div>
            <span>Lainnya</span>
          </button>
        </div>
      </nav>
    </>
  );
}
