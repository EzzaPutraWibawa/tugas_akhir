import React, { useRef, useState } from 'react';
import {
  ShieldCheck, Home, Server, Radar, ShieldAlert, FileWarning,
  Settings, Camera, RotateCcw, LogOut, Wifi, WifiOff
} from 'lucide-react';
import { ADMIN_TABS } from '../../../../types/monitoring';
import { resizeImageFileToDataUrl, resolveAvatarSrc } from '../../../../utils/avatarHelper';

const TAB_ICONS = {
  overview: Home, fleet: Server, ddos: Radar,
  mitigation: ShieldAlert, incidents: FileWarning, settings: Settings
};

export function AdminSidebar({
  user,
  activeTab,
  onSelectTab,
  attackCount = 0,
  isReadOnly = false,
  wsConnected = false,
  wsLabel = 'Syncing',
  onUpdateProfile,
  onLogout
}) {
  const fileRef = useRef(null);
  const [uploading, setUploading] = useState(false);

  const visibleTabs = isReadOnly
    ? ADMIN_TABS.filter((t) => t.id !== 'mitigation' && t.id !== 'settings')
    : ADMIN_TABS;

  const avatarSrc = resolveAvatarSrc(user);
  const roleLabel = user?.role === 'superadmin'
    ? 'System Administrator'
    : (isReadOnly ? `${user?.company_scope || 'Client'} (Hanya Lihat)` : (user?.company_scope || 'Operator'));

  const handleFileChange = async (e) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file || !onUpdateProfile) return;
    setUploading(true);
    try {
      const dataUrl = await resizeImageFileToDataUrl(file, 160);
      await onUpdateProfile({ avatar_url: dataUrl });
    } catch (_) {
    } finally {
      setUploading(false);
    }
  };

  return (
    <aside className="hidden md:flex md:flex-col w-64 shrink-0 bg-[#2B335B] text-white sticky top-0 h-screen border-r border-indigo-950/40 shadow-lg z-30 select-none">
      <div className="px-4 h-14 flex items-center gap-3 border-b border-white/10 shrink-0">
        <div className="w-9 h-9 rounded-xl bg-white/15 border border-white/20 flex items-center justify-center shrink-0">
          <ShieldCheck className="w-5 h-5 text-indigo-200" />
        </div>
        <div className="min-w-0">
          <div className="text-sm font-bold tracking-tight truncate">ServerPulse</div>
          <div className="text-[10px] text-indigo-200/80 truncate">Cyber-SOC & Self-Healing</div>
        </div>
      </div>

      <div className="p-4 border-b border-white/10">
        <div className="flex items-center gap-3 bg-white/10 border border-white/10 rounded-2xl p-3">
          <div className="relative shrink-0">
            <img
              src={avatarSrc}
              alt={user?.full_name || 'Admin Profile'}
              className="w-12 h-12 rounded-full object-cover ring-2 ring-indigo-300/70 bg-indigo-950"
            />
            {!isReadOnly && (
              <button
                type="button"
                disabled={uploading}
                onClick={() => fileRef.current?.click()}
                title="Ganti Foto Profil"
                className="absolute -bottom-1 -right-1 w-6 h-6 rounded-full bg-[#4F46E5] hover:bg-indigo-400 border-2 border-[#2B335B] flex items-center justify-center text-white shadow transition"
              >
                <Camera className="w-3 h-3" />
              </button>
            )}
            <input ref={fileRef} type="file" accept="image/*" onChange={handleFileChange} className="hidden" />
          </div>

          <div className="min-w-0 flex-1">
            <div className="text-xs font-bold text-white truncate">
              {user?.full_name || user?.username || 'Admin'}
            </div>
            <div className="text-[10px] text-indigo-200 font-mono truncate">{roleLabel}</div>
            {!isReadOnly && (
              <div className="mt-1 flex items-center gap-2">
                <button
                  type="button"
                  disabled={uploading}
                  onClick={() => fileRef.current?.click()}
                  className="text-[10px] font-semibold text-indigo-200 hover:text-white underline underline-offset-2"
                >
                  {uploading ? 'Menyimpan...' : 'Ubah Foto'}
                </button>
                {user?.avatar_url && (
                  <button
                    type="button"
                    onClick={() => onUpdateProfile?.({ avatar_url: '' })}
                    className="inline-flex items-center gap-0.5 text-[10px] text-rose-200 hover:text-white"
                    title="Kembalikan foto bawaan"
                  >
                    <RotateCcw className="w-2.5 h-2.5" /> Reset
                  </button>
                )}
              </div>
            )}
          </div>
        </div>
      </div>

      <nav aria-label="Navigasi Utama" className="flex-1 overflow-y-auto px-3 py-4 space-y-1">
        {visibleTabs.map((tab) => {
          const IconComp = TAB_ICONS[tab.id] || Home;
          const active = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              id={`nav-${tab.id}`}
              type="button"
              onClick={() => onSelectTab(tab.id)}
              className={`w-full flex items-center justify-between gap-2.5 px-3.5 py-2.5 rounded-xl text-xs font-semibold transition ${
                active
                  ? 'bg-[#4F46E5] text-white shadow-sm'
                  : 'text-indigo-100/80 hover:bg-white/10 hover:text-white'
              }`}
            >
              <span className="flex items-center gap-2.5 min-w-0">
                <IconComp className="w-4 h-4 shrink-0" />
                <span className="truncate">{tab.label}</span>
              </span>
              {tab.id === 'fleet' && attackCount > 0 && (
                <span className="px-1.5 py-0.5 rounded-full bg-rose-500 text-white text-[10px] font-bold">
                  {attackCount}
                </span>
              )}
            </button>
          );
        })}
      </nav>

      <div className="p-3 border-t border-white/10 space-y-2 shrink-0">
        <div className={`flex items-center justify-between px-3 py-1.5 rounded-xl text-[11px] font-medium border ${
          wsConnected ? 'bg-emerald-500/15 border-emerald-400/30 text-emerald-200' : 'bg-amber-500/15 border-amber-400/30 text-amber-200'
        }`}>
          <span className="flex items-center gap-1.5">
            {wsConnected ? <Wifi className="w-3 h-3" /> : <WifiOff className="w-3 h-3" />}
            <span>{wsLabel}</span>
          </span>
          <span className={`w-1.5 h-1.5 rounded-full ${wsConnected ? 'bg-emerald-400' : 'bg-amber-400'}`} />
        </div>

        <button
          type="button"
          onClick={onLogout}
          className="w-full flex items-center justify-center gap-2 px-3 py-2 rounded-xl bg-rose-500/20 hover:bg-rose-500/35 text-rose-100 text-xs font-semibold transition"
        >
          <LogOut className="w-3.5 h-3.5" /> <span>Keluar</span>
        </button>
      </div>
    </aside>
  );
}
