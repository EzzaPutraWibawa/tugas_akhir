import React, { useEffect, useRef } from 'react';
import { Bell, ShieldAlert, AlertTriangle, CheckCircle2, ArrowRight } from 'lucide-react';

function getDotStyle(severity) {
  if (severity === 'danger') return { dot: 'bg-rose-500', Icon: ShieldAlert, iconCls: 'text-rose-600' };
  if (severity === 'warning') return { dot: 'bg-amber-500', Icon: AlertTriangle, iconCls: 'text-amber-600' };
  return { dot: 'bg-emerald-500', Icon: CheckCircle2, iconCls: 'text-emerald-600' };
}

function formatShortTime(ts) {
  if (!ts) return '-';
  try {
    return new Date(Number(ts)).toLocaleTimeString('id-ID', { hour: '2-digit', minute: '2-digit', second: '2-digit' });
  } catch (_) {
    return '-';
  }
}

export function AlertBellMenu({
  alerts = [],
  unreadCount = 0,
  open = false,
  onToggle,
  onClose,
  onOpenIntel
}) {
  const wrapRef = useRef(null);

  useEffect(() => {
    if (!open) return undefined;
    const onDocClick = (e) => {
      if (wrapRef.current && !wrapRef.current.contains(e.target)) {
        onClose?.();
      }
    };
    document.addEventListener('mousedown', onDocClick);
    return () => document.removeEventListener('mousedown', onDocClick);
  }, [open, onClose]);

  return (
    <div ref={wrapRef} className="relative">
      <button
        type="button"
        onClick={onToggle}
        className={`relative inline-flex items-center justify-center min-h-[36px] min-w-[36px] px-2 py-1.5 rounded-lg border transition ${
          unreadCount > 0
            ? 'bg-rose-50 hover:bg-rose-100 border-rose-200 text-rose-700'
            : 'bg-slate-100 hover:bg-slate-200 border-transparent text-slate-700'
        }`}
        title="Riwayat Alarm Serangan Real-Time"
        aria-label="Riwayat Alarm Serangan"
      >
        <Bell className={`w-4 h-4 ${unreadCount > 0 ? 'animate-pulse' : ''}`} />
        {unreadCount > 0 && (
          <span className="absolute -top-1.5 -right-1.5 min-w-[18px] h-[18px] px-1 rounded-full bg-rose-600 text-white text-[10px] font-bold flex items-center justify-center shadow">
            {unreadCount > 9 ? '9+' : unreadCount}
          </span>
        )}
      </button>

      {open && (
        <div className="absolute right-0 mt-2 w-80 max-w-[90vw] bg-white rounded-2xl border border-[#E5E9F2] shadow-xl z-40 overflow-hidden">
          <div className="px-4 py-2.5 bg-slate-50 border-b border-[#E5E9F2] flex items-center justify-between">
            <span className="text-xs font-bold text-slate-900">Alarm & Insiden Terbaru</span>
            <span className="text-[10px] font-mono text-slate-500">{alerts.length} log</span>
          </div>

          <div className="max-h-72 overflow-y-auto divide-y divide-slate-100">
            {alerts.length === 0 ? (
              <div className="px-4 py-6 text-center text-xs text-slate-400">
                Belum ada alarm serangan masuk pada sesi ini.
              </div>
            ) : (
              alerts.slice(0, 8).map((item) => {
                const st = getDotStyle(item.severity);
                const ItemIcon = st.Icon;
                return (
                  <div key={item.id} className="px-4 py-2.5 hover:bg-slate-50/80 transition">
                    <div className="flex items-start gap-2.5">
                      <ItemIcon className={`w-4 h-4 mt-0.5 shrink-0 ${st.iconCls}`} />
                      <div className="min-w-0 flex-1">
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-xs font-bold text-slate-900 truncate">{item.title}</span>
                          <span className="text-[10px] font-mono text-slate-400 shrink-0">{formatShortTime(item.timestamp)}</span>
                        </div>
                        <p className="text-[11px] text-slate-600 mt-0.5 line-clamp-2">{item.summary}</p>
                      </div>
                    </div>
                  </div>
                );
              })
            )}
          </div>

          <button
            type="button"
            onClick={() => {
              onClose?.();
              onOpenIntel?.();
            }}
            className="w-full px-4 py-2 bg-[#F8FAFC] hover:bg-[#ECEFFE] border-t border-[#E5E9F2] text-xs font-semibold text-[#4348B5] flex items-center justify-center gap-1.5 transition"
          >
            <span>Buka Tab Threat Intel</span>
            <ArrowRight className="w-3.5 h-3.5" />
          </button>
        </div>
      )}
    </div>
  );
}
