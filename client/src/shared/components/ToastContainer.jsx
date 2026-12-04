import React from 'react';
import { CheckCircle2, AlertTriangle, XCircle, Info, X } from 'lucide-react';

const TYPE_STYLES = {
  success: {
    label: 'SUCCESS',
    container: 'bg-white border-emerald-200 text-slate-800',
    iconWrap: 'bg-emerald-50 text-emerald-600',
    badge: 'bg-emerald-50 text-emerald-700',
    Icon: CheckCircle2
  },
  warning: {
    label: 'ALERT',
    container: 'bg-white border-amber-200 text-slate-800',
    iconWrap: 'bg-amber-50 text-amber-600',
    badge: 'bg-amber-50 text-amber-700',
    Icon: AlertTriangle
  },
  danger: {
    label: 'CRITICAL',
    container: 'bg-white border-rose-200 text-slate-800',
    iconWrap: 'bg-rose-50 text-rose-600',
    badge: 'bg-rose-50 text-rose-700',
    Icon: XCircle
  },
  info: {
    label: 'INFO',
    container: 'bg-white border-indigo-200 text-slate-800',
    iconWrap: 'bg-indigo-50 text-indigo-600',
    badge: 'bg-[#ECEFFE] text-[#4348B5]',
    Icon: Info
  }
};

export function ToastContainer({ toasts, onDismiss }) {
  if (!toasts || toasts.length === 0) return null;

  return (
    <div
      id="toast-container"
      aria-live="polite"
      className="fixed bottom-5 right-5 z-50 flex flex-col gap-2.5 max-w-sm w-full pointer-events-none"
    >
      {toasts.map((toast) => {
        const cfg = TYPE_STYLES[toast.type] || TYPE_STYLES.info;
        const IconComp = cfg.Icon;
        return (
          <div
            key={toast.id}
            role="status"
            className={`pointer-events-auto rounded-xl border p-3.5 shadow-lg flex items-start gap-3 animate-scaleUp ${cfg.container}`}
          >
            <div className={`w-8 h-8 rounded-lg flex items-center justify-center shrink-0 ${cfg.iconWrap}`}>
              <IconComp className="w-4 h-4" />
            </div>

            <div className="flex-1 min-w-0">
              <div className="flex items-center gap-2">
                <span className={`px-1.5 py-0.5 rounded text-[9px] font-bold tracking-wider ${cfg.badge}`}>
                  {cfg.label}
                </span>
                <span className="text-xs font-bold text-slate-900 truncate">{toast.title}</span>
              </div>
              <div className="text-[11px] text-slate-500 mt-1 leading-snug">{toast.message}</div>
            </div>

            <button
              type="button"
              onClick={() => onDismiss(toast.id)}
              className="text-slate-400 hover:text-slate-600 transition p-0.5 rounded"
              aria-label="Tutup notifikasi"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          </div>
        );
      })}
    </div>
  );
}
