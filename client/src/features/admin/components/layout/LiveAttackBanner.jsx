import React from 'react';
import { ShieldAlert, AlertTriangle, CheckCircle2, ArrowRight, X, Clock } from 'lucide-react';

const BANNER_THEMES = {
  danger: {
    wrap: 'bg-rose-50/95 border-rose-300 text-rose-950 shadow-sm',
    iconBg: 'bg-rose-600 text-white',
    badge: 'bg-rose-600 text-white',
    subBadge: 'bg-white/90 text-rose-700 border-rose-200',
    btnPrimary: 'bg-rose-600 hover:bg-rose-700 text-white',
    btnClose: 'text-rose-500 hover:bg-rose-100',
    Icon: ShieldAlert
  },
  warning: {
    wrap: 'bg-amber-50/95 border-amber-300 text-amber-950 shadow-sm',
    iconBg: 'bg-amber-500 text-white',
    badge: 'bg-amber-600 text-white',
    subBadge: 'bg-white/90 text-amber-800 border-amber-200',
    btnPrimary: 'bg-amber-600 hover:bg-amber-700 text-white',
    btnClose: 'text-amber-600 hover:bg-amber-100',
    Icon: AlertTriangle
  },
  success: {
    wrap: 'bg-emerald-50/95 border-emerald-300 text-emerald-950 shadow-sm',
    iconBg: 'bg-emerald-600 text-white',
    badge: 'bg-emerald-600 text-white',
    subBadge: 'bg-white/90 text-emerald-700 border-emerald-200',
    btnPrimary: 'bg-emerald-600 hover:bg-emerald-700 text-white',
    btnClose: 'text-emerald-600 hover:bg-emerald-100',
    Icon: CheckCircle2
  }
};

function formatAlertClock(ts) {
  if (!ts) return '-';
  try {
    return new Date(Number(ts)).toLocaleTimeString('id-ID', {
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit'
    });
  } catch (_) {
    return '-';
  }
}

export function LiveAttackBanner({ alert, onOpenIntel, onDismiss }) {
  if (!alert) return null;

  const theme = BANNER_THEMES[alert.severity] || BANNER_THEMES.danger;
  const IconComp = theme.Icon;
  const clockStr = formatAlertClock(alert.timestamp);

  return (
    <div
      id="live-attack-banner"
      role="alert"
      className={`mb-4 rounded-2xl border px-4 py-3.5 transition-all animate-scaleUp ${theme.wrap}`}
    >
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
        <div className="flex items-start gap-3 min-w-0">
          <div className={`w-9 h-9 rounded-xl flex items-center justify-center shrink-0 mt-0.5 ${theme.iconBg}`}>
            <IconComp className="w-5 h-5" />
          </div>

          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-1.5">
              <span className={`px-2 py-0.5 rounded-full text-[10px] font-bold tracking-wide uppercase ${theme.badge}`}>
                LIVE ALARM
              </span>
              {alert.level > 0 && (
                <span className={`px-2 py-0.5 rounded-full text-[10px] font-bold border ${theme.subBadge}`}>
                  LEVEL {alert.level} | {alert.status}
                </span>
              )}
              <span className="inline-flex items-center gap-1 text-[11px] font-mono opacity-80">
                <Clock className="w-3 h-3" /> {clockStr}
              </span>
            </div>

            <div className="text-sm font-bold mt-1 leading-snug break-words">
              {alert.title}
            </div>
            <p className="text-xs opacity-90 mt-0.5 leading-relaxed break-words">
              {alert.summary}
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2 shrink-0 self-end md:self-center">
          <button
            type="button"
            onClick={onOpenIntel}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-semibold transition ${theme.btnPrimary}`}
          >
            <span>Lihat Threat Intel</span>
            <ArrowRight className="w-3.5 h-3.5" />
          </button>
          <button
            type="button"
            onClick={onDismiss}
            className={`p-1.5 rounded-xl transition ${theme.btnClose}`}
            aria-label="Tutup banner alarm"
            title="Tutup banner alarm"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
      </div>
    </div>
  );
}
