import React, { useEffect } from 'react';
import { X, Shield } from 'lucide-react';

export function ModalShell({
  open,
  onClose,
  title,
  subtitle,
  maxWidth = 'max-w-4xl',
  children,
  headerExtra = null,
  footer = null
}) {
  useEffect(() => {
    if (!open) return undefined;
    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    const onKey = (e) => {
      if (e.key === 'Escape') onClose?.();
    };
    window.addEventListener('keydown', onKey);
    return () => {
      document.body.style.overflow = prevOverflow;
      window.removeEventListener('keydown', onKey);
    };
  }, [open, onClose]);

  if (!open) return null;

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label={title || 'Dialog Detail'}
      className="fixed inset-0 z-50 bg-slate-900/50 backdrop-blur-sm flex items-end sm:items-center justify-center p-0 sm:p-4 overflow-y-auto"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose?.();
      }}
    >
      <div
        className={`w-full ${maxWidth} max-h-[92dvh] sm:max-h-[88vh] flex flex-col bg-white border border-[#E5E9F2] rounded-t-2xl sm:rounded-2xl shadow-2xl overflow-hidden animate-scaleUp sm:my-6`}
      >
        <div className="sm:hidden flex justify-center pt-2 pb-1 bg-[#2B335B]">
          <span className="w-10 h-1 rounded-full bg-white/30" />
        </div>

        <div className="px-4 sm:px-6 py-3.5 sm:py-4 bg-[#2B335B] text-white flex items-center justify-between gap-3">
          <div className="flex items-center gap-3 min-w-0">
            <div className="w-8 h-8 rounded-lg bg-white/15 border border-white/20 flex items-center justify-center shrink-0">
              <Shield className="w-4 h-4 text-indigo-200" />
            </div>
            <div className="min-w-0">
              <h3 className="text-sm sm:text-base font-bold text-white truncate">{title}</h3>
              {subtitle && (
                <p className="text-[11px] sm:text-xs text-indigo-200 mt-0.5 truncate">{subtitle}</p>
              )}
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            {headerExtra}
            <button
              type="button"
              onClick={onClose}
              className="p-1.5 rounded-lg text-indigo-200 hover:text-white hover:bg-white/10 transition"
              aria-label="Tutup dialog"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        </div>

        <div className="flex-1 overflow-y-auto overscroll-contain p-4 sm:p-6 pb-[calc(1rem+env(safe-area-inset-bottom))] sm:pb-6 space-y-5">
          {children}
        </div>

        {footer && (
          <div className="px-4 sm:px-6 py-3 bg-slate-50 border-t border-[#E5E9F2] flex items-center justify-end gap-2">
            {footer}
          </div>
        )}
      </div>
    </div>
  );
}
