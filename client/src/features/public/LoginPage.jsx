import React, { useState } from 'react';
import { ShieldCheck, Lock, User, Eye, EyeOff, AlertTriangle, ArrowRight, Server } from 'lucide-react';

export function LoginPage({ onLogin, error, loading }) {
  const [username, setUsername] = useState('admin');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const isFileProtocol = typeof window !== 'undefined' && window.location.protocol === 'file:';

  const handleSubmit = async (e) => {
    e.preventDefault();
    if (!username.trim() || !password) return;
    await onLogin(username.trim(), password);
  };

  return (
    <div id="login-screen" className="min-h-[100dvh] flex items-center justify-center p-3 sm:p-4 bg-[#F4F6FA]">
      <div className="w-full max-w-md bg-white border border-[#E5E9F2] rounded-2xl shadow-xl overflow-hidden">
        <div className="px-5 py-4 sm:px-7 sm:py-6 bg-[#2B335B] text-white flex items-center gap-3.5">
          <div className="w-11 h-11 rounded-xl bg-white/15 flex items-center justify-center border border-white/20 shrink-0">
            <ShieldCheck className="w-6 h-6 text-indigo-200" />
          </div>
          <div>
            <div className="text-lg font-bold tracking-tight">ServerPulse Cyber-SOC</div>
            <div className="text-xs text-indigo-200">Enterprise Multi-Node Observability & Self-Healing</div>
          </div>
        </div>

        <div className="p-5 sm:p-7 space-y-5">
          <div>
            <h1 className="text-lg font-bold text-slate-900">Sign In Operator Console</h1>
            <p className="text-xs text-slate-500 mt-1">
              Masuk untuk mengakses panel manajemen armada, forensik DDoS, dan kebijakan Closed-Loop.
            </p>
          </div>

          {isFileProtocol && (
            <div className="rounded-xl bg-amber-50 border border-amber-200 p-3 text-xs text-amber-800 flex items-start gap-2.5">
              <AlertTriangle className="w-4 h-4 text-amber-600 shrink-0 mt-0.5" />
              <span>Jalankan backend Node.js dan akses dashboard melalui http://localhost:3000 agar API berfungsi penuh.</span>
            </div>
          )}

          {error && (
            <div className="rounded-xl bg-rose-50 border border-rose-200 p-3 text-xs text-rose-700 flex items-start gap-2.5 animate-shake">
              <AlertTriangle className="w-4 h-4 text-rose-600 shrink-0 mt-0.5" />
              <span>{error}</span>
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-4">
            <div>
              <label htmlFor="login-username" className="block text-xs font-semibold text-slate-700 mb-1.5">
                Username
              </label>
              <div className="relative">
                <User className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2" />
                <input
                  id="login-username"
                  type="text"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  className="w-full pl-10 pr-3.5 py-2.5 text-sm bg-slate-50 border border-slate-200 rounded-xl text-slate-900 focus:outline-none focus:ring-2 focus:ring-indigo-500 focus:bg-white transition"
                  placeholder="Masukkan username operator"
                  required
                />
              </div>
            </div>

            <div>
              <label htmlFor="login-password" className="block text-xs font-semibold text-slate-700 mb-1.5">
                Password
              </label>
              <div className="relative">
                <Lock className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2" />
                <input
                  id="login-password"
                  type={showPassword ? 'text' : 'password'}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className="w-full pl-10 pr-10 py-2.5 text-sm bg-slate-50 border border-slate-200 rounded-xl text-slate-900 focus:outline-none focus:ring-2 focus:ring-indigo-500 focus:bg-white transition"
                  placeholder="Masukkan password"
                  required
                />
                <button
                  type="button"
                  onClick={() => setShowPassword((v) => !v)}
                  className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600"
                  aria-label="Tampilkan atau sembunyikan password"
                >
                  {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
            </div>

            <button
              type="submit"
              disabled={loading}
              className="w-full py-2.5 px-4 rounded-xl bg-[#4F46E5] hover:bg-[#4338CA] text-white font-semibold text-sm flex items-center justify-center gap-2 transition shadow-sm disabled:opacity-60"
            >
              <span>{loading ? 'Memverifikasi Sesi...' : 'Masuk ke Cyber-SOC Console'}</span>
              <ArrowRight className="w-4 h-4" />
            </button>
          </form>

          <div className="pt-3 border-t border-slate-100 flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-500">
            <span className="inline-flex items-center gap-1.5">
              <Server className="w-3.5 h-3.5 text-indigo-500" />
              Portal Publik Terpisah (/login)
            </span>
            <span className="font-mono">RBAC Protected</span>
          </div>
        </div>
      </div>
    </div>
  );
}
