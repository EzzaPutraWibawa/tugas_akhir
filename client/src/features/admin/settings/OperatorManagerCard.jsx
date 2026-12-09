import React, { useState } from 'react';
import { Users, Trash2, KeyRound, UserPlus, Globe, Copy, Check } from 'lucide-react';

function renderRoleBadge(role) {
  if (role === 'superadmin') return { label: 'Admin Utama', cls: 'bg-indigo-50 text-indigo-700 border-indigo-200' };
  if (role === 'viewer') return { label: 'Client (Hanya Lihat)', cls: 'bg-emerald-50 text-emerald-700 border-emerald-200' };
  return { label: 'Rekan (Operator)', cls: 'bg-sky-50 text-sky-700 border-sky-200' };
}

export function OperatorManagerCard({
  user,
  operators,
  onCreateOperator,
  onDeleteOperator,
  onChangePassword,
  portalUrl,
  copiedPortal = false,
  onCopyPortal
}) {
  const [newUsername, setNewUsername] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [newFullName, setNewFullName] = useState('');
  const [newCompany, setNewCompany] = useState('');
  const [newRole, setNewRole] = useState('viewer');
  const [oldPw, setOldPw] = useState('');
  const [nextPw, setNextPw] = useState('');

  const isSuperadmin = user?.role === 'superadmin' || user?.company_scope === '*';

  const handleCreateOp = async (e) => {
    e.preventDefault();
    const ok = await onCreateOperator({
      username: newUsername.trim(),
      password: newPassword,
      full_name: newFullName.trim() || (newRole === 'viewer' ? 'Client Viewer' : 'IT Company Operator'),
      role: newRole,
      company_scope: newCompany.trim() || 'Internal Infrastructure'
    });
    if (ok) {
      setNewUsername('');
      setNewPassword('');
      setNewFullName('');
      setNewCompany('');
      setNewRole('viewer');
    }
  };

  const handlePasswordSubmit = async (e) => {
    e.preventDefault();
    if (!oldPw || !nextPw) return;
    if (await onChangePassword(oldPw, nextPw)) {
      setOldPw('');
      setNextPw('');
    }
  };

  return (
    <div className="flex-1 flex flex-col gap-5">
      {isSuperadmin && (
        <div className="tb-card rounded-2xl p-5 flex-1 flex flex-col gap-4">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Users className="w-4 h-4 text-indigo-600" />
              <h3 className="text-sm font-bold text-slate-900">Portal Client & Manajemen Akun</h3>
            </div>
            <span className="px-2.5 py-0.5 rounded-full text-[11px] font-semibold bg-[#ECEFFE] text-[#4348B5]">
              {operators.length} Akun
            </span>
          </div>

          {portalUrl && (
            <div className="rounded-xl bg-slate-50 border border-slate-200 px-3 py-2 flex flex-wrap items-center justify-between gap-2 text-xs">
              <div className="flex items-center gap-2 min-w-0">
                <Globe className="w-3.5 h-3.5 text-emerald-600 shrink-0" />
                <span className="text-slate-500 shrink-0">Link Portal Client:</span>
                <span className="font-mono font-semibold text-indigo-700 truncate">{portalUrl}</span>
              </div>
              <button
                type="button"
                onClick={onCopyPortal}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-white hover:bg-slate-100 border border-slate-200 text-slate-700 text-[11px] font-semibold shrink-0"
              >
                {copiedPortal ? <Check className="w-3 h-3 text-emerald-600" /> : <Copy className="w-3 h-3" />}
                <span>{copiedPortal ? 'Tersalin!' : 'Salin Link'}</span>
              </button>
            </div>
          )}

          <form onSubmit={handleCreateOp} autoComplete="off" className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5 text-xs items-end">
            <div>
              <label className="block text-[11px] text-slate-500 mb-1">Username</label>
              <input type="text" required autoComplete="off" name="new-operator-user" placeholder="mis. client_maju" value={newUsername} onChange={(e) => setNewUsername(e.target.value)} className="w-full px-3 py-2 rounded-xl bg-slate-50 border border-slate-200 focus:outline-none focus:ring-2 focus:ring-indigo-500 focus:bg-white" />
            </div>
            <div>
              <label className="block text-[11px] text-slate-500 mb-1">Password (min 6)</label>
              <input type="password" required autoComplete="new-password" name="new-operator-pass" placeholder="Min 6 karakter" value={newPassword} onChange={(e) => setNewPassword(e.target.value)} className="w-full px-3 py-2 rounded-xl bg-slate-50 border border-slate-200 focus:outline-none focus:ring-2 focus:ring-indigo-500 focus:bg-white" />
            </div>
            <div>
              <label className="block text-[11px] text-slate-500 mb-1">Nama Lengkap</label>
              <input type="text" autoComplete="off" name="new-operator-fullname" placeholder="mis. Admin PT Maju" value={newFullName} onChange={(e) => setNewFullName(e.target.value)} className="w-full px-3 py-2 rounded-xl bg-slate-50 border border-slate-200 focus:outline-none focus:ring-2 focus:ring-indigo-500 focus:bg-white" />
            </div>
            <div>
              <label className="block text-[11px] text-slate-500 mb-1">Khusus Perusahaan</label>
              <input type="text" required autoComplete="off" name="new-operator-company" placeholder="mis. PT_Maju (samakan dgn server)" value={newCompany} onChange={(e) => setNewCompany(e.target.value)} className="w-full px-3 py-2 rounded-xl bg-slate-50 border border-slate-200 focus:outline-none focus:ring-2 focus:ring-indigo-500 focus:bg-white" />
            </div>
            <div>
              <label className="block text-[11px] text-slate-500 mb-1">Hak Akses</label>
              <select value={newRole} onChange={(e) => setNewRole(e.target.value)} className="w-full px-2.5 py-2 rounded-xl bg-slate-50 border border-slate-200">
                <option value="viewer">Client (Hanya Lihat)</option>
                <option value="company_admin">Rekan (Operator)</option>
              </select>
            </div>
            <button type="submit" className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-xl bg-[#4F46E5] hover:bg-indigo-700 text-white font-semibold shrink-0">
              <UserPlus className="w-3.5 h-3.5" /> Tambah Akun
            </button>
          </form>

          <div className="flex-1 overflow-x-auto">
            <table className="w-full text-left border-collapse soc-table text-xs">
              <thead>
                <tr>
                  <th className="px-3 py-2">Akun</th>
                  <th className="px-3 py-2">Perusahaan</th>
                  <th className="px-3 py-2">Hak Akses</th>
                  <th className="px-3 py-2 text-right">Aksi</th>
                </tr>
              </thead>
              <tbody>
                {operators.map((op) => {
                  const badge = renderRoleBadge(op.role);
                  return (
                    <tr key={op.username}>
                      <td className="px-3 py-2.5">
                        <div className="font-mono font-bold text-slate-900">{op.username}</div>
                        <div className="text-[11px] text-slate-500">{op.full_name}</div>
                      </td>
                      <td className="px-3 py-2.5 font-mono text-[11px] text-slate-700">{op.company_scope === '*' ? 'Semua Perusahaan' : op.company_scope}</td>
                      <td className="px-3 py-2.5">
                        <span className={`inline-flex px-2 py-0.5 rounded-full text-[10px] font-bold border ${badge.cls}`}>{badge.label}</span>
                      </td>
                      <td className="px-3 py-2.5 text-right">
                        {op.username !== 'admin' && (
                          <button type="button" onClick={() => onDeleteOperator(op.username)} className="p-1.5 rounded-lg border border-rose-200 text-rose-600 hover:bg-rose-50" title="Hapus Akun">
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}

      <form onSubmit={handlePasswordSubmit} className="tb-card rounded-2xl p-5 space-y-3 text-xs">
        <div className="flex items-center gap-2">
          <KeyRound className="w-4 h-4 text-indigo-600" />
          <h3 className="text-sm font-bold text-slate-900">Keamanan Akun & Ganti Password</h3>
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
          <input type="password" required autoComplete="current-password" placeholder="Password saat ini" value={oldPw} onChange={(e) => setOldPw(e.target.value)} className="px-3 py-2 rounded-xl bg-slate-50 border border-slate-200 focus:outline-none focus:ring-2 focus:ring-indigo-500 focus:bg-white" />
          <input type="password" required autoComplete="new-password" placeholder="Password baru" value={nextPw} onChange={(e) => setNextPw(e.target.value)} className="px-3 py-2 rounded-xl bg-slate-50 border border-slate-200 focus:outline-none focus:ring-2 focus:ring-indigo-500 focus:bg-white" />
          <button type="submit" className="px-4 py-2 rounded-xl bg-slate-900 hover:bg-slate-800 text-white font-semibold">Perbarui Password</button>
        </div>
      </form>
    </div>
  );
}
