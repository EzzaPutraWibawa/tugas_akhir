import React, { useState } from 'react';
import { Users, Trash2, KeyRound, UserPlus } from 'lucide-react';

export function OperatorManagerCard({
  user,
  operators,
  onCreateOperator,
  onDeleteOperator,
  onChangePassword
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
    const ok = await onChangePassword(oldPw, nextPw);
    if (ok) {
      setOldPw('');
      setNextPw('');
    }
  };

  return (
    <div className="space-y-5">
      {isSuperadmin && (
        <div className="tb-card rounded-2xl p-5 space-y-4">
          <div className="flex items-center gap-2">
            <Users className="w-4 h-4 text-indigo-600" />
            <h3 className="text-sm font-bold text-slate-900">Multi-Company IT Operator Accounts (RBAC)</h3>
          </div>

          <form onSubmit={handleCreateOp} autoComplete="off" className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-6 gap-2.5 text-xs items-center">
            <input type="text" required autoComplete="off" name="new-operator-user" placeholder="Username baru" value={newUsername} onChange={(e) => setNewUsername(e.target.value)} className="w-full min-w-0 px-3 py-2 rounded-xl bg-slate-50 border border-slate-200 focus:outline-none focus:ring-2 focus:ring-indigo-500 focus:bg-white" />
            <input type="password" required autoComplete="new-password" name="new-operator-pass" placeholder="Password (min 6)" value={newPassword} onChange={(e) => setNewPassword(e.target.value)} className="w-full min-w-0 px-3 py-2 rounded-xl bg-slate-50 border border-slate-200 focus:outline-none focus:ring-2 focus:ring-indigo-500 focus:bg-white" />
            <input type="text" autoComplete="off" name="new-operator-fullname" placeholder="Nama lengkap" value={newFullName} onChange={(e) => setNewFullName(e.target.value)} className="w-full min-w-0 px-3 py-2 rounded-xl bg-slate-50 border border-slate-200 focus:outline-none focus:ring-2 focus:ring-indigo-500 focus:bg-white" />
            <input type="text" required autoComplete="off" name="new-operator-company" placeholder="Company scope" value={newCompany} onChange={(e) => setNewCompany(e.target.value)} className="w-full min-w-0 px-3 py-2 rounded-xl bg-slate-50 border border-slate-200 focus:outline-none focus:ring-2 focus:ring-indigo-500 focus:bg-white" />
            <select value={newRole} onChange={(e) => setNewRole(e.target.value)} className="w-full min-w-0 px-2.5 py-2 rounded-xl bg-slate-50 border border-slate-200">
              <option value="viewer">Client (Read-Only)</option>
              <option value="company_admin">Rekan (Operator)</option>
            </select>
            <button type="submit" className="sm:col-span-2 lg:col-span-1 w-full inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-xl bg-[#4F46E5] hover:bg-indigo-700 text-white font-semibold shrink-0">
              <UserPlus className="w-3.5 h-3.5" /> Tambah
            </button>
          </form>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse soc-table text-xs">
              <thead>
                <tr>
                  <th className="px-3 py-2">Username</th>
                  <th className="px-3 py-2">Nama</th>
                  <th className="px-3 py-2">Role & Scope</th>
                  <th className="px-3 py-2 text-right">Aksi</th>
                </tr>
              </thead>
              <tbody>
                {operators.map((op) => (
                  <tr key={op.username}>
                    <td className="px-3 py-2 font-mono font-bold">{op.username}</td>
                    <td className="px-3 py-2">{op.full_name}</td>
                    <td className="px-3 py-2 font-mono text-[11px]">{op.role} ({op.company_scope || '*'})</td>
                    <td className="px-3 py-2 text-right">
                      {op.username !== 'admin' && (
                        <button
                          type="button"
                          onClick={() => onDeleteOperator(op.username)}
                          className="p-1 rounded-lg border border-rose-200 text-rose-600 hover:bg-rose-50"
                          title="Hapus Operator"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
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
          <button type="submit" className="px-4 py-2 rounded-xl bg-slate-900 hover:bg-slate-800 text-white font-semibold">
            Perbarui Password
          </button>
        </div>
      </form>
    </div>
  );
}
