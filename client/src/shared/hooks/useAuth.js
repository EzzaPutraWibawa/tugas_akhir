import { useCallback, useEffect, useState } from 'react';
import {
  apiUrl,
  authFetch,
  clearStoredSession,
  getStoredToken,
  getStoredUser,
  setStoredSession
} from '../services/apiClient';

export function useAuth(showToast) {
  const [user, setUser] = useState(() => getStoredUser());
  const [checking, setChecking] = useState(true);
  const [loginError, setLoginError] = useState('');
  const [loggingIn, setLoggingIn] = useState(false);

  const logout = useCallback(async () => {
    try {
      await authFetch('/api/auth/logout', { method: 'POST' });
    } catch (_) {}
    clearStoredSession();
    setUser(null);
    if (window.location.pathname !== '/login') {
      window.history.replaceState(null, '', '/login');
    }
  }, []);

  const verifySession = useCallback(async () => {
    const token = getStoredToken();
    if (!token) {
      setUser(null);
      setChecking(false);
      return;
    }
    try {
      const res = await authFetch('/api/auth/me');
      if (res.ok) {
        const data = await res.json();
        setUser(data.user);
      } else {
        clearStoredSession();
        setUser(null);
      }
    } catch (_) {
      setUser(null);
    } finally {
      setChecking(false);
    }
  }, []);

  useEffect(() => {
    verifySession();
  }, [verifySession]);

  const login = useCallback(async (username, password) => {
    setLoginError('');
    setLoggingIn(true);
    try {
      const res = await fetch(apiUrl('/api/auth/login'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, password })
      });
      const data = await res.json();
      if (!res.ok) {
        setLoginError(data.error || 'Username atau password salah');
        return false;
      }
      setStoredSession(data.token, data.user);
      setUser(data.user);
      if (!window.location.pathname.startsWith('/admin')) {
        window.history.replaceState(null, '', '/admin/overview');
      }
      return true;
    } catch (_) {
      setLoginError('Gagal menghubungi ServerPulse Backend API.');
      return false;
    } finally {
      setLoggingIn(false);
    }
  }, []);

  const changePassword = useCallback(async (oldPassword, newPassword) => {
    try {
      const res = await authFetch('/api/auth/change-password', {
        method: 'POST',
        body: JSON.stringify({ old_password: oldPassword, new_password: newPassword })
      });
      const data = await res.json();
      if (!res.ok) {
        showToast?.('Gagal Memperbarui Password', data.error || 'Terjadi kesalahan', 'danger');
        return false;
      }
      showToast?.('Password Diperbarui', 'Password administrator berhasil disimpan.', 'success');
      return true;
    } catch (err) {
      showToast?.('Error', err.message, 'danger');
      return false;
    }
  }, [showToast]);

  const updateProfile = useCallback(async ({ full_name, avatar_url }) => {
    try {
      const res = await authFetch('/api/auth/profile', {
        method: 'POST',
        body: JSON.stringify({ full_name, avatar_url })
      });
      const data = await res.json();
      if (!res.ok) {
        showToast?.('Gagal Memperbarui Profil', data.error || 'Terjadi kesalahan', 'danger');
        return false;
      }
      setStoredSession(getStoredToken(), data.user);
      setUser(data.user);
      showToast?.('Profil Diperbarui', 'Foto profil akun berhasil disimpan.', 'success');
      return true;
    } catch (err) {
      showToast?.('Error', err.message, 'danger');
      return false;
    }
  }, [showToast]);

  return {
    user,
    checking,
    loginError,
    loggingIn,
    login,
    logout,
    changePassword,
    updateProfile,
    isAuthenticated: Boolean(user)
  };
}
