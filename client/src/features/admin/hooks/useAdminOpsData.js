import { useCallback, useEffect, useState } from 'react';
import { authFetch } from '../../../shared/services/apiClient';

export function useAdminOpsData(enabled, user, showToast, onUnauthorized) {
  const [incidents, setIncidents] = useState([]);
  const [evalSummary, setEvalSummary] = useState(null);
  const [settings, setSettings] = useState({});
  const [operators, setOperators] = useState([]);
  const [savingSettings, setSavingSettings] = useState(false);

  const fetchIncidents = useCallback(async () => {
    try {
      const [incRes, evalRes] = await Promise.all([
        authFetch('/api/incidents?limit=60', {}, onUnauthorized),
        authFetch('/api/ddos/evaluation-summary', {}, onUnauthorized)
      ]);
      if (incRes.ok) setIncidents(await incRes.json());
      if (evalRes.ok) setEvalSummary(await evalRes.json());
    } catch (_) {}
  }, [onUnauthorized]);

  const fetchSettings = useCallback(async () => {
    try {
      const res = await authFetch('/api/settings', {}, onUnauthorized);
      if (res.ok) setSettings(await res.json());
    } catch (_) {}
  }, [onUnauthorized]);

  const fetchOperators = useCallback(async () => {
    if (user?.role !== 'superadmin' && user?.company_scope !== '*') return;
    try {
      const res = await authFetch('/api/auth/users', {}, onUnauthorized);
      if (res.ok) setOperators(await res.json());
    } catch (_) {}
  }, [user, onUnauthorized]);

  useEffect(() => {
    if (!enabled) return undefined;
    fetchIncidents();
    fetchSettings();
    fetchOperators();
    return undefined;
  }, [enabled, fetchIncidents, fetchSettings, fetchOperators]);

  const saveSettings = useCallback(async (payload) => {
    setSavingSettings(true);
    try {
      const res = await authFetch('/api/settings', {
        method: 'POST',
        body: JSON.stringify(payload)
      }, onUnauthorized);
      const data = await res.json();
      if (res.ok) {
        if (data.settings) setSettings(data.settings);
        showToast?.('Pengaturan Disimpan', 'Konfigurasi threshold dan notifikasi berhasil diperbarui.', 'success');
      } else {
        showToast?.('Gagal Menyimpan', data.error || 'Error', 'danger');
      }
    } catch (err) {
      showToast?.('Error', err.message, 'danger');
    } finally {
      setSavingSettings(false);
    }
  }, [onUnauthorized, showToast]);

  const testAlerts = useCallback(async (payload) => {
    try {
      const res = await authFetch('/api/alerts/test', {
        method: 'POST',
        body: JSON.stringify(payload)
      }, onUnauthorized);
      const data = await res.json();
      if (data.telegram || data.discord) {
        showToast?.('Notifikasi Uji Terkirim', `Telegram: ${data.telegram ? 'OK' : '-'} | Discord: ${data.discord ? 'OK' : '-'}`, 'success');
      } else {
        showToast?.('Gagal Kirim Uji', (data.errors || []).join(', ') || 'Token/Webhook belum diisi', 'warning');
      }
    } catch (err) {
      showToast?.('Error', err.message, 'danger');
    }
  }, [onUnauthorized, showToast]);

  const createOperator = useCallback(async (payload) => {
    try {
      const res = await authFetch('/api/auth/users', {
        method: 'POST',
        body: JSON.stringify(payload)
      }, onUnauthorized);
      const data = await res.json();
      if (res.ok) {
        showToast?.('Operator Ditambahkan', `Akun ${payload.username} siap digunakan.`, 'success');
        await fetchOperators();
        return true;
      }
      showToast?.('Gagal Tambah Operator', data.error || 'Error', 'danger');
      return false;
    } catch (err) {
      showToast?.('Error', err.message, 'danger');
      return false;
    }
  }, [fetchOperators, onUnauthorized, showToast]);

  const deleteOperator = useCallback(async (username) => {
    if (!window.confirm(`Hapus akun operator "${username}"?`)) return;
    try {
      const res = await authFetch(`/api/auth/users/${encodeURIComponent(username)}`, { method: 'DELETE' }, onUnauthorized);
      if (res.ok) {
        showToast?.('Operator Dihapus', `Akun ${username} dicabut.`, 'info');
        await fetchOperators();
      }
    } catch (err) {
      showToast?.('Error', err.message, 'danger');
    }
  }, [fetchOperators, onUnauthorized, showToast]);

  return {
    incidents,
    evalSummary,
    settings,
    operators,
    savingSettings,
    fetchIncidents,
    saveSettings,
    testAlerts,
    createOperator,
    deleteOperator
  };
}
