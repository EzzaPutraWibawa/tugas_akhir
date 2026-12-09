import { useCallback, useEffect, useState } from 'react';
import { authFetch, safeReadJson } from '../../../shared/services/apiClient';

export function useAdminOpsData(enabled, user, showToast, onUnauthorized) {
  const [incidents, setIncidents] = useState([]);
  const [evalSummary, setEvalSummary] = useState(null);
  const [settings, setSettings] = useState({});
  const [operators, setOperators] = useState([]);
  const [savingSettings, setSavingSettings] = useState(false);
  const [detectingChat, setDetectingChat] = useState(false);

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
      const data = await safeReadJson(res);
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
      const data = await safeReadJson(res);
      if (data.telegram || data.discord) {
        showToast?.('Notifikasi Uji Terkirim', `Telegram: ${data.telegram ? 'OK' : '-'} | Discord: ${data.discord ? 'OK' : '-'}`, 'success');
      } else {
        showToast?.('Gagal Kirim Uji', (data.errors || []).join(', ') || 'Token/Webhook belum diisi', 'warning');
      }
    } catch (err) {
      showToast?.('Error', err.message, 'danger');
    }
  }, [onUnauthorized, showToast]);

  const detectTelegramChat = useCallback(async (botToken) => {
    setDetectingChat(true);
    try {
      const res = await authFetch('/api/alerts/telegram/detect-chat', {
        method: 'POST',
        body: JSON.stringify({ telegram_bot_token: botToken })
      }, onUnauthorized);
      const data = await safeReadJson(res);
      if (res.ok && data.chat_id) {
        showToast?.('Chat ID Ditemukan', `Terhubung ke ${data.label || 'Telegram'} (${data.chat_id}). Klik Simpan Pengaturan.`, 'success');
        return data.chat_id;
      }
      showToast?.('Chat ID Belum Ditemukan', data.error || 'Kirim /start ke bot Telegram di HP terlebih dahulu.', 'warning');
      return null;
    } catch (err) {
      showToast?.('Error Deteksi Telegram', err.message, 'danger');
      return null;
    } finally {
      setDetectingChat(false);
    }
  }, [onUnauthorized, showToast]);

  const createOperator = useCallback(async (payload) => {
    try {
      const res = await authFetch('/api/auth/users', {
        method: 'POST',
        body: JSON.stringify(payload)
      }, onUnauthorized);
      const data = await safeReadJson(res);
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

  const rotateEnrollmentKey = useCallback(async () => {
    try {
      const res = await authFetch('/api/settings/enrollment-key/rotate', { method: 'POST' }, onUnauthorized);
      const data = await safeReadJson(res);
      if (res.ok && data.enrollment_key) {
        setSettings((prev) => ({ ...prev, enrollment_key: data.enrollment_key }));
        showToast?.('Enrollment Key Diperbarui', 'Kunci registrasi client baru siap dipakai.', 'success');
      } else {
        showToast?.('Gagal Putar Key', data.error || 'Error', 'danger');
      }
    } catch (err) {
      showToast?.('Error', err.message, 'danger');
    }
  }, [onUnauthorized, showToast]);

  return {
    incidents,
    evalSummary,
    settings,
    operators,
    savingSettings,
    detectingChat,
    fetchIncidents,
    saveSettings,
    rotateEnrollmentKey,
    testAlerts,
    detectTelegramChat,
    createOperator,
    deleteOperator
  };
}
