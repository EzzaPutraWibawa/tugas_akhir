import { useCallback, useEffect, useState } from 'react';
import { apiUrl, authFetch } from '../../../shared/services/apiClient';

export function useDdosData(enabled, showToast, onUnauthorized) {
  const [stats, setStats] = useState(null);
  const [deviceStats, setDeviceStats] = useState({ total: 0, distribution: [] });
  const [hourlyStats, setHourlyStats] = useState([]);
  const [attackers, setAttackers] = useState([]);
  const [ansibleLogs, setAnsibleLogs] = useState([]);
  const [osFilter, setOsFilter] = useState('all');
  const [searchTerm, setSearchTerm] = useState('');
  const [serverFilter, setServerFilter] = useState('all');
  const [tailscaleInfo, setTailscaleInfo] = useState(null);
  const [termuxModalOpen, setTermuxModalOpen] = useState(false);

  const fetchAttackers = useCallback(async (overrideOs = osFilter, overrideSearch = searchTerm, overrideSrv = serverFilter) => {
    try {
      const params = new URLSearchParams({
        os: overrideOs || 'all',
        search: overrideSearch || '',
        server_id: overrideSrv || 'all',
        limit: '100'
      });
      const res = await authFetch(`/api/ddos/attackers?${params.toString()}`, {}, onUnauthorized);
      if (res.ok) setAttackers(await res.json());
    } catch (_) {}
  }, [osFilter, searchTerm, serverFilter, onUnauthorized]);

  const fetchIntel = useCallback(async () => {
    try {
      const [sRes, dRes, hRes, lRes] = await Promise.all([
        authFetch('/api/ddos/stats', {}, onUnauthorized),
        authFetch('/api/ddos/device-stats', {}, onUnauthorized),
        authFetch('/api/ddos/hourly-stats', {}, onUnauthorized),
        authFetch('/api/ddos/logs', {}, onUnauthorized)
      ]);
      if (sRes.ok) setStats(await sRes.json());
      if (dRes.ok) setDeviceStats(await dRes.json());
      if (hRes.ok) setHourlyStats(await hRes.json());
      if (lRes.ok) setAnsibleLogs(await lRes.json());
    } catch (_) {}
  }, [onUnauthorized]);

  const fetchTailscaleStatus = useCallback(async () => {
    try {
      const res = await authFetch('/api/tailscale/status', {}, onUnauthorized);
      if (res.ok) setTailscaleInfo(await res.json());
    } catch (_) {}
  }, [onUnauthorized]);

  useEffect(() => {
    if (!enabled) return undefined;
    fetchIntel();
    fetchAttackers();
    fetchTailscaleStatus();
    const timer = setInterval(() => {
      fetchIntel();
      fetchAttackers();
    }, 6000);
    return () => clearInterval(timer);
  }, [enabled, fetchIntel, fetchAttackers, fetchTailscaleStatus]);

  const toggleClosedLoopMode = useCallback(async () => {
    const current = stats?.closed_loop_mode === 'manual' ? 'manual' : 'auto';
    const nextMode = current === 'auto' ? 'manual' : 'auto';
    try {
      const res = await authFetch('/api/ddos/mode', {
        method: 'POST',
        body: JSON.stringify({ mode: nextMode })
      }, onUnauthorized);
      if (res.ok) {
        const data = await res.json();
        showToast?.('Mode Diubah', data.message || `Mode: ${nextMode.toUpperCase()}`, 'info');
        await fetchIntel();
      }
    } catch (err) {
      showToast?.('Error', err.message, 'danger');
    }
  }, [stats, fetchIntel, onUnauthorized, showToast]);

  const triggerMitigation = useCallback(async (level, serverId = 'local-host') => {
    try {
      showToast?.('Menjalankan Playbook', `Mengeksekusi mitigasi Level ${level}...`, 'info');
      const res = await authFetch('/api/ddos/mitigate', {
        method: 'POST',
        body: JSON.stringify({ level, server_id: serverId })
      }, onUnauthorized);
      const data = await res.json();
      if (res.ok) {
        showToast?.(`Mitigasi L${level} Aktif`, 'Aturan pertahanan berhasil diterapkan.', 'success');
        await fetchIntel();
      } else {
        showToast?.('Mitigasi Gagal', data.error || 'Gagal menjalankan playbook', 'danger');
      }
    } catch (err) {
      showToast?.('Error', err.message, 'danger');
    }
  }, [fetchIntel, onUnauthorized, showToast]);

  const triggerRecovery = useCallback(async (serverId = 'local-host') => {
    try {
      const res = await authFetch('/api/ddos/recovery', {
        method: 'POST',
        body: JSON.stringify({ server_id: serverId })
      }, onUnauthorized);
      const data = await res.json();
      if (res.ok) {
        showToast?.('Sistem Dipulihkan', data.message || 'Status pertahanan kembali Level 0 (NORMAL).', 'success');
        await fetchIntel();
      }
    } catch (err) {
      showToast?.('Error', err.message, 'danger');
    }
  }, [fetchIntel, onUnauthorized, showToast]);

  const exportForensic = useCallback((format = 'csv', dataset = 'attackers') => {
    const url = apiUrl(`/api/ddos/export?format=${encodeURIComponent(format)}&dataset=${encodeURIComponent(dataset)}`);
    window.open(url, '_blank');
  }, []);

  return {
    stats,
    deviceStats,
    hourlyStats,
    attackers,
    ansibleLogs,
    osFilter,
    setOsFilter,
    searchTerm,
    setSearchTerm,
    serverFilter,
    setServerFilter,
    tailscaleInfo,
    termuxModalOpen,
    setTermuxModalOpen,
    fetchIntel,
    fetchAttackers,
    fetchTailscaleStatus,
    toggleClosedLoopMode,
    triggerMitigation,
    triggerRecovery,
    exportForensic
  };
}
