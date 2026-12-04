import { useCallback, useEffect, useMemo, useState } from 'react';
import { authFetch } from '../../../shared/services/apiClient';

export function useFleetData(enabled, showToast, onUnauthorized) {
  const [servers, setServers] = useState([]);
  const [companyFilter, setCompanyFilter] = useState('all');
  const [statusFilter, setStatusFilter] = useState('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [sweeping, setSweeping] = useState(false);

  const [inspectOpen, setInspectOpen] = useState(false);
  const [inspectData, setInspectData] = useState(null);
  const [inspectLoading, setInspectLoading] = useState(false);

  const [addModalOpen, setAddModalOpen] = useState(false);
  const [provisioningResult, setProvisioningResult] = useState(null);

  const fetchServers = useCallback(async () => {
    try {
      const res = await authFetch('/api/servers', {}, onUnauthorized);
      if (res.ok) {
        const list = await res.json();
        setServers(Array.isArray(list) ? list : []);
      }
    } catch (_) {}
  }, [onUnauthorized]);

  useEffect(() => {
    if (!enabled) return undefined;
    fetchServers();
    const timer = setInterval(fetchServers, 6000);
    return () => clearInterval(timer);
  }, [enabled, fetchServers]);

  const companySummary = useMemo(() => {
    const map = new Map();
    for (const s of servers) {
      const c = s.company_name || 'Internal Infrastructure';
      if (!map.has(c)) map.set(c, { name: c, total: 0, online: 0, attacked: 0 });
      const entry = map.get(c);
      entry.total += 1;
      if (s.status === 'online') entry.online += 1;
      if (s.is_under_attack) entry.attacked += 1;
    }
    return Array.from(map.values());
  }, [servers]);

  const filteredServers = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return servers.filter((s) => {
      if (companyFilter !== 'all' && (s.company_name || 'Internal Infrastructure') !== companyFilter) return false;
      if (statusFilter === 'online' && s.status !== 'online') return false;
      if (statusFilter === 'offline' && s.status !== 'offline') return false;
      if (statusFilter === 'attack' && !s.is_under_attack) return false;
      if (q) {
        const hay = `${s.name} ${s.id} ${s.company_name} ${s.public_ip} ${s.private_ip} ${s.target} ${s.tags}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [servers, companyFilter, statusFilter, searchQuery]);

  const runHealthSweep = useCallback(async () => {
    setSweeping(true);
    try {
      const res = await authFetch('/api/fleet/check-all', {
        method: 'POST',
        body: JSON.stringify({ company_name: companyFilter })
      }, onUnauthorized);
      if (res.ok) {
        const data = await res.json();
        if (Array.isArray(data.servers)) setServers(data.servers);
        showToast?.('Fleet Sweep Selesai', `Skor kesehatan armada: ${data.summary?.overall_health_score ?? 100}%`, 'success');
      }
    } catch (err) {
      showToast?.('Fleet Sweep Gagal', err.message, 'danger');
    } finally {
      setSweeping(false);
    }
  }, [companyFilter, onUnauthorized, showToast]);

  const bulkToggleMode = useCallback(async (mode) => {
    try {
      const res = await authFetch('/api/fleet/policy', {
        method: 'POST',
        body: JSON.stringify({ company_name: companyFilter, closed_loop_mode: mode })
      }, onUnauthorized);
      if (res.ok) {
        const data = await res.json();
        showToast?.('Policy Armada Diperbarui', `${data.updated_count} server diatur ke mode ${mode}.`, 'success');
        await fetchServers();
      }
    } catch (err) {
      showToast?.('Gagal Memperbarui Policy', err.message, 'danger');
    }
  }, [companyFilter, fetchServers, onUnauthorized, showToast]);

  const inspectServer = useCallback(async (serverId) => {
    setInspectOpen(true);
    setInspectLoading(true);
    try {
      const res = await authFetch(`/api/servers/${encodeURIComponent(serverId)}/check`, { method: 'POST' }, onUnauthorized);
      if (res.ok) setInspectData(await res.json());
      else showToast?.('Gagal Inspect Server', 'Tidak dapat memuat detail node.', 'danger');
    } catch (err) {
      showToast?.('Error Inspect', err.message, 'danger');
    } finally {
      setInspectLoading(false);
    }
  }, [onUnauthorized, showToast]);

  const saveServerPolicy = useCallback(async (serverId, payload) => {
    try {
      const res = await authFetch(`/api/servers/${encodeURIComponent(serverId)}/policy`, {
        method: 'PUT',
        body: JSON.stringify(payload)
      }, onUnauthorized);
      if (res.ok) {
        showToast?.('Policy Disimpan', 'Kebijakan Closed-Loop node berhasil diperbarui.', 'success');
        await Promise.all([fetchServers(), inspectServer(serverId)]);
      } else {
        const err = await res.json();
        showToast?.('Gagal Menyimpan Policy', err.error || 'Error', 'danger');
      }
    } catch (err) {
      showToast?.('Error', err.message, 'danger');
    }
  }, [fetchServers, inspectServer, onUnauthorized, showToast]);

  const createServer = useCallback(async (payload) => {
    try {
      const res = await authFetch('/api/servers', {
        method: 'POST',
        body: JSON.stringify(payload)
      }, onUnauthorized);
      const data = await res.json();
      if (!res.ok) {
        showToast?.('Gagal Menambah Server', data.error || 'Terjadi kesalahan', 'danger');
        return null;
      }
      if (data.id && data.type === 'agent') {
        const provRes = await authFetch(`/api/servers/${encodeURIComponent(data.id)}/provisioning`, {}, onUnauthorized);
        if (provRes.ok) setProvisioningResult(await provRes.json());
        else setProvisioningResult(data);
      } else {
        setAddModalOpen(false);
      }
      showToast?.('Server Ditambahkan', `${data.name} terdaftar di armada.`, 'success');
      await fetchServers();
      return data;
    } catch (err) {
      showToast?.('Error', err.message, 'danger');
      return null;
    }
  }, [fetchServers, onUnauthorized, showToast]);

  const openProvisioningForServer = useCallback(async (serverId) => {
    setProvisioningResult(null);
    setAddModalOpen(true);
    try {
      const res = await authFetch(`/api/servers/${encodeURIComponent(serverId)}/provisioning`, {}, onUnauthorized);
      if (res.ok) setProvisioningResult(await res.json());
    } catch (_) {}
  }, [onUnauthorized]);

  const deleteServer = useCallback(async (serverId, serverName) => {
    if (!window.confirm(`Hapus server "${serverName || serverId}" dari armada monitoring?`)) return;
    try {
      const res = await authFetch(`/api/servers/${encodeURIComponent(serverId)}`, { method: 'DELETE' }, onUnauthorized);
      if (res.ok) {
        showToast?.('Server Dihapus', `${serverName || serverId} dihapus dari armada.`, 'info');
        await fetchServers();
      }
    } catch (err) {
      showToast?.('Gagal Menghapus', err.message, 'danger');
    }
  }, [fetchServers, onUnauthorized, showToast]);

  return {
    servers,
    filteredServers,
    companySummary,
    companyFilter,
    setCompanyFilter,
    statusFilter,
    setStatusFilter,
    searchQuery,
    setSearchQuery,
    sweeping,
    runHealthSweep,
    bulkToggleMode,
    inspectOpen,
    setInspectOpen,
    inspectData,
    inspectLoading,
    inspectServer,
    saveServerPolicy,
    addModalOpen,
    setAddModalOpen,
    provisioningResult,
    setProvisioningResult,
    createServer,
    openProvisioningForServer,
    deleteServer,
    fetchServers
  };
}
