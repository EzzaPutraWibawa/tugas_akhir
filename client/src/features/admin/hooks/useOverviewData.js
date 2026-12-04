import { useCallback, useEffect, useRef, useState } from 'react';
import { authFetch } from '../../../shared/services/apiClient';

export function useOverviewData(enabled, showToast) {
  const [selectedNodeId, setSelectedNodeIdState] = useState('all');
  const [timeRange, setTimeRange] = useState(-900);
  const [hostInfo, setHostInfo] = useState(null);
  const [telemetry, setTelemetry] = useState(null);
  const [cpuSeries, setCpuSeries] = useState({ labels: [], user: [], system: [], softirq: [] });
  const [netSeries, setNetSeries] = useState({ labels: [], inKbps: [], outKbps: [] });
  const [syncing, setSyncing] = useState(false);
  const liveSeqRef = useRef(0);
  const histSeqRef = useRef(0);
  const transientDropRef = useRef(0);

  const setSelectedNodeId = useCallback((nextId) => {
    liveSeqRef.current += 1;
    histSeqRef.current += 1;
    transientDropRef.current = 0;
    setHostInfo(null);
    setTelemetry(null);
    setSelectedNodeIdState(nextId);
  }, []);

  const fetchLive = useCallback(async (nodeId = selectedNodeId) => {
    const seq = ++liveSeqRef.current;
    try {
      const q = nodeId && nodeId !== 'all' ? `?server_id=${encodeURIComponent(nodeId)}` : '';
      const res = await authFetch(`/api/netdata/live${q}`);
      if (!res.ok || seq !== liveSeqRef.current) return;
      const data = await res.json();
      if (!data.success || seq !== liveSeqRef.current) return;
      setHostInfo(data.host_info);
      const incoming = data.telemetry;
      const incomingHasRam = Number(incoming?.ram?.total_gb || 0) > 0;
      setTelemetry((prev) => {
        const prevHasRam = Number(prev?.ram?.total_gb || 0) > 0;
        if (incoming?.online && incomingHasRam) {
          transientDropRef.current = 0;
          return incoming;
        }
        if (prevHasRam && transientDropRef.current < 2) {
          transientDropRef.current += 1;
          return prev;
        }
        transientDropRef.current = 0;
        return incoming;
      });
    } catch (_) {}
  }, [selectedNodeId]);

  const fetchHistory = useCallback(async (afterSeconds = timeRange, nodeId = selectedNodeId) => {
    const seq = ++histSeqRef.current;
    try {
      const qNode = nodeId && nodeId !== 'all' ? `&server_id=${encodeURIComponent(nodeId)}` : '';
      const [cpuRes, netRes] = await Promise.all([
        authFetch(`/api/netdata/history?chart=system.cpu&after=${afterSeconds}&points=45${qNode}`),
        authFetch(`/api/netdata/history?chart=system.net&after=${afterSeconds}&points=45${qNode}`)
      ]);
      if (seq !== histSeqRef.current) return;
      if (cpuRes.ok) {
        const cpu = await cpuRes.json();
        if (seq !== histSeqRef.current) return;
        setCpuSeries({
          labels: cpu.labels || [],
          user: cpu.series?.user || [],
          system: cpu.series?.system || [],
          softirq: cpu.series?.softirq || []
        });
      }
      if (netRes.ok) {
        const net = await netRes.json();
        if (seq !== histSeqRef.current) return;
        setNetSeries({
          labels: net.labels || [],
          inKbps: (net.series?.InOctets || net.series?.received || []).map((v) => Math.abs(v)),
          outKbps: (net.series?.OutOctets || net.series?.sent || []).map((v) => Math.abs(v))
        });
      }
    } catch (_) {}
  }, [timeRange, selectedNodeId]);

  const syncNow = useCallback(async () => {
    setSyncing(true);
    await Promise.all([fetchLive(selectedNodeId), fetchHistory(timeRange, selectedNodeId)]);
    setSyncing(false);
    showToast?.('Telemetri Disinkronkan', 'Data metrik real-time telah diperbarui.', 'success');
  }, [fetchLive, fetchHistory, selectedNodeId, timeRange, showToast]);

  useEffect(() => {
    if (!enabled) return undefined;
    fetchLive(selectedNodeId);
    fetchHistory(timeRange, selectedNodeId);
    const liveTimer = setInterval(() => fetchLive(selectedNodeId), 3000);
    const histTimer = setInterval(() => fetchHistory(timeRange, selectedNodeId), 15000);
    return () => {
      clearInterval(liveTimer);
      clearInterval(histTimer);
    };
  }, [enabled, selectedNodeId, timeRange, fetchLive, fetchHistory]);

  return {
    selectedNodeId,
    setSelectedNodeId,
    timeRange,
    setTimeRange,
    hostInfo,
    telemetry,
    cpuSeries,
    netSeries,
    syncing,
    syncNow,
    refreshOverview: () => Promise.all([fetchLive(selectedNodeId), fetchHistory(timeRange, selectedNodeId)])
  };
}
