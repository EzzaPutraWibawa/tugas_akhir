import { useCallback, useEffect, useRef, useState } from 'react';

const HYDRATE_WINDOW_MS = 5 * 60 * 1000;
const MAX_ALERT_HISTORY = 15;

export function useLiveAlerts(latestIncident) {
  const [alerts, setAlerts] = useState([]);
  const [activeBanner, setActiveBanner] = useState(null);
  const [unreadCount, setUnreadCount] = useState(0);
  const [bellOpen, setBellOpen] = useState(false);

  const seenIdsRef = useRef(new Set());
  const dismissedIdsRef = useRef(new Set());

  const addAlertItem = useCallback((item, showBanner = true, markUnread = true) => {
    const key = String(item.incidentId || item.id);
    setAlerts((prev) => {
      const filtered = prev.filter((a) => String(a.incidentId || a.id) !== key);
      return [item, ...filtered].slice(0, MAX_ALERT_HISTORY);
    });
    if (showBanner && !dismissedIdsRef.current.has(key)) {
      setActiveBanner(item);
    }
    if (markUnread) {
      setUnreadCount((c) => Math.min(99, c + 1));
    }
  }, []);

  useEffect(() => {
    if (!latestIncident || !latestIncident.incident_id) return;
    if (latestIncident.status === 'NORMAL' || latestIncident.recovered_at) return;

    const ts = Number(latestIncident.detected_at || latestIncident.created_at || 0);
    if (!ts || Date.now() - ts > HYDRATE_WINDOW_MS) return;

    const id = String(latestIncident.incident_id);
    if (seenIdsRef.current.has(id)) return;
    seenIdsRef.current.add(id);

    addAlertItem({
      id,
      incidentId: id,
      title: `Insiden Terbaru: ${latestIncident.attack_type || 'Anomali Serangan'}`,
      vector: latestIncident.attack_type || 'Anomali Lalu Lintas',
      target: latestIncident.server_id || 'local-host',
      status: latestIncident.status || 'SELF_HEALED',
      level: Number(latestIncident.mitigation_level || 3),
      severity: Number(latestIncident.mitigation_level || 3) >= 3 ? 'danger' : 'warning',
      summary: latestIncident.ai_summary || `Mitigasi Level ${latestIncident.mitigation_level || 3} aktif pada ${latestIncident.server_id || 'local-host'}.`,
      timestamp: ts
    }, true, true);
  }, [latestIncident, addAlertItem]);

  const pushWsAlert = useCallback((msg) => {
    if (!msg || !msg.type) return;
    const d = msg.data || {};
    const now = Number(d.timestamp || Date.now());

    if (msg.type === 'ddos_incident_alert' || msg.type === 'ddos_attack_detected') {
      const isLiveRepeat = Boolean(d.repeat_hit);
      const id = isLiveRepeat ? `${d.incident_id || 'ATK'}-${now}` : String(d.incident_id || `WS-${now}`);
      seenIdsRef.current.add(String(d.incident_id || id));
      if (d.incident_id) dismissedIdsRef.current.delete(String(d.incident_id));

      const lvl = Number(d.mitigation_level || 3);
      addAlertItem({
        id,
        incidentId: String(d.incident_id || id),
        title: msg.type === 'ddos_attack_detected' ? 'Peringatan Serangan DDoS Terdeteksi' : `Pertahanan Aktif (Level ${lvl})`,
        vector: d.attack_type || 'Serangan L7 / DDoS',
        target: d.server_name || d.server_id || 'Azure VPS Hub',
        status: d.status || 'SELF_HEALED',
        level: lvl,
        severity: msg.type === 'ddos_attack_detected' || lvl >= 3 ? 'danger' : 'warning',
        summary: d.ai_summary || `${d.attack_type || 'Serangan'} ditangani otomatis (${d.attackers_count || 1} sumber IP).`,
        timestamp: now
      }, true, true);
    } else if (msg.type === 'service_watchdog_event') {
      const isOk = d.event === 'SERVICE_AUTO_RESTARTED' || d.event === 'SERVICE_RECOVERED';
      addAlertItem({
        id: `WD-${now}`,
        incidentId: `WD-${d.server_id || 'node'}-${d.service || 'svc'}-${now}`,
        title: `Service Watchdog: ${d.service || 'Layanan'}`,
        vector: d.event || 'WATCHDOG',
        target: d.server_name || d.server_id || 'Remote Agent',
        status: d.event || 'INFO',
        level: isOk ? 0 : 2,
        severity: isOk ? 'success' : 'danger',
        summary: d.details || `Status layanan ${d.service || ''} diperbarui.`,
        timestamp: now
      }, !isOk || d.event === 'SERVICE_AUTO_RESTARTED', true);
    } else if (msg.type === 'ddos_status_reset') {
      setActiveBanner(null);
      addAlertItem({
        id: `REC-${now}`,
        incidentId: `REC-${now}`,
        title: 'Sistem Pulih Normal (Level 0)',
        vector: 'Recovery Loop Selesai',
        target: d.server_id || 'Azure VPS Hub',
        status: 'NORMAL',
        level: 0,
        severity: 'success',
        summary: 'Seluruh aturan mitigasi darurat telah dinormalisasi kembali ke Level 0.',
        timestamp: now
      }, false, false);
    }
  }, [addAlertItem]);

  const dismissBanner = useCallback(() => {
    setActiveBanner((curr) => {
      if (curr?.incidentId) dismissedIdsRef.current.add(String(curr.incidentId));
      return null;
    });
  }, []);

  const markAllRead = useCallback(() => {
    setUnreadCount(0);
  }, []);

  return {
    alerts,
    activeBanner,
    unreadCount,
    bellOpen,
    setBellOpen,
    pushWsAlert,
    dismissBanner,
    markAllRead
  };
}
