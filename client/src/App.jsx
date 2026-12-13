import React, { useCallback, useEffect, useState } from 'react';
import { ADMIN_TABS } from './types/monitoring';
import { useToast } from './shared/hooks/useToast';
import { useAuth } from './shared/hooks/useAuth';
import { useWebSocket } from './shared/hooks/useWebSocket';
import { usePwaInstall } from './shared/hooks/usePwaInstall';
import { ToastContainer } from './shared/components/ToastContainer';
import { LoginPage } from './features/public/LoginPage';
import { AdminHeader } from './features/admin/components/layout/AdminHeader';
import { AdminSidebar } from './features/admin/components/layout/AdminSidebar';
import { MobileBottomNav } from './features/admin/components/layout/MobileBottomNav';
import { LiveAttackBanner } from './features/admin/components/layout/LiveAttackBanner';
import { OverviewPage } from './features/admin/overview/OverviewPage';
import { FleetPage } from './features/admin/fleet/FleetPage';
import { DdosPage } from './features/admin/ddos/DdosPage';
import { MitigationPage } from './features/admin/mitigation/MitigationPage';
import { IncidentsPage } from './features/admin/incidents/IncidentsPage';
import { SettingsPage } from './features/admin/settings/SettingsPage';
import { ServerInspectModal } from './features/admin/fleet/ServerInspectModal';
import { AddServerModal } from './features/admin/fleet/AddServerModal';
import { useOverviewData } from './features/admin/hooks/useOverviewData';
import { useFleetData } from './features/admin/hooks/useFleetData';
import { useDdosData } from './features/admin/hooks/useDdosData';
import { useAdminOpsData } from './features/admin/hooks/useAdminOpsData';
import { useLiveAlerts } from './features/admin/hooks/useLiveAlerts';

function resolveTabFromPath() {
  const path = typeof window !== 'undefined' ? window.location.pathname : '';
  const found = ADMIN_TABS.find((t) => path.startsWith(t.path));
  return found ? found.id : 'overview';
}

export default function App() {
  const { toasts, showToast, removeToast } = useToast();
  const auth = useAuth(showToast);
  const pwa = usePwaInstall(showToast);
  const [activeTab, setActiveTab] = useState(resolveTabFromPath);

  const overviewData = useOverviewData(auth.isAuthenticated, showToast);
  const fleetData = useFleetData(auth.isAuthenticated, showToast, auth.logout);
  const ddosData = useDdosData(auth.isAuthenticated, showToast, auth.logout);
  const opsData = useAdminOpsData(auth.isAuthenticated, auth.user, showToast, auth.logout);
  const liveAlerts = useLiveAlerts(ddosData.stats?.latest_incident);

  const handleWsMessage = useCallback((msg) => {
    if (!msg || !msg.type) return;
    liveAlerts.pushWsAlert(msg);
    if (msg.type === 'ddos_incident_alert') {
      showToast('Mitigasi DDoS Aktif', msg.data?.ai_summary || msg.data?.attack_type || 'Serangan ditangani otomatis', 'warning');
      ddosData.fetchIntel();
      ddosData.fetchAttackers();
      fleetData.fetchServers();
      opsData.fetchIncidents();
    } else if (msg.type === 'ddos_attack_detected') {
      showToast('Peringatan Serangan', msg.data?.attack_type || 'Anomali terdeteksi', 'danger');
      ddosData.fetchIntel();
      fleetData.fetchServers();
      opsData.fetchIncidents();
    } else if (msg.type === 'ddos_status_reset') {
      showToast('Sistem Pulih Normal', 'Status pertahanan kembali ke Level 0.', 'success');
      ddosData.fetchIntel();
      fleetData.fetchServers();
      opsData.fetchIncidents();
    } else if (msg.type === 'server_status') {
      fleetData.fetchServers();
      opsData.fetchIncidents();
    } else if (msg.type === 'metrics_update') {
      fleetData.fetchServers();
    } else if (msg.type === 'service_watchdog_event') {
      const ok = msg.data?.event === 'SERVICE_AUTO_RESTARTED' || msg.data?.event === 'SERVICE_RECOVERED';
      showToast('Service Watchdog', msg.data?.details || 'Pembaruan status layanan', ok ? 'success' : 'danger');
      fleetData.fetchServers();
      opsData.fetchIncidents();
    }
  }, [ddosData, fleetData, liveAlerts, opsData, showToast]);

  const { connected, wsLabel } = useWebSocket(auth.isAuthenticated, handleWsMessage);

  useEffect(() => {
    const onPopState = () => setActiveTab(resolveTabFromPath());
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  const isReadOnly = auth.user?.role === 'viewer';
  const resolvedTab = (isReadOnly && (activeTab === 'mitigation' || activeTab === 'settings')) ? 'overview' : activeTab;

  const handleSelectTab = (tabId) => {
    if (isReadOnly && (tabId === 'mitigation' || tabId === 'settings')) return;
    setActiveTab(tabId);
    if (tabId === 'incidents') opsData.fetchIncidents();
    const tabMeta = ADMIN_TABS.find((t) => t.id === tabId);
    if (tabMeta && window.location.pathname !== tabMeta.path) {
      window.history.pushState(null, '', tabMeta.path);
    }
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  if (auth.checking) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-[#F4F6FA] text-sm font-semibold text-slate-500">
        Memuat ServerPulse Cyber-SOC...
      </div>
    );
  }

  if (!auth.isAuthenticated) {
    return (
      <>
        <LoginPage onLogin={auth.login} error={auth.loginError} loading={auth.loggingIn} />
        <ToastContainer toasts={toasts} onDismiss={removeToast} />
      </>
    );
  }

  const attackCount = fleetData.servers.filter((s) => s.is_under_attack).length;

  return (
    <div id="app-dashboard" className="min-h-[100dvh] w-full max-w-full overflow-x-clip flex flex-col md:flex-row bg-[#F4F6FA]">
      <AdminSidebar
        user={auth.user}
        activeTab={resolvedTab}
        onSelectTab={handleSelectTab}
        attackCount={attackCount}
        isReadOnly={isReadOnly}
        wsConnected={connected}
        wsLabel={wsLabel}
        onUpdateProfile={auth.updateProfile}
        onLogout={auth.logout}
      />

      <div className="flex-1 min-w-0 flex flex-col">
        <AdminHeader
          user={auth.user}
          activeTab={resolvedTab}
          wsConnected={connected}
          wsLabel={wsLabel}
          syncing={overviewData.syncing}
          onSyncNow={overviewData.syncNow}
          onLogout={auth.logout}
          isReadOnly={isReadOnly}
          pwa={pwa}
          liveAlerts={liveAlerts}
          onOpenIntel={() => handleSelectTab('ddos')}
        />

        <main className="flex-1 w-full max-w-full min-w-0 px-3 sm:px-6 lg:px-8 pt-4 pb-24 md:py-6">
          <LiveAttackBanner
            alert={liveAlerts.activeBanner}
            onOpenIntel={() => handleSelectTab('ddos')}
            onDismiss={liveAlerts.dismissBanner}
          />
          {resolvedTab === 'overview' && (
            <OverviewPage overviewData={overviewData} fleetData={fleetData} onNavigateTab={handleSelectTab} isReadOnly={isReadOnly} />
          )}
          {resolvedTab === 'fleet' && <FleetPage fleetData={fleetData} isReadOnly={isReadOnly} />}
          {resolvedTab === 'ddos' && <DdosPage ddosData={ddosData} servers={fleetData.servers} isReadOnly={isReadOnly} />}
          {resolvedTab === 'mitigation' && !isReadOnly && <MitigationPage servers={fleetData.servers} ddosData={ddosData} />}
          {resolvedTab === 'incidents' && (
            <IncidentsPage
              incidents={opsData.incidents}
              evalSummary={opsData.evalSummary}
              onRefresh={opsData.fetchIncidents}
            />
          )}
          {resolvedTab === 'settings' && !isReadOnly && (
            <SettingsPage user={auth.user} opsData={opsData} onChangePassword={auth.changePassword} pwa={pwa} />
          )}
        </main>
      </div>

      <MobileBottomNav
        activeTab={resolvedTab}
        onSelectTab={handleSelectTab}
        attackCount={attackCount}
        isReadOnly={isReadOnly}
        pwa={pwa}
      />

      <ServerInspectModal
        open={fleetData.inspectOpen}
        onClose={() => fleetData.setInspectOpen(false)}
        loading={fleetData.inspectLoading}
        data={fleetData.inspectData}
        onRefresh={fleetData.inspectServer}
        onSavePolicy={fleetData.saveServerPolicy}
        onMitigateL3={(id) => ddosData.triggerMitigation(3, id)}
        onRecoveryL0={(id) => ddosData.triggerRecovery(id)}
        isReadOnly={isReadOnly}
      />

      {!isReadOnly && (
        <AddServerModal
          open={fleetData.addModalOpen}
          onClose={() => fleetData.setAddModalOpen(false)}
          provisioning={fleetData.provisioningResult}
          onCreateServer={fleetData.createServer}
          companySummary={fleetData.companySummary}
        />
      )}

      <ToastContainer toasts={toasts} onDismiss={removeToast} />
    </div>
  );
}
