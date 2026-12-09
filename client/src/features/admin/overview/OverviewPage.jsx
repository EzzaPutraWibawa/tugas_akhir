import React from 'react';
import { OverviewBreadcrumb } from './OverviewBreadcrumb';
import { OverviewKpiCards } from './OverviewKpiCards';
import { OverviewTelemetryCard } from './OverviewTelemetryCard';
import { OverviewBentoRight } from './OverviewBentoRight';
import { FleetDeviceGrid } from './FleetDeviceGrid';

export function OverviewPage({
  overviewData,
  fleetData,
  onNavigateTab,
  isReadOnly = false
}) {
  const {
    selectedNodeId,
    setSelectedNodeId,
    timeRange,
    setTimeRange,
    hostInfo,
    telemetry,
    cpuSeries,
    netSeries
  } = overviewData;

  const {
    servers,
    inspectServer,
    openProvisioningForServer,
    deleteServer,
    setAddModalOpen,
    setProvisioningResult
  } = fleetData;

  return (
    <section id="tab-overview" className="space-y-5">
      <OverviewBreadcrumb
        servers={servers}
        selectedNodeId={selectedNodeId}
        onSelectNode={setSelectedNodeId}
        onOpenFleet={() => onNavigateTab('fleet')}
        onOpenAddServer={() => {
          setProvisioningResult(null);
          setAddModalOpen(true);
        }}
        hostInfo={hostInfo}
        isReadOnly={isReadOnly}
      />

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start min-w-0">
        <div className="lg:col-span-8 min-w-0 space-y-5">
          <OverviewKpiCards telemetry={telemetry} servers={servers} />
          <OverviewTelemetryCard
            hostInfo={hostInfo}
            telemetry={telemetry}
            cpuSeries={cpuSeries}
            netSeries={netSeries}
            timeRange={timeRange}
            onChangeTimeRange={setTimeRange}
          />
        </div>

        <div className="lg:col-span-4 min-w-0">
          <OverviewBentoRight servers={servers} />
        </div>
      </div>

      <FleetDeviceGrid
        servers={servers}
        onInspect={inspectServer}
        onSetupAgent={openProvisioningForServer}
        onDelete={deleteServer}
        isReadOnly={isReadOnly}
      />
    </section>
  );
}
