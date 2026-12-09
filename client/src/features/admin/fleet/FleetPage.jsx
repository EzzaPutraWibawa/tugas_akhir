import React from 'react';
import { FleetHeaderSection } from './FleetHeaderSection';
import { FleetDirectoryCard } from './FleetDirectoryCard';

export function FleetPage({ fleetData, isReadOnly = false }) {
  const {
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
    inspectServer,
    openProvisioningForServer,
    deleteServer,
    setAddModalOpen,
    setProvisioningResult
  } = fleetData;

  return (
    <section id="tab-fleet" className="space-y-5">
      <FleetHeaderSection
        servers={servers}
        companySummary={companySummary}
        companyFilter={companyFilter}
        onSelectCompany={setCompanyFilter}
        sweeping={sweeping}
        onRunSweep={runHealthSweep}
        onBulkMode={bulkToggleMode}
        onOpenAdd={() => {
          setProvisioningResult(null);
          setAddModalOpen(true);
        }}
        isReadOnly={isReadOnly}
      />

      <FleetDirectoryCard
        servers={filteredServers}
        statusFilter={statusFilter}
        onChangeStatus={setStatusFilter}
        searchQuery={searchQuery}
        onChangeSearch={setSearchQuery}
        onInspect={inspectServer}
        onSetup={openProvisioningForServer}
        onDelete={deleteServer}
        isReadOnly={isReadOnly}
      />
    </section>
  );
}
