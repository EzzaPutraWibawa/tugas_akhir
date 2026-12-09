import React from 'react';
import { DdosOverviewSection } from './DdosOverviewSection';
import { DdosChartsSection } from './DdosChartsSection';
import { AttackersForensicTable } from './AttackersForensicTable';
import { TermuxTesterModal } from './TermuxTesterModal';

export function DdosPage({ ddosData, servers, isReadOnly = false }) {
  const {
    stats,
    deviceStats,
    hourlyStats,
    attackers,
    osFilter,
    setOsFilter,
    searchTerm,
    setSearchTerm,
    tailscaleInfo,
    termuxModalOpen,
    setTermuxModalOpen,
    fetchIntel,
    fetchAttackers,
    toggleClosedLoopMode,
    triggerRecovery,
    exportForensic
  } = ddosData;

  const handleOsSelect = (nextOs) => {
    setOsFilter(nextOs);
    fetchAttackers(nextOs, searchTerm);
  };

  const handleSearchChange = (term) => {
    setSearchTerm(term);
    fetchAttackers(osFilter, term);
  };

  return (
    <section id="tab-ddos" className="space-y-5">
      <DdosOverviewSection
        stats={stats}
        deviceStats={deviceStats}
        onToggleMode={toggleClosedLoopMode}
        onOpenTermuxModal={() => setTermuxModalOpen(true)}
        onRefresh={() => Promise.all([fetchIntel(), fetchAttackers()])}
        onResetL0={() => triggerRecovery('local-host')}
        isReadOnly={isReadOnly}
      />

      <DdosChartsSection
        deviceStats={deviceStats}
        hourlyStats={hourlyStats}
        onFilterOs={handleOsSelect}
      />

      <AttackersForensicTable
        attackers={attackers}
        osFilter={osFilter}
        onChangeOsFilter={handleOsSelect}
        searchTerm={searchTerm}
        onChangeSearch={handleSearchChange}
        onExport={exportForensic}
      />

      <TermuxTesterModal
        open={termuxModalOpen}
        onClose={() => setTermuxModalOpen(false)}
        tailscaleInfo={tailscaleInfo}
        servers={servers}
      />
    </section>
  );
}
