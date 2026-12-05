import React, { useMemo, useState } from 'react';
import { Clock, Cpu, Network, Server, AlertTriangle } from 'lucide-react';
import { ChartCanvas } from '../../../shared/components/ChartCanvas';
import { TIME_RANGES } from '../../../types/monitoring';
import { buildTelemetryLineOptions } from '../../../utils/chartOptions';

export function OverviewTelemetryCard({
  hostInfo,
  telemetry,
  cpuSeries,
  netSeries,
  timeRange,
  onChangeTimeRange
}) {
  const [activeChart, setActiveChart] = useState('cpu');

  const chartOptions = useMemo(
    () => buildTelemetryLineOptions(activeChart === 'cpu' ? '%' : ' KB/s', activeChart === 'cpu' ? 100 : undefined),
    [activeChart]
  );

  const chartData = useMemo(() => {
    if (activeChart === 'net') {
      return {
        labels: netSeries.labels,
        datasets: [
          {
            label: 'Inbound RX (KB/s)',
            data: netSeries.inKbps,
            borderColor: '#5C6BC0',
            backgroundColor: 'rgba(92, 107, 192, 0.12)',
            borderWidth: 2,
            tension: 0.3,
            pointRadius: 2,
            fill: true
          },
          {
            label: 'Outbound TX (KB/s)',
            data: netSeries.outKbps,
            borderColor: '#334155',
            backgroundColor: 'rgba(51, 65, 85, 0.08)',
            borderWidth: 2,
            tension: 0.3,
            pointRadius: 2,
            fill: false
          }
        ]
      };
    }

    return {
      labels: cpuSeries.labels,
      datasets: [
        {
          label: 'Total / User CPU (%)',
          data: cpuSeries.user,
          borderColor: '#5C6BC0',
          backgroundColor: 'rgba(92, 107, 192, 0.12)',
          borderWidth: 2,
          tension: 0.3,
          pointRadius: 2,
          fill: true
        },
        {
          label: 'System Kernel CPU (%)',
          data: cpuSeries.system,
          borderColor: '#334155',
          backgroundColor: 'rgba(51, 65, 85, 0.08)',
          borderWidth: 2,
          tension: 0.3,
          pointRadius: 2,
          fill: false
        }
      ]
    };
  }, [activeChart, cpuSeries, netSeries]);

  const activeAlarms = telemetry?.active_alarms || [];

  return (
    <div className="tb-card rounded-2xl p-4 sm:p-5 flex flex-col gap-4 min-w-0 overflow-hidden">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 min-w-0">
        <div className="min-w-0">
          <h2 className="text-base font-bold text-slate-900">
            {activeChart === 'cpu' ? 'CPU Utilization Time-Series' : 'Network Throughput Time-Series'}
          </h2>
          <p className="text-xs text-slate-500 mt-0.5">
            Telemetri historis real-time dari node Netdata atau Remote Agent
          </p>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 w-full sm:w-auto min-w-0">
          <div className="inline-flex rounded-lg border border-[#E5E9F2] bg-slate-50 p-0.5">
            <button
              type="button"
              onClick={() => setActiveChart('cpu')}
              className={`inline-flex items-center gap-1 px-2.5 py-1 rounded-md text-xs font-semibold transition ${
                activeChart === 'cpu' ? 'bg-white text-[#4348B5] shadow-xs' : 'text-slate-600'
              }`}
            >
              <Cpu className="w-3.5 h-3.5" /> CPU
            </button>
            <button
              type="button"
              onClick={() => setActiveChart('net')}
              className={`inline-flex items-center gap-1 px-2.5 py-1 rounded-md text-xs font-semibold transition ${
                activeChart === 'net' ? 'bg-white text-[#4348B5] shadow-xs' : 'text-slate-600'
              }`}
            >
              <Network className="w-3.5 h-3.5" /> Network
            </button>
          </div>

          <div className="inline-flex items-center gap-1 rounded-lg border border-[#E5E9F2] bg-white px-2 py-1">
            <Clock className="w-3.5 h-3.5 text-slate-400 mr-1" />
            {TIME_RANGES.map((tr) => (
              <button
                key={tr.seconds}
                type="button"
                onClick={() => onChangeTimeRange(tr.seconds)}
                className={`px-2 py-0.5 rounded text-xs font-semibold transition ${
                  timeRange === tr.seconds
                    ? 'bg-[#ECEFFE] text-[#4348B5]'
                    : 'text-slate-500 hover:text-slate-800'
                }`}
              >
                {tr.label}
              </button>
            ))}
          </div>
        </div>
      </div>

      <div className="h-56 sm:h-64 w-full min-w-0 overflow-hidden">
        <ChartCanvas type="line" data={chartData} options={chartOptions} />
      </div>

      <div className="pt-3 border-t border-slate-100 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-500 min-w-0">
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 min-w-0">
          <span className="inline-flex items-center gap-1.5 font-medium text-slate-700 min-w-0">
            <Server className="w-3.5 h-3.5 text-indigo-500 shrink-0" />
            <span className="truncate">{hostInfo?.os_name || 'Unavailable'} ({hostInfo?.cores_total || 0} Cores)</span>
          </span>
          <span className="break-all sm:break-normal text-[11px] sm:text-xs">Kernel: {hostInfo?.kernel || '-'}</span>
        </div>

        <div className="inline-flex items-center gap-1.5">
          <AlertTriangle className={`w-3.5 h-3.5 ${activeAlarms.length > 0 ? 'text-rose-500' : 'text-emerald-500'}`} />
          <span className={activeAlarms.length > 0 ? 'font-semibold text-rose-600' : 'text-slate-500'}>
            {activeAlarms.length > 0 ? `${activeAlarms.length} Alarm Aktif (${activeAlarms[0].name})` : 'Tidak ada alarm aktif'}
          </span>
        </div>
      </div>
    </div>
  );
}
