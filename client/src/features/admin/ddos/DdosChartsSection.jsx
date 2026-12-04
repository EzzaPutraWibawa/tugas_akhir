import React, { useMemo } from 'react';
import { BarChart3, PieChart } from 'lucide-react';
import { ChartCanvas } from '../../../shared/components/ChartCanvas';
import { INDIGO_PIE_PALETTE } from '../../../types/monitoring';
import { buildBarOptions, buildDoughnutOptions } from '../../../utils/chartOptions';

export function DdosChartsSection({ deviceStats, hourlyStats, onFilterOs }) {
  const distribution = deviceStats?.distribution || [];
  const totalAttackers = deviceStats?.total || 0;

  const osChartData = useMemo(() => ({
    labels: distribution.map((d) => d.os),
    datasets: [{
      data: distribution.map((d) => d.count),
      backgroundColor: distribution.map((_, idx) => INDIGO_PIE_PALETTE[idx % INDIGO_PIE_PALETTE.length]),
      borderColor: '#FFFFFF',
      borderWidth: 2
    }]
  }), [distribution]);

  const hourlyChartData = useMemo(() => ({
    labels: (hourlyStats || []).map((h) => h.hour),
    datasets: [{
      label: 'Serangan per Jam',
      data: (hourlyStats || []).map((h) => h.hits),
      backgroundColor: '#5C6BC0',
      borderRadius: 4
    }]
  }), [hourlyStats]);

  const osOptions = useMemo(() => buildDoughnutOptions(), []);
  const barOptions = useMemo(() => buildBarOptions(), []);

  return (
    <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
      <div className="lg:col-span-5 tb-card rounded-2xl p-4 sm:p-5 flex flex-col gap-4 min-w-0 overflow-hidden">
        <div className="flex items-start justify-between gap-2">
          <div>
            <h3 className="text-sm font-bold text-slate-900">Distribusi Perangkat & OS Penyerang</h3>
            <p className="text-xs text-slate-500 mt-0.5">Klik kategori OS untuk menyaring tabel forensik</p>
          </div>
          <PieChart className="w-4 h-4 text-indigo-600 shrink-0 mt-0.5" />
        </div>

        <div className="h-52">
          <ChartCanvas
            type="doughnut"
            data={osChartData}
            options={osOptions}
            emptyMessage="Belum ada profil OS penyerang tercatat."
          />
        </div>

        <div className="flex flex-wrap gap-1.5 pt-2 border-t border-slate-100">
          <span className="text-[11px] font-mono text-slate-500 mr-1 self-center">
            Total Sampel ({totalAttackers}):
          </span>
          {distribution.map((item) => (
            <button
              key={item.os}
              type="button"
              onClick={() => onFilterOs(item.os === 'Bots & Scripts' ? 'Bot' : item.os)}
              className="px-2.5 py-1 rounded-lg bg-slate-50 border border-slate-200 hover:bg-[#ECEFFE] hover:border-indigo-200 text-[11px] font-semibold text-slate-700 transition"
            >
              {item.os}: {item.count} ({item.percentage}%)
            </button>
          ))}
        </div>
      </div>

      <div className="lg:col-span-7 tb-card rounded-2xl p-4 sm:p-5 flex flex-col gap-4 min-w-0 overflow-hidden">
        <div className="flex items-start justify-between gap-2">
          <div>
            <h3 className="text-sm font-bold text-slate-900">Distribusi Serangan 24 Jam (WIB)</h3>
            <p className="text-xs text-slate-500 mt-0.5">Frekuensi aktivitas penyerang berdasarkan jam serangan harian</p>
          </div>
          <BarChart3 className="w-4 h-4 text-indigo-600 shrink-0 mt-0.5" />
        </div>
        <div className="h-64">
          <ChartCanvas
            type="bar"
            data={hourlyChartData}
            options={barOptions}
            emptyMessage="Belum ada histori distribusi per jam."
          />
        </div>
      </div>
    </div>
  );
}
