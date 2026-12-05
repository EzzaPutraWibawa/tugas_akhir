import React, { useMemo } from 'react';
import { ChartCanvas } from '../../../shared/components/ChartCanvas';
import { INDIGO_PIE_PALETTE } from '../../../types/monitoring';

export function OverviewBentoRight({ servers }) {
  const pieEntries = useMemo(() => {
    const onlineOk = servers.filter((s) => s.status === 'online' && !s.is_under_attack).length;
    const attacked = servers.filter((s) => s.is_under_attack).length;
    const degraded = servers.filter((s) => s.status === 'degraded').length;
    const offline = servers.filter((s) => s.status === 'offline').length;
    return [
      { label: 'Healthy Online', value: onlineOk, color: INDIGO_PIE_PALETTE[0] },
      { label: 'Under Attack / Guard', value: attacked, color: INDIGO_PIE_PALETTE[3] },
      { label: 'Degraded Signal', value: degraded, color: INDIGO_PIE_PALETTE[2] },
      { label: 'Offline / Unreachable', value: offline, color: INDIGO_PIE_PALETTE[5] }
    ];
  }, [servers]);

  const pieData = useMemo(() => ({
    labels: pieEntries.map((e) => e.label),
    datasets: [{
      data: pieEntries.map((e) => e.value),
      backgroundColor: pieEntries.map((e) => e.color),
      borderColor: '#FFFFFF',
      borderWidth: 2
    }]
  }), [pieEntries]);

  const pieOptions = useMemo(() => ({
    responsive: true,
    maintainAspectRatio: false,
    plugins: { legend: { display: false } }
  }), []);

  const topDeviceBars = useMemo(() => {
    const ranked = [...servers]
      .map((s) => ({
        id: s.id,
        name: s.name,
        cpu: Number(s.latest_metrics?.cpu_percent || 0),
        ram: Number(s.latest_metrics?.memory_percent || 0),
        score: Math.round(Number(s.latest_metrics?.cpu_percent || 0) * 0.65 + Number(s.latest_metrics?.memory_percent || 0) * 0.35)
      }))
      .sort((a, b) => b.score - a.score)
      .slice(0, 6);
    const maxScore = Math.max(100, ...ranked.map((r) => r.score));
    return ranked.map((r, idx) => ({
      ...r,
      widthPct: Math.max(4, Math.round((r.score / maxScore) * 100)),
      barColor: INDIGO_PIE_PALETTE[Math.min(idx, INDIGO_PIE_PALETTE.length - 1)]
    }));
  }, [servers]);

  return (
    <div className="space-y-5">
      <div className="tb-card rounded-2xl p-5">
        <h3 className="text-sm font-bold text-slate-900">Fleet Health Distribution</h3>
        <p className="text-xs text-slate-500 mt-0.5">Status node operasional secara real-time</p>

        <div className="mt-4 flex flex-col sm:flex-row lg:flex-col xl:flex-row items-center gap-4">
          <div className="w-36 h-36 shrink-0">
            <ChartCanvas type="pie" data={pieData} options={pieOptions} />
          </div>
          <div className="w-full flex-1 space-y-2 min-w-0">
            {pieEntries.map((entry) => (
              <div key={entry.label} className="flex items-center justify-between text-xs gap-2">
                <div className="flex items-center gap-2 min-w-0">
                  <span className="w-2.5 h-2.5 rounded-full shrink-0" style={{ backgroundColor: entry.color }} />
                  <span className="text-slate-600 truncate">{entry.label}</span>
                </div>
                <span className="font-bold text-slate-900 font-mono">{entry.value}</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      <div className="tb-card rounded-2xl p-5">
        <h3 className="text-sm font-bold text-slate-900">Resource Utilization by Node</h3>
        <p className="text-xs text-slate-500 mt-0.5">Peringkat beban CPU & RAM aktif di armada</p>

        <div className="mt-4 space-y-3">
          {topDeviceBars.length === 0 ? (
            <div className="text-xs text-slate-400 py-4 text-center">Belum ada node terdaftar</div>
          ) : (
            topDeviceBars.map((item) => (
              <div key={item.id} className="space-y-1 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-x-2 gap-y-0.5">
                  <span className="font-semibold text-slate-700 truncate">{item.name}</span>
                  <span className="font-mono font-bold text-slate-800 shrink-0">
                    CPU {item.cpu}% | RAM {item.ram}%
                  </span>
                </div>
                <div className="w-full bg-slate-100 rounded-full h-2.5 overflow-hidden">
                  <div
                    className="h-full rounded-full transition-all duration-300"
                    style={{ width: `${item.widthPct}%`, backgroundColor: item.barColor }}
                  />
                </div>
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
