import React, { useEffect, useRef } from 'react';
import {
  Chart,
  LineController,
  LineElement,
  PointElement,
  BarController,
  BarElement,
  DoughnutController,
  PieController,
  ArcElement,
  CategoryScale,
  LinearScale,
  Filler,
  Tooltip,
  Legend
} from 'chart.js';

Chart.register(
  LineController,
  LineElement,
  PointElement,
  BarController,
  BarElement,
  DoughnutController,
  PieController,
  ArcElement,
  CategoryScale,
  LinearScale,
  Filler,
  Tooltip,
  Legend
);

export function ChartCanvas({
  type,
  data,
  options,
  className = 'w-full h-full',
  emptyMessage = ''
}) {
  const canvasRef = useRef(null);
  const chartRef = useRef(null);
  const hasLabels = Boolean(data?.labels && data.labels.length > 0);
  const hasDatasetValues = Boolean(
    data?.datasets?.some((ds) => Array.isArray(ds.data) && ds.data.some((v) => Number(v) !== 0))
  );
  const showEmptyOverlay = Boolean(emptyMessage) && (!hasLabels || !hasDatasetValues);

  useEffect(() => {
    const ctx = canvasRef.current?.getContext('2d');
    if (!ctx) return undefined;

    if (chartRef.current) {
      chartRef.current.destroy();
      chartRef.current = null;
    }

    chartRef.current = new Chart(ctx, {
      type,
      data: data || { labels: [], datasets: [] },
      options: options || {}
    });

    return () => {
      if (chartRef.current) {
        chartRef.current.destroy();
        chartRef.current = null;
      }
    };
  }, [type, options]);

  useEffect(() => {
    const chart = chartRef.current;
    if (!chart || !data) return;
    chart.data = data;
    chart.update('none');
  }, [data]);

  return (
    <div className={`relative min-w-0 max-w-full overflow-hidden ${className}`}>
      <canvas ref={canvasRef} style={{ maxWidth: '100%' }} />
      {showEmptyOverlay && (
        <div className="pointer-events-none absolute inset-0 flex items-center justify-center">
          <span className="px-3 py-1 rounded-lg bg-slate-50/90 border border-slate-200 text-[11px] text-slate-400">
            {emptyMessage}
          </span>
        </div>
      )}
    </div>
  );
}
