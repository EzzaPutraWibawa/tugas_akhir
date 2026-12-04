export function buildTelemetryLineOptions(unit = '%', suggestedMax = 100) {
  return {
    responsive: true,
    maintainAspectRatio: false,
    animation: { duration: 250 },
    interaction: { mode: 'index', intersect: false },
    plugins: {
      legend: {
        position: 'bottom',
        labels: {
          color: '#64748B',
          usePointStyle: true,
          boxWidth: 8,
          font: { size: 11, family: 'Inter, sans-serif' }
        }
      },
      tooltip: {
        backgroundColor: '#1E293B',
        titleColor: '#F8FAFC',
        bodyColor: '#E2E8F0',
        padding: 10,
        cornerRadius: 8
      }
    },
    scales: {
      x: {
        grid: { display: false },
        ticks: { color: '#94A3B8', font: { size: 10 }, maxTicksLimit: 8 }
      },
      y: {
        beginAtZero: true,
        suggestedMax,
        grid: { color: '#E2E8F0', borderDash: [4, 4] },
        ticks: {
          color: '#94A3B8',
          font: { size: 10 },
          callback: (v) => `${v}${unit}`
        }
      }
    }
  };
}

export function buildBarOptions() {
  return {
    responsive: true,
    maintainAspectRatio: false,
    plugins: { legend: { display: false } },
    scales: {
      x: { grid: { display: false }, ticks: { color: '#64748B', font: { size: 10 } } },
      y: { beginAtZero: true, grid: { color: '#E2E8F0', borderDash: [4, 4] }, ticks: { color: '#64748B', font: { size: 10 } } }
    }
  };
}

export function buildDoughnutOptions() {
  return {
    responsive: true,
    maintainAspectRatio: false,
    cutout: '64%',
    plugins: {
      legend: {
        position: 'bottom',
        labels: { color: '#475569', boxWidth: 10, font: { size: 11 } }
      }
    }
  };
}
