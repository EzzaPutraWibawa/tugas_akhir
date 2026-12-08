export function safeText(val, fallback = '-') {
  if (val === null || val === undefined || val === '') return fallback;
  return String(val);
}

export function formatKbps(val) {
  const num = Number(val || 0);
  if (num >= 1024) return `${(num / 1024).toFixed(1)} MB/s`;
  return `${Math.round(num * 10) / 10} KB/s`;
}

export function formatDurationMs(rawMs) {
  const ms = Number(rawMs || 0);
  if (ms <= 0) return { value: '0', unit: 'ms', rawLabel: '' };
  if (ms < 1000) return { value: String(Math.round(ms * 10) / 10), unit: 'ms', rawLabel: '' };
  if (ms < 60000) return { value: (ms / 1000).toFixed(2), unit: 'dtk', rawLabel: `${Math.round(ms)} ms` };
  if (ms < 3600000) return { value: (ms / 60000).toFixed(1), unit: 'mnt', rawLabel: `${Math.round(ms / 1000)} dtk` };
  return { value: (ms / 3600000).toFixed(1), unit: 'jam', rawLabel: `${Math.round(ms / 60000)} mnt` };
}

export function formatUptime(seconds) {
  const sec = Number(seconds || 0);
  if (sec <= 0) return '-';
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m`;
}

export function formatDateTime(ts) {
  if (!ts) return '-';
  try {
    return new Date(Number(ts)).toLocaleString('id-ID');
  } catch (_) {
    return '-';
  }
}

export function getCountryCodeLabel(code) {
  const map = { ID: 'ID', US: 'US', RU: 'RU', DE: 'DE', CN: 'CN', SG: 'SG', JP: 'JP' };
  const upper = String(code || 'XX').toUpperCase();
  return map[upper] || upper;
}

export function classifyOsBadge(deviceOs = '') {
  const lower = String(deviceOs || '').toLowerCase();
  if (lower.includes('win')) return 'bg-sky-100 text-sky-800 border-sky-200';
  if (lower.includes('mac') || lower.includes('ios')) return 'bg-purple-100 text-purple-800 border-purple-200';
  if (lower.includes('android')) return 'bg-emerald-100 text-emerald-800 border-emerald-200';
  if (lower.includes('ubuntu')) return 'bg-orange-100 text-orange-800 border-orange-200';
  if (lower.includes('linux') || lower.includes('debian')) return 'bg-amber-100 text-amber-800 border-amber-200';
  return 'bg-rose-100 text-rose-800 border-rose-200';
}
