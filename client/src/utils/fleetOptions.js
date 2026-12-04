export const KIT_TABS = [
  { id: 'linux', label: 'Linux CLI' },
  { id: 'linux_svc', label: 'Linux systemd' },
  { id: 'win', label: 'Windows PS' },
  { id: 'cloud', label: 'cloud-init' },
  { id: 'docker', label: 'docker-compose' }
];

export const ENVIRONMENT_OPTIONS = [
  { value: 'production', label: 'production (Server Live)' },
  { value: 'staging', label: 'staging (Pra-Rilis / QA)' },
  { value: 'development', label: 'development (Dev / Lokal)' },
  { value: 'lab', label: 'lab (Simulasi / Testbed)' },
  { value: 'dr', label: 'dr (Disaster Recovery)' }
];

export const DEFAULT_COMPANIES = [
  'Internal Infrastructure',
  'PT Nusantara',
  'CV Cipta',
  'PT Mie Ayam'
];

export function buildCompanyOptions(companySummary = []) {
  const seen = new Set();
  const options = [];
  for (const name of [...DEFAULT_COMPANIES, ...companySummary.map((c) => c?.name)]) {
    const clean = String(name || '').trim();
    if (clean && !seen.has(clean)) {
      seen.add(clean);
      options.push(clean);
    }
  }
  return options;
}
