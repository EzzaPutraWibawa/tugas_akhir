const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.resolve(__dirname, '..');
const IGNORE_TOP_DIRS = new Set(['node_modules', '.git', '.netlify', 'dist', 'legacy-public', 'tmp_client_experiment']);
const SCAN_EXTS = new Set(['.js', '.jsx', '.mjs', '.html', '.css', '.py', '.ps1', '.sh', '.md', '.toml']);

const EMOJI_RE = /(?:\p{Extended_Pictographic}|\uFE0F)/gu;
const EMDASH_RE = /\u2014/g;

function walk(dir) {
  let out = [];
  for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, ent.name);
    const relTop = path.relative(ROOT, full).replace(/\\/g, '/').split('/')[0];
    if (ent.isDirectory()) {
      if (IGNORE_TOP_DIRS.has(relTop)) continue;
      out = out.concat(walk(full));
    } else {
      out.push(full);
    }
  }
  return out;
}

function classifyBudget(relPath) {
  const norm = relPath.replace(/\\/g, '/');
  if (norm.startsWith('client/src/utils/') || norm.startsWith('utils/')) return { label: 'Pure Helper', min: 1, max: Infinity };
  if (norm.startsWith('client/src/hooks/') || norm.includes('/hooks/')) return { label: 'React Hook', min: 1, max: 300 };
  if (norm.endsWith('App.jsx') || norm.endsWith('Page.jsx') || norm === 'server.js' || norm === 'agent/agent.py' || norm === 'agent/portable_worker.py') {
    return { label: 'Orchestrator', min: 1, max: 350 };
  }
  if (norm.startsWith('client/src/') && norm.endsWith('.jsx')) return { label: 'UI Component (.jsx)', min: 80, max: 180 };
  if (norm.startsWith('controllers/') || norm.startsWith('routes/') || norm.startsWith('repositories/') || norm.startsWith('services/') || norm.startsWith('shared/')) {
    return { label: 'Backend Module', min: 1, max: 300 };
  }
  if (norm.startsWith('agent/') && norm.endsWith('.py')) return { label: 'Python Agent Module', min: 1, max: 300 };
  return { label: 'Other', min: 1, max: 500 };
}

const errors = [];
const warnings = [];
const stats = [];

for (const full of walk(ROOT)) {
  const ext = path.extname(full).toLowerCase();
  if (!SCAN_EXTS.has(ext) || full.endsWith('package-lock.json')) continue;
  const rel = path.relative(ROOT, full).replace(/\\/g, '/');
  const content = fs.readFileSync(full, 'utf8');
  const lines = content.split(/\r?\n/).length;

  const emojiMatches = content.match(EMOJI_RE) || [];
  const emdashMatches = content.match(EMDASH_RE) || [];
  if (emojiMatches.length > 0) errors.push(`[EMOJI] ${rel}: ${emojiMatches.length} emoji found`);
  if (emdashMatches.length > 0) errors.push(`[EMDASH] ${rel}: ${emdashMatches.length} emdash found`);

  const budget = classifyBudget(rel);
  if (lines > budget.max) {
    errors.push(`[LINE-MAX] ${rel}: ${lines} lines > max ${budget.max} (${budget.label})`);
  } else if (lines < budget.min && !rel.endsWith('main.jsx') && !rel.endsWith('__init__.py')) {
    warnings.push(`[LINE-MIN] ${rel}: ${lines} lines < min ${budget.min} (${budget.label})`);
  }
  stats.push({ rel, lines, budget: budget.label });
}

console.log('=== ServerPulse Code Standards Audit ===');
for (const s of stats.filter((x) => x.budget !== 'Other')) {
  console.log(`  ${String(s.lines).padStart(4)}L | ${s.budget.padEnd(20)} | ${s.rel}`);
}
if (warnings.length) {
  console.log('\nWarnings:');
  warnings.forEach((w) => console.log(' ', w));
}
if (errors.length) {
  console.error('\nFAILURES:');
  errors.forEach((e) => console.error(' ', e));
  process.exit(1);
}
console.log('\n[PASS] All audited files meet emoji, emdash, and line-count standards.');
