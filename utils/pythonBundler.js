const fs = require('node:fs');
const path = require('node:path');

const ROOT_DIR = path.resolve(__dirname, '..');

function stripLocalImports(source, localModulePrefixes) {
  const lines = source.split(/\r?\n/);
  const kept = [];
  let skippingMultiline = false;

  for (const line of lines) {
    const trimmed = line.trim();
    if (skippingMultiline) {
      if (trimmed.includes(')')) skippingMultiline = false;
      continue;
    }

    const isLocal = localModulePrefixes.some((p) => (
      trimmed.startsWith(`from ${p} `) ||
      trimmed.startsWith(`from ${p}.`) ||
      trimmed.startsWith(`import ${p}`)
    ));

    if (isLocal) {
      if (trimmed.includes('(') && !trimmed.includes(')')) {
        skippingMultiline = true;
      }
      continue;
    }
    kept.push(line);
  }
  return kept.join('\n');
}

function bundlePythonParts(entryRelPath, partRelPaths, localPrefixes) {
  const entryFull = path.join(ROOT_DIR, entryRelPath);
  if (!fs.existsSync(entryFull)) return null;

  const partFilesExist = partRelPaths.every((p) => fs.existsSync(path.join(ROOT_DIR, p)));
  if (!partFilesExist) {
    return fs.readFileSync(entryFull, 'utf8');
  }

  const header = [
    '#!/usr/bin/env python3',
    '# Bundled single-file distribution generated from modular Python components.'
  ];
  const sections = [];
  for (const rel of partRelPaths) {
    const raw = fs.readFileSync(path.join(ROOT_DIR, rel), 'utf8');
    sections.push(`# --- Module: ${rel} ---\n` + stripLocalImports(raw, localPrefixes));
  }
  const entryRaw = fs.readFileSync(entryFull, 'utf8');
  sections.push(`# --- Entrypoint: ${entryRelPath} ---\n` + stripLocalImports(entryRaw, localPrefixes));
  return [...header, '', ...sections].join('\n\n') + '\n';
}

function resolveBundledAgentScript(fileName) {
  if (fileName === 'agent.py') {
    return bundlePythonParts(
      'agent/agent.py',
      [
        'agent/core/system_metrics.py',
        'agent/core/firewall_driver.py',
        'agent/core/local_guard.py',
        'agent/core/service_watchdog.py'
      ],
      ['core', 'agent.core']
    );
  }
  if (fileName === 'portable_worker.py') {
    return bundlePythonParts(
      'agent/portable_worker.py',
      ['agent/tester/platform_utils.py', 'agent/tester/attack_workers.py', 'agent/tester/telemetry_api.py'],
      ['tester', 'agent.tester']
    );
  }
  if (fileName === 'termux_fleet_tester.py') {
    return bundlePythonParts(
      'agent/termux_fleet_tester.py',
      ['agent/tester/fleet_discovery.py'],
      ['tester', 'agent.tester']
    );
  }
  return null;
}

module.exports = {
  bundlePythonParts,
  resolveBundledAgentScript
};
