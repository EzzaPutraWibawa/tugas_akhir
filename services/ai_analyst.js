const DB = require('../db');

/**
 * Summarize attacker distribution cleanly for prompt or deterministic analysis.
 * @param {Array<object>} attackers
 */
function summarizeAttackers(attackers = []) {
  if (!Array.isArray(attackers) || attackers.length === 0) {
    return { count: 0, topIp: null, osSummary: 'Belum ada profil IP terisolasi' };
  }
  const osCounts = new Map();
  let topIp = null;
  let maxReqs = -1;
  for (const a of attackers) {
    const ip = a.ip || a.ip_address;
    const reqs = Number(a.request_count || 0);
    if (ip && reqs > maxReqs) {
      maxReqs = reqs;
      topIp = ip;
    }
    const osName = a.device_os || 'Unknown';
    osCounts.set(osName, (osCounts.get(osName) || 0) + 1);
  }
  const osList = Array.from(osCounts.entries())
    .map(([k, v]) => `${k} (${v})`)
    .slice(0, 4)
    .join(', ');
  return { count: attackers.length, topIp, osSummary: osList };
}

/**
 * Deterministic rule-based forensic summary used when GEMINI_API_KEY is not configured or unreachable.
 */
function buildRuleBasedSummary({ incidentId, attackType, level, alarmName, playbook, attackers, mttmMs }) {
  const { count, topIp, osSummary } = summarizeAttackers(attackers);
  const attackerDetail = count > 0
    ? `Teridentifikasi ${count} sumber IP aktif (utama: ${topIp || '-'} | perangkat: ${osSummary}).`
    : 'Alarm dipicu oleh lonjakan telemetri kernel/jaringan pada node target.';
  const timingDetail = Number(mttmMs) > 0 ? ` Waktu mitigasi: ${mttmMs} ms.` : '';
  return `[Rule-Based Forensic] Insiden ${incidentId}: ${attackType} (alarm '${alarmName}', Level ${level}). ${attackerDetail} Playbook ${playbook} dijalankan.${timingDetail}`;
}

/**
 * Generate an incident analysis summary using Google Gemini when configured,
 * falling back honestly to rule-based telemetry summarization otherwise.
 */
async function analyzeIncident({
  incidentId,
  attackType,
  level,
  alarmName = 'ddos_alert',
  playbook = 'playbook.yml',
  attackers = [],
  mttmMs = 0,
  playbookDurationMs = 0
}) {
  const fallbackSummary = buildRuleBasedSummary({
    incidentId,
    attackType,
    level,
    alarmName,
    playbook,
    attackers,
    mttmMs
  });

  let apiKey = (process.env.GEMINI_API_KEY || '').trim();
  if (!apiKey) {
    try {
      const settings = await DB.getSettings();
      apiKey = (settings.gemini_api_key || '').trim();
    } catch (_) {}
  }

  if (!apiKey) {
    return { summary: fallbackSummary, source: 'rule-based' };
  }

  const { count, topIp, osSummary } = summarizeAttackers(attackers);
  const prompt = [
    'Anda adalah analis Cyber-SOC untuk sistem ServerPulse Self-Healing.',
    'Buat ringkasan forensik 2 kalimat dalam Bahasa Indonesia profesional berdasarkan fakta berikut (jangan mengarang angka):',
    `- Incident ID: ${incidentId}`,
    `- Jenis Serangan: ${attackType} (Alarm: ${alarmName}, Level Mitigasi: ${level})`,
    `- Playbook Dieksekusi: ${playbook} (${playbookDurationMs || mttmMs} ms)`,
    `- Jumlah Penyerang Terdeteksi: ${count} (IP dominan: ${topIp || 'N/A'}, OS: ${osSummary})`
  ].join('\n');

  try {
    const endpoint = `https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent?key=${encodeURIComponent(apiKey)}`;
    const res = await fetch(endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        contents: [{ parts: [{ text: prompt }] }],
        generationConfig: { temperature: 0.2, maxOutputTokens: 180 }
      }),
      signal: AbortSignal.timeout(4000)
    });

    if (!res.ok) {
      return { summary: fallbackSummary, source: 'rule-based' };
    }

    const payload = await res.json();
    const text = payload?.candidates?.[0]?.content?.parts?.[0]?.text?.trim();
    if (!text) {
      return { summary: fallbackSummary, source: 'rule-based' };
    }

    return { summary: `[Gemini AI] ${text}`, source: 'gemini-api' };
  } catch (_) {
    return { summary: fallbackSummary, source: 'rule-based' };
  }
}

module.exports = {
  analyzeIncident,
  buildRuleBasedSummary,
  summarizeAttackers
};
