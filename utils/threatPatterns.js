const SENSITIVE_PATHS = [
  '/.env',
  '/.git',
  '/.svn',
  '/.ssh/',
  '/wp-login.php',
  '/wp-admin',
  '/xmlrpc.php',
  '/phpinfo.php',
  '/config.php',
  '/config.xml',
  '/dump.sql',
  '/backup.sql',
  '/database.sql',
  '/secrets.json',
  '/.npmrc',
  '/.bash_history',
  '/.vscode/sftp.json'
];

const INJECTION_RULES = [
  {
    category: 'PATH_TRAVERSAL',
    attackType: 'Layer 7 Path Traversal Attempt',
    regex: /(\.\.\/|\.\.\\|%2e%2e%2f|%2e%2e\/|\/etc\/passwd|\/proc\/self)/i
  },
  {
    category: 'SQL_INJECTION',
    attackType: 'Layer 7 SQL Injection Attempt',
    regex: /(union\s+(all\s+)?select|select\s+.*\s+from|'\s*or\s*1\s*=\s*1|"\s*or\s*1\s*=\s*1|sleep\(\d+\)|benchmark\(|drop\s+table)/i
  },
  {
    category: 'XSS_INJECTION',
    attackType: 'Layer 7 XSS Payload Injection',
    regex: /(<script\b|javascript:|onerror\s*=|onload\s*=|%3cscript)/i
  },
  {
    category: 'JUDOL_SPAM',
    attackType: 'Layer 7 Judol / Web Spam Injection',
    regex: /\b(slot[-_]?gacor|gacor|maxwin|judol|judi[-_]?online|togel|sbobet|rtp[-_]?slot|pragmatic[-_]?play|pg[-_]?soft|slot77|bonus[-_]?newmember)\b/i
  }
];

function safeDecode(raw) {
  try {
    return decodeURIComponent(String(raw || ''));
  } catch (_) {
    return String(raw || '');
  }
}

function inspectWebRequest(urlStr = '', bodyPayload = null) {
  const rawUrl = String(urlStr || '');
  const decodedUrl = safeDecode(rawUrl);
  const lowerPath = decodedUrl.split('?')[0].toLowerCase();

  for (const sensitive of SENSITIVE_PATHS) {
    if (lowerPath === sensitive || lowerPath.startsWith(sensitive)) {
      return {
        matched: true,
        category: 'SENSITIVE_RECON',
        attackType: 'Layer 7 Sensitive Path Reconnaissance',
        signature: sensitive
      };
    }
  }

  let bodyStr = '';
  if (bodyPayload && typeof bodyPayload === 'object') {
    try { bodyStr = JSON.stringify(bodyPayload); } catch (_) {}
  } else if (typeof bodyPayload === 'string') {
    bodyStr = bodyPayload;
  }

  const combined = `${decodedUrl} ${safeDecode(bodyStr)}`;
  for (const rule of INJECTION_RULES) {
    const m = combined.match(rule.regex);
    if (m) {
      return {
        matched: true,
        category: rule.category,
        attackType: rule.attackType,
        signature: m[0].slice(0, 40)
      };
    }
  }

  return { matched: false };
}

module.exports = { inspectWebRequest };
