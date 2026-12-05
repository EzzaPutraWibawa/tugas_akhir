const BOT_COMMANDS = [
  { command: 'status', description: 'Ringkasan armada, level pertahanan, dan node terpadat' },
  { command: 'nodes', description: 'Daftar seluruh server beserta CPU dan RAM' },
  { command: 'threats', description: '5 insiden DDoS terbaru dan total IP terblokir' },
  { command: 'sla', description: 'Statistik ilmiah MTTM dan MTTR' },
  { command: 'settings', description: 'Lihat ambang batas alert CPU, RAM, dan Disk' },
  { command: 'mitigate', description: 'Aktifkan playbook mitigasi DDoS Level 3' },
  { command: 'recover', description: 'Normalisasi pertahanan ke Level 0' },
  { command: 'help', description: 'Tampilkan tombol cepat dan bantuan bot' }
];

const BUTTON_TO_CMD = {
  'Status Armada': '/status',
  'Daftar Node': '/nodes',
  'Serangan & IP': '/threats',
  'Metrik SLA': '/sla',
  'Ambang Alert': '/settings',
  'Mitigasi L3': '/mitigate 3',
  'Recovery L0': '/recover',
  'Bantuan': '/help'
};

const MAIN_REPLY_KEYBOARD = {
  keyboard: [
    [{ text: 'Status Armada' }, { text: 'Daftar Node' }],
    [{ text: 'Serangan & IP' }, { text: 'Metrik SLA' }],
    [{ text: 'Mitigasi L3' }, { text: 'Recovery L0' }],
    [{ text: 'Ambang Alert' }, { text: 'Bantuan' }]
  ],
  resize_keyboard: true,
  is_persistent: true
};

function buildQuickInlineKeyboard() {
  return {
    inline_keyboard: [
      [
        { text: 'Status Armada', callback_data: 'cmd:/status' },
        { text: 'Daftar Node', callback_data: 'cmd:/nodes' }
      ],
      [
        { text: 'Serangan & IP', callback_data: 'cmd:/threats' },
        { text: 'Metrik SLA', callback_data: 'cmd:/sla' }
      ],
      [
        { text: 'Mitigasi L3', callback_data: 'cmd:/mitigate 3' },
        { text: 'Recovery L0', callback_data: 'cmd:/recover' }
      ]
    ]
  };
}

function buildAlertInlineKeyboard(dashboardUrl = '') {
  const rows = [
    [
      { text: 'Cek Status', callback_data: 'cmd:/status' },
      { text: 'Mitigasi L3', callback_data: 'cmd:/mitigate 3' },
      { text: 'Recovery L0', callback_data: 'cmd:/recover' }
    ]
  ];
  if (dashboardUrl && /^https:\/\//i.test(dashboardUrl) && !dashboardUrl.includes('localhost')) {
    rows.push([{ text: 'Buka ServerPulse Dashboard', url: dashboardUrl }]);
  }
  return { inline_keyboard: rows };
}

function normalizeIncomingCommand(rawText) {
  const clean = String(rawText || '').trim();
  if (!clean) return '';
  if (BUTTON_TO_CMD[clean]) return BUTTON_TO_CMD[clean];
  return clean;
}

async function callBotMethod(token, method, body = {}, timeoutMs = 5000) {
  if (!token) return false;
  try {
    const res = await fetch(`https://api.telegram.org/bot${token}/${method}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(timeoutMs)
    });
    const data = await res.json();
    return data.ok === true;
  } catch (_) {
    return false;
  }
}

module.exports = {
  BOT_COMMANDS,
  MAIN_REPLY_KEYBOARD,
  buildQuickInlineKeyboard,
  buildAlertInlineKeyboard,
  normalizeIncomingCommand,
  callBotMethod
};
