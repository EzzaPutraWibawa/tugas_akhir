// ServerPulse Cyber-SOC Frontend Application Logic
// Real-time Netdata Observability, Attacker Device Forensics, and 3-Level Mitigation
// Admin Authentication & Session Management

let state = {
  activeTab: 'overview',
  selectedTimeRange: -900, // default 15 minutes, matching the user's reference link
  selectedOsFilter: 'all',
  selectedNodeId: 'all',
  serversList: [],
  fleetFilterStatus: 'all',
  fleetCompanyFilter: 'all',
  fleetSearchQuery: '',
  inspectedServerId: null,
  lastFleetSweepSummary: null,
  lastFleetSweepAt: null,
  searchQuery: '',
  closedLoopMode: 'auto',
  adminToken: localStorage.getItem('serverpulse_admin_token') || null,
  adminUser: null,
  isInitialized: false,
  socket: null,
  charts: {
    netdataCpu: null,
    netdataNet: null,
    deviceDistribution: null,
    hourlyAttacks: null,
    fleetInspectPerf: null,
    fleetPie: null
  }
};

const APP_CONFIG = window.SERVERPULSE_CONFIG || {};

function apiUrl(endpoint) {
  const base = (APP_CONFIG.API_BASE || '').replace(/\/+$/, '');
  return `${base}${endpoint}`;
}

// Authenticated Fetch Helper
function authFetch(url, options = {}) {
  const headers = options.headers || {};
  if (state.adminToken) {
    headers['Authorization'] = `Bearer ${state.adminToken}`;
  }
  return fetch(apiUrl(url), { ...options, headers });
}

// -------------------------------------------------------------------
// INITIALIZATION & AUTHENTICATION CHECK
// -------------------------------------------------------------------
document.addEventListener('DOMContentLoaded', () => {
  if (window.location.protocol === 'file:') {
    const fileWarn = document.getElementById('file-protocol-warning');
    if (fileWarn) fileWarn.classList.remove('hidden');
  }
  checkAdminAuth();
  initTailscaleStatus();
});

async function checkAdminAuth() {
  if (!state.adminToken) {
    showLoginScreen();
    return;
  }

  try {
    const res = await authFetch('/api/auth/me');
    if (res.ok) {
      const data = await res.json();
      state.adminUser = data.user;
      revealDashboard(data.user);
    } else {
      // Token invalid or expired
      localStorage.removeItem('serverpulse_admin_token');
      state.adminToken = null;
      showLoginScreen();
    }
  } catch (err) {
    showLoginScreen();
  }
}

function showLoginScreen() {
  document.getElementById('login-screen').classList.remove('hidden');
  document.getElementById('app-dashboard').classList.add('hidden');
  document.getElementById('login-password').value = '';
}

function revealDashboard(user) {
  document.getElementById('login-screen').classList.add('hidden');
  document.getElementById('app-dashboard').classList.remove('hidden');

  if (user) {
    const scopeLabel = user.company_scope && user.company_scope !== '*' ? ` (${user.company_scope})` : '';
    document.getElementById('header-admin-name').textContent = `${user.username || 'admin'}${scopeLabel}`;
    const opCard = document.getElementById('card-tenant-operators');
    if (opCard) {
      if (user.role === 'superadmin' || user.company_scope === '*') {
        opCard.classList.remove('hidden');
        fetchTenantOperators();
      } else {
        opCard.classList.add('hidden');
      }
    }
  }

  if (!state.isInitialized) {
    state.isInitialized = true;
    initWebSocket();
    initThemeCharts();

    // Initial Data Loads
    populateGlobalNodeSelector();
    syncNetdataNow();
    loadNetdataHistory(state.selectedTimeRange);
    fetchDdosIntel();
    fetchSettings();
    fetchIncidentsHistory();
    refreshAnsibleLogs();

    // Periodic polling loops
    setInterval(fetchNetdataLiveMetrics, 3000); // 3s telemetry heartbeat
    setInterval(populateGlobalNodeSelector, 5000); // 5s multi-node fleet attack monitor
    setInterval(fetchDdosIntel, 10000);         // 10s threat intelligence poll
  }
}

// -------------------------------------------------------------------
// ADMIN SIGN IN & SIGN OUT HANDLERS
// -------------------------------------------------------------------
async function handleAdminLogin(event) {
  event.preventDefault();
  const username = document.getElementById('login-username').value.trim();
  const password = document.getElementById('login-password').value;
  const remember = document.getElementById('login-remember').checked;
  const btn = document.getElementById('btn-submit-login');
  const btnText = document.getElementById('text-login-btn');
  const btnIcon = document.getElementById('icon-login-btn');
  const errorAlert = document.getElementById('login-error-alert');
  const errorText = document.getElementById('login-error-text');
  const loginCard = document.querySelector('#login-screen .glass-panel-glow');

  // Loading state
  btn.disabled = true;
  btnIcon.className = 'fa-solid fa-circle-notch fa-spin';
  btnText.textContent = 'Memverifikasi...';
  errorAlert.classList.add('hidden');

  try {
    const res = await fetch(apiUrl('/api/auth/login'), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password })
    });

    let data = null;
    const contentType = res.headers.get('content-type') || '';
    if (contentType.includes('application/json')) {
      data = await res.json();
    } else {
      const rawText = await res.text();
      throw new Error(`Respon server non-JSON (${res.status}): ${rawText.slice(0, 80)}`);
    }

    if (res.ok && data.success) {
      state.adminToken = data.token;
      state.adminUser = data.user;
      localStorage.setItem('serverpulse_admin_token', data.token);

      revealDashboard(data.user);
      showToast('Otentikasi Berhasil', `Selamat datang kembali, ${data.user.full_name || data.user.username}!`, 'success');
    } else {
      errorText.textContent = data.error || 'Username atau Password salah!';
      errorAlert.classList.remove('hidden');

      // Shake card animation
      loginCard.classList.remove('animate-shake');
      void loginCard.offsetWidth; // trigger reflow
      loginCard.classList.add('animate-shake');
    }
  } catch (err) {
    if (window.location.protocol === 'file:') {
      errorText.textContent = 'Aplikasi dibuka via file://! Harap buka di browser: http://localhost:3000';
    } else if (window.location.hostname.endsWith('.netlify.app')) {
      errorText.textContent = 'Gagal menghubungi server API backend. Pastikan URL backend di netlify.toml sudah diarahkan dan service backend aktif.';
    } else {
      errorText.textContent = 'Gagal menghubungi server. Pastikan backend aktif (jalankan start-server.bat) di http://localhost:3000.';
    }
    errorAlert.classList.remove('hidden');
  } finally {
    btn.disabled = false;
    btnIcon.className = 'fa-solid fa-right-to-bracket';
    btnText.textContent = 'Masuk ke Konsol SOC';
  }
}

async function handleAdminLogout() {
  try {
    await authFetch('/api/auth/logout', { method: 'POST' });
  } catch (_) {}

  localStorage.removeItem('serverpulse_admin_token');
  state.adminToken = null;
  state.adminUser = null;
  showLoginScreen();
  showToast('Sign Out', 'Sesi administrator berhasil diakhiri.', 'info');
}

function togglePasswordVisibility() {
  const pwInput = document.getElementById('login-password');
  const icon = document.getElementById('icon-toggle-pw');
  if (pwInput.type === 'password') {
    pwInput.type = 'text';
    icon.className = 'fa-solid fa-eye-slash text-cyan-400';
  } else {
    pwInput.type = 'password';
    icon.className = 'fa-solid fa-eye';
  }
}

async function handleChangePassword(event) {
  event.preventDefault();
  const oldPw = document.getElementById('pw-old').value;
  const newPw = document.getElementById('pw-new').value;

  try {
    const res = await authFetch('/api/auth/change-password', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ old_password: oldPw, new_password: newPw })
    });
    const result = await res.json();
    if (res.ok && result.success) {
      showToast('Berhasil', 'Kata sandi administrator berhasil diperbarui.', 'success');
      document.getElementById('form-change-password').reset();
    } else {
      showToast('Gagal', result.error || 'Gagal mengubah kata sandi.', 'danger');
    }
  } catch (err) {
    showToast('Error', 'Gagal memproses penggantian kata sandi.', 'danger');
  }
}

// -------------------------------------------------------------------
// WEBSOCKET REAL-TIME STREAMING
// -------------------------------------------------------------------
function initWebSocket() {
  const configuredWs = (APP_CONFIG.WS_URL || '').trim();
  const isHostedStatic = window.location.hostname.endsWith('.netlify.app');

  // Netlify proxy does not forward persistent WebSockets unless WS_URL is configured
  if (isHostedStatic && !configuredWs) {
    updateWsStatus(false, 'Live Polling (3s)');
    return;
  }

  const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  const wsUrl = configuredWs || `${protocol}//${window.location.host}/ws`;

  state.socket = new WebSocket(wsUrl);

  state.socket.onopen = () => {
    updateWsStatus(true);
  };

  state.socket.onclose = () => {
    updateWsStatus(false);
    setTimeout(initWebSocket, 3000); // Auto reconnect
  };

  state.socket.onerror = () => {
    updateWsStatus(false);
  };

  state.socket.onmessage = (event) => {
    try {
      const data = JSON.parse(event.data);
      handleSocketMessage(data);
    } catch (e) {
      console.error('WS Parse Error:', e);
    }
  };
}

function updateWsStatus(isConnected, customLabel = null) {
  const badge = document.getElementById('ws-badge');
  const text = document.getElementById('ws-status-text');
  if (isConnected) {
    badge.className = 'flex items-center gap-2 px-3 py-1.5 rounded-xl bg-emerald-950/60 border border-emerald-800/60 text-emerald-400 text-xs font-mono font-medium';
    text.textContent = customLabel || 'Live Connected';
  } else if (customLabel) {
    badge.className = 'flex items-center gap-2 px-3 py-1.5 rounded-xl bg-cyan-950/60 border border-cyan-800/60 text-cyan-400 text-xs font-mono font-medium';
    text.textContent = customLabel;
  } else {
    badge.className = 'flex items-center gap-2 px-3 py-1.5 rounded-xl bg-rose-950/60 border border-rose-800/60 text-rose-400 text-xs font-mono font-medium';
    text.textContent = 'Reconnecting...';
  }
}

function handleSocketMessage(msg) {
  if (msg.type === 'ddos_incident_alert' || msg.type === 'ddos_attack_detected') {
    fetchDdosIntel();
    fetchIncidentsHistory();
    refreshAnsibleLogs();

    const isManual = msg.data.mode === 'manual' || msg.data.status === 'DETECTED';
    if (isManual) {
      showToast(
        `🚨 PERINGATAN SERANGAN TERDETEKSI (Mode Manual)`,
        `${msg.data.attack_type} aktif terdeteksi! Silakan picu Mitigasi Level ${msg.data.mitigation_level} di tab Mitigasi.`,
        'danger'
      );
    } else {
      showToast(
        `🛡️ Closed-Loop: Serangan Termitigasi (Level ${msg.data.mitigation_level})`,
        `${msg.data.attack_type} - ${msg.data.attackers_count || 1} penyerang berhasil diisolasi secara mandiri.`,
        'danger'
      );
    }
  } else if (msg.type === 'ddos_status_reset') {
    fetchDdosIntel();
    refreshAnsibleLogs();
    showToast('Pertahanan Dinormalkan', 'Status sistem kembali ke Level 0 Normal.', 'info');
  } else if (msg.type === 'closed_loop_mode_changed') {
    updateModeUI(msg.mode);
    showToast('Mode Berubah', `Mode Closed-Loop diatur ke: ${msg.mode.toUpperCase()}`, 'info');
  } else if (msg.type === 'ddos_mitigation_triggered') {
    fetchDdosIntel();
    refreshAnsibleLogs();
    showToast('Mitigasi Aktif', `Playbook Level ${msg.data.level} sukses dijalankan.`, 'success');
  }
}

// -------------------------------------------------------------------
// TAB NAVIGATION
// -------------------------------------------------------------------
function switchTab(tabId) {
  state.activeTab = tabId;
  const tabs = ['overview', 'fleet', 'ddos', 'mitigation', 'incidents', 'settings'];

  tabs.forEach(t => {
    const btn = document.getElementById(`nav-${t}`);
    const container = document.getElementById(`tab-${t}`);
    if (!btn || !container) return;
    if (t === tabId) {
      btn.className = 'px-3.5 py-2 rounded-lg text-xs sm:text-sm font-semibold bg-[#ECEFFE] text-[#4348B5] flex items-center gap-2 transition whitespace-nowrap';
      container.classList.remove('hidden');
    } else {
      btn.className = 'px-3.5 py-2 rounded-lg text-xs sm:text-sm font-medium text-slate-600 hover:text-slate-900 hover:bg-slate-100 flex items-center gap-2 transition whitespace-nowrap';
      container.classList.add('hidden');
    }
  });

  if (tabId === 'overview') {
    loadNetdataHistory(state.selectedTimeRange);
  } else if (tabId === 'fleet') {
    populateGlobalNodeSelector();
  } else if (tabId === 'ddos') {
    fetchDdosIntel();
  } else if (tabId === 'mitigation') {
    refreshAnsibleLogs();
  } else if (tabId === 'incidents') {
    fetchIncidentsHistory();
  }
}

// -------------------------------------------------------------------
// MULTI-NODE FLEET SELECTOR & NETDATA OBSERVABILITY
// -------------------------------------------------------------------
function safeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function renderFleetCards(servers) {
  const grid = document.getElementById('fleet-cards-grid');
  const summaryBadge = document.getElementById('fleet-summary-badge');
  if (!grid) return;

  const onlineCnt = servers.filter(s => s.status === 'online').length;
  const attackCnt = servers.filter(s => s.is_under_attack).length;
  if (summaryBadge) {
    if (attackCnt > 0) {
      summaryBadge.className = 'text-[11px] font-mono px-2.5 py-0.5 rounded-full bg-rose-950 text-rose-400 border border-rose-700 animate-pulse font-bold';
      summaryBadge.textContent = `${onlineCnt}/${servers.length} Online • 🚨 ${attackCnt} DISERANG`;
    } else {
      summaryBadge.className = 'text-[11px] font-mono px-2.5 py-0.5 rounded-full bg-emerald-950/70 text-emerald-400 border border-emerald-800/70';
      summaryBadge.textContent = `${onlineCnt}/${servers.length} Online • Semua Aman`;
    }
  }

  if (servers.length === 0) {
    grid.innerHTML = '<div class="col-span-full text-center py-6 text-xs text-slate-400">Belum ada server terdaftar. Klik "Tambah Server Remote" untuk menghubungkan device.</div>';
    return;
  }

  grid.innerHTML = servers.map(s => {
    const isSelected = state.selectedNodeId === s.id;
    const m = s.latest_metrics || {};
    const cpu = Number(m.cpu_percent || 0).toFixed(1);
    const ram = Number(m.memory_percent || 0).toFixed(1);
    const rx = Number(m.net_rx_kb || 0).toFixed(1);

    let borderClass = 'border-[#E5E9F2] bg-white hover:border-indigo-300 shadow-sm';
    if (s.is_under_attack) {
      borderClass = 'border-rose-400 bg-rose-50/70 shadow-md';
    } else if (isSelected) {
      borderClass = 'border-indigo-500 bg-indigo-50/40 ring-2 ring-indigo-100 shadow-md';
    }

    const statusDot = s.status === 'online'
      ? '<span class="w-2 h-2 rounded-full bg-emerald-500 inline-block"></span> <span class="text-emerald-700 font-semibold">ONLINE</span>'
      : s.status === 'degraded'
        ? '<span class="w-2 h-2 rounded-full bg-amber-500 inline-block"></span> <span class="text-amber-700 font-semibold">DEGRADED</span>'
        : '<span class="w-2 h-2 rounded-full bg-slate-400 inline-block"></span> <span class="text-slate-500">OFFLINE</span>';

    const attackPill = s.is_under_attack
      ? `<span class="px-2 py-0.5 rounded-md bg-rose-100 text-rose-700 border border-rose-300 text-[10px] font-bold animate-pulse">🚨 DISERANG (LVL ${s.defense_level || 1})</span>`
      : `<span class="px-2 py-0.5 rounded-md bg-emerald-50 text-emerald-700 border border-emerald-200 text-[10px] font-mono font-semibold">AMAN</span>`;

    const installBtn = s.token
      ? `<button onclick="event.stopPropagation(); showServerInstallCommands('${safeHtml(s.id)}')" title="Lihat perintah install agent" class="text-[11px] px-2 py-1 rounded-lg bg-slate-100 hover:bg-slate-200 text-indigo-700 border border-slate-200"><i class="fa-solid fa-terminal"></i></button>`
      : '';

    const inspectBtn = `<button onclick="event.stopPropagation(); inspectRemoteServer('${safeHtml(s.id)}')" title="Cek kinerja & detail lengkap server" class="text-[11px] px-2 py-1 rounded-lg bg-indigo-50 hover:bg-indigo-100 text-indigo-700 border border-indigo-200 flex items-center gap-1 font-semibold"><i class="fa-solid fa-magnifying-glass-chart"></i><span>Cek</span></button>`;

    const deleteBtn = (s.id !== 'local-host')
      ? `<button onclick="deleteManagedServer('${safeHtml(s.id)}', event)" title="Hapus server" class="text-[11px] px-2 py-1 rounded-lg bg-slate-100 hover:bg-rose-100 text-slate-500 hover:text-rose-700 border border-slate-200"><i class="fa-solid fa-trash-can"></i></button>`
      : '';

    const ipSummary = s.public_ip || s.private_ip
      ? `Pub: ${s.public_ip || '-'} | LAN: ${s.private_ip || '-'}`
      : (s.target || s.type);

    return `
      <div onclick="onGlobalNodeChange('${safeHtml(s.id)}')" class="cursor-pointer rounded-xl p-4 border transition ${borderClass} flex flex-col justify-between gap-3">
        <div class="flex items-start justify-between gap-2">
          <div class="min-w-0">
            <div class="text-[10px] font-bold text-indigo-600 uppercase tracking-wider truncate">${safeHtml(s.company_name || 'Internal Infrastructure')}</div>
            <div class="text-sm font-bold text-slate-800 truncate">${safeHtml(s.name)}</div>
            <div class="text-[11px] text-slate-500 font-mono truncate">${safeHtml(ipSummary)}</div>
          </div>
          ${attackPill}
        </div>
        <div class="grid grid-cols-3 gap-2 text-center bg-slate-50 rounded-lg p-2 border border-slate-200/80">
          <div>
            <div class="text-[10px] text-slate-500">CPU</div>
            <div class="text-xs font-bold font-mono text-slate-800">${cpu}%</div>
          </div>
          <div>
            <div class="text-[10px] text-slate-500">RAM</div>
            <div class="text-xs font-bold font-mono text-indigo-700">${ram}%</div>
          </div>
          <div>
            <div class="text-[10px] text-slate-500">NET RX</div>
            <div class="text-xs font-bold font-mono text-emerald-700">${rx}</div>
          </div>
        </div>
        <div class="flex items-center justify-between pt-0.5">
          <div class="text-[10px] font-mono flex items-center gap-1.5">${statusDot}</div>
          <div class="flex items-center gap-1.5">${inspectBtn}${installBtn}${deleteBtn}</div>
        </div>
      </div>
    `;
  }).join('');

  renderOverviewBentoWidgets(servers);
}

function renderOverviewBentoWidgets(servers) {
  const list = servers || [];
  const total = list.length;
  const online = list.filter(s => s.status === 'online').length;
  const attacked = list.filter(s => s.is_under_attack).length;
  const healthPct = total > 0 ? Math.max(0, Math.min(100, Math.round((online / total) * 100))) : 100;

  // 1. Update Circular Donut Progress Ring (Air Quality aesthetic)
  const scoreEl = document.getElementById('overview-health-score');
  const ringEl = document.getElementById('overview-health-ring');
  const subEl = document.getElementById('overview-health-sub');
  if (scoreEl) {
    scoreEl.textContent = `${healthPct}%`;
    scoreEl.className = attacked > 0
      ? 'text-2xl font-extrabold text-rose-600 leading-tight'
      : 'text-2xl font-extrabold text-indigo-600 leading-tight';
  }
  if (ringEl) {
    const circ = 94.25;
    ringEl.style.strokeDashoffset = String(circ - (circ * healthPct) / 100);
    ringEl.setAttribute('stroke', attacked > 0 ? '#E11D48' : '#5C6BC0');
  }
  if (subEl) {
    subEl.textContent = attacked > 0
      ? `${attacked} node diserang`
      : `${online}/${total} node online`;
  }

  // 2. Monochrome Indigo Pie Chart ("Fleet Load Share by Server")
  const indigoPalette = ['#9FA8DA', '#7986CB', '#5C6BC0', '#3F51B5', '#303F9F', '#1A237E'];
  const nodeSlices = list.slice(0, 6).map((s, idx) => {
    const m = s.latest_metrics || {};
    const weight = Math.max(1, Math.round((Number(m.cpu_percent || 0) + Number(m.memory_percent || 0) * 0.25 + (s.is_under_attack ? 35 : 0)) * 10) / 10);
    return {
      name: s.name,
      value: weight,
      cpu: Number(m.cpu_percent || 0).toFixed(1),
      color: s.is_under_attack ? '#E11D48' : indigoPalette[idx % indigoPalette.length],
      attacked: s.is_under_attack
    };
  });

  if (state.charts.fleetPie && nodeSlices.length > 0) {
    state.charts.fleetPie.data.labels = nodeSlices.map(n => n.name);
    state.charts.fleetPie.data.datasets[0].data = nodeSlices.map(n => n.value);
    state.charts.fleetPie.data.datasets[0].backgroundColor = nodeSlices.map(n => n.color);
    state.charts.fleetPie.update();
  }

  const pieLegendEl = document.getElementById('fleet-pie-legend');
  if (pieLegendEl) {
    pieLegendEl.innerHTML = nodeSlices.map(n => `
      <div class="flex items-center justify-between gap-2 text-[11px]">
        <div class="flex items-center gap-1.5 min-w-0">
          <span class="w-2.5 h-2.5 rounded-full shrink-0" style="background:${n.color}"></span>
          <span class="truncate text-slate-700 font-sans">${safeHtml(n.name)}</span>
        </div>
        <span class="font-bold ${n.attacked ? 'text-rose-600' : 'text-slate-800'} shrink-0">${n.cpu}%</span>
      </div>
    `).join('') || '<div class="text-slate-400">Belum ada data.</div>';
  }

  // 3. Horizontal Ranked Indigo Gradient Bars ("Resource Usage by Node")
  const barsEl = document.getElementById('overview-device-bars');
  if (barsEl) {
    const ranked = [...list].map(s => {
      const m = s.latest_metrics || {};
      const metricScore = Number(m.cpu_percent || 0) > 0 ? Number(m.cpu_percent) : Number(m.memory_percent || 0);
      return {
        id: s.id,
        name: s.name,
        company: s.company_name || 'Internal',
        val: Math.round(metricScore * 10) / 10,
        rx: Math.round(Number(m.net_rx_kb || 0) * 10) / 10,
        attacked: s.is_under_attack
      };
    }).sort((a, b) => b.val - a.val).slice(0, 7);

    const maxVal = Math.max(10, ...ranked.map(r => r.val));
    const barShades = ['#1E1B4B', '#312E81', '#3730A3', '#4338CA', '#4F46E5', '#6366F1', '#818CF8'];
    barsEl.innerHTML = ranked.map((r, i) => {
      const widthPct = Math.max(18, Math.round((r.val / maxVal) * 100));
      const bgColor = r.attacked ? '#E11D48' : barShades[i % barShades.length];
      return `
        <div onclick="inspectRemoteServer('${safeHtml(r.id)}')" class="cursor-pointer group">
          <div class="flex items-center gap-2">
            <div class="flex-1 bg-slate-100 rounded-md h-6 overflow-hidden relative">
              <div class="h-full rounded-md flex items-center justify-end pr-2.5 text-[11px] font-medium text-white transition-all duration-300 group-hover:opacity-90" style="width:${widthPct}%; background:${bgColor}">
                <span class="truncate">${safeHtml(r.name)}</span>
              </div>
            </div>
            <span class="text-[11px] font-mono font-bold text-slate-700 w-12 text-right">${r.val}%</span>
          </div>
        </div>
      `;
    }).join('') || '<div class="text-xs text-slate-400">Tidak ada node aktif.</div>';
  }
}

async function populateGlobalNodeSelector() {
  try {
    const res = await authFetch('/api/servers');
    const servers = await res.json();
    state.serversList = servers;
    renderFleetCards(servers);
    renderFleetDashboard(servers);

    const fleetAlertBadge = document.getElementById('badge-fleet-alert');
    if (fleetAlertBadge) {
      const atkCount = servers.filter(s => s.is_under_attack).length;
      if (atkCount > 0) {
        fleetAlertBadge.textContent = `${atkCount} 🚨`;
        fleetAlertBadge.classList.remove('hidden');
      } else {
        fleetAlertBadge.classList.add('hidden');
      }
    }

    const selector = document.getElementById('global-node-selector');
    if (!selector) return;

    selector.innerHTML = '<option value="all">🌐 Semua Node (Fleet Aggregator)</option>';
    servers.forEach(s => {
      const opt = document.createElement('option');
      opt.value = s.id;
      const statusIcon = s.is_under_attack ? '🚨' : s.status === 'online' ? '🟢' : s.status === 'degraded' ? '🟡' : '🔴';
      opt.textContent = `${statusIcon} ${s.name}${s.is_under_attack ? ' [DISERANG]' : ''}`;
      selector.appendChild(opt);
    });

    if (state.selectedNodeId) {
      selector.value = state.selectedNodeId;
    }
  } catch (err) {
    console.error('Failed to populate node selector:', err);
  }
}

function renderFleetDashboard(serversInput = null) {
  const servers = serversInput || state.serversList || [];
  const tbody = document.getElementById('fleet-directory-tbody');
  if (!tbody) return;

  // Update 5 Global KPI cards (either from last sweep summary or calculated dynamically)
  const total = servers.length;
  const online = servers.filter(s => s.status === 'online').length;
  const offline = servers.filter(s => s.status === 'offline').length;
  const underAtk = servers.filter(s => s.is_under_attack).length;
  let cpuSum = 0, ramSum = 0, rxSum = 0, txSum = 0, mCnt = 0;
  servers.forEach(s => {
    const m = s.latest_metrics;
    if (m && (m.cpu_percent > 0 || m.memory_percent > 0 || s.type === 'agent')) {
      cpuSum += Number(m.cpu_percent || 0);
      ramSum += Number(m.memory_percent || 0);
      rxSum += Number(m.net_rx_kb || 0);
      txSum += Number(m.net_tx_kb || 0);
      mCnt++;
    }
  });
  const avgCpu = mCnt > 0 ? Math.round((cpuSum / mCnt) * 10) / 10 : 0;
  const avgRam = mCnt > 0 ? Math.round((ramSum / mCnt) * 10) / 10 : 0;
  const healthPct = total > 0 ? Math.round((online / total) * 100) : 100;

  document.getElementById('fleet-kpi-total').textContent = total;
  document.getElementById('fleet-kpi-health').textContent = `Skor Kesehatan: ${healthPct}%`;
  document.getElementById('fleet-kpi-online').textContent = `${online} / ${total}`;
  document.getElementById('fleet-kpi-offline').textContent = `${offline} offline`;
  document.getElementById('fleet-kpi-cpu-ram').textContent = `${avgCpu}% / ${avgRam}%`;
  document.getElementById('fleet-kpi-net').textContent = `${Math.round(rxSum * 10) / 10} / ${Math.round(txSum * 10) / 10} KB/s`;

  const atkEl = document.getElementById('fleet-kpi-attacks');
  if (underAtk > 0) {
    atkEl.className = 'text-xl font-black text-rose-400 font-mono mt-1 animate-pulse';
    atkEl.textContent = `${underAtk} NODE DISERANG`;
  } else {
    atkEl.className = 'text-2xl font-black text-emerald-400 font-mono mt-1';
    atkEl.textContent = 'AMAN';
  }
  if (state.lastFleetSweepAt) {
    document.getElementById('fleet-kpi-lastcheck').textContent = `Terakhir dicek: ${new Date(state.lastFleetSweepAt).toLocaleTimeString('id-ID')}`;
  }

  const q = (state.fleetSearchQuery || '').toLowerCase();

  // Render Per-Company Matrix Strip & Dropdown
  const companyMap = new Map();
  servers.forEach(s => {
    const comp = s.company_name || 'Internal Infrastructure';
    if (!companyMap.has(comp)) companyMap.set(comp, { name: comp, total: 0, online: 0, attacked: 0 });
    const c = companyMap.get(comp);
    c.total++;
    if (s.status === 'online') c.online++;
    if (s.is_under_attack) c.attacked++;
  });

  const matrixEl = document.getElementById('fleet-company-matrix');
  if (matrixEl) {
    const pills = [
      `<button onclick="setFleetCompanyFilter('all')" class="px-3 py-1.5 rounded-xl text-xs font-semibold border transition ${state.fleetCompanyFilter === 'all' ? 'bg-[#4F46E5] text-white border-[#4F46E5]' : 'bg-white text-slate-600 border-[#E5E9F2] hover:bg-slate-50'}">🏢 Semua Perusahaan (${servers.length})</button>`
    ];
    companyMap.forEach(c => {
      const active = state.fleetCompanyFilter === c.name;
      const pillStyle = c.attacked > 0
        ? (active ? 'bg-rose-600 text-white border-rose-500' : 'bg-rose-50 text-rose-700 border-rose-200 hover:bg-rose-100')
        : (active ? 'bg-[#4F46E5] text-white border-[#4F46E5]' : 'bg-white text-slate-600 border-[#E5E9F2] hover:bg-slate-50');
      const statusText = c.attacked > 0 ? `${c.attacked} DISERANG` : `${c.online}/${c.total} Online`;
      pills.push(`<button onclick="setFleetCompanyFilter('${safeHtml(c.name)}')" class="px-3 py-1.5 rounded-xl text-xs font-mono border transition ${pillStyle}">${safeHtml(c.name)} • ${statusText}</button>`);
    });
    matrixEl.innerHTML = pills.join('');
  }

  const compSelect = document.getElementById('fleet-company-select');
  if (compSelect) {
    const prevVal = state.fleetCompanyFilter || 'all';
    compSelect.innerHTML = '<option value="all">🏢 Semua Perusahaan</option>' + Array.from(companyMap.keys()).map(name => `<option value="${safeHtml(name)}">${safeHtml(name)}</option>`).join('');
    compSelect.value = companyMap.has(prevVal) ? prevVal : 'all';
  }

  const filtered = servers.filter(s => {
    const comp = s.company_name || 'Internal Infrastructure';
    if (state.fleetCompanyFilter !== 'all' && comp !== state.fleetCompanyFilter) return false;
    if (state.fleetFilterStatus === 'online' && s.status !== 'online') return false;
    if (state.fleetFilterStatus === 'offline' && s.status !== 'offline') return false;
    if (state.fleetFilterStatus === 'attack' && !s.is_under_attack) return false;
    if (q) {
      const hay = `${s.name} ${s.id} ${comp} ${s.public_ip || ''} ${s.private_ip || ''} ${s.target || ''} ${s.tags || ''} ${s.type}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  if (filtered.length === 0) {
    tbody.innerHTML = '<tr><td colspan="7" class="py-8 text-center text-slate-500">Tidak ada server yang cocok dengan filter saat ini.</td></tr>';
    return;
  }

  tbody.innerHTML = filtered.map(s => {
    const m = s.latest_metrics || {};
    const osInfo = s.os_info || {};
    const cpu = Number(m.cpu_percent || 0).toFixed(1);
    const ram = Number(m.memory_percent || 0).toFixed(1);
    const disk = Number(m.disk_percent || 0).toFixed(1);
    const rx = Number(m.net_rx_kb || 0).toFixed(1);
    const tx = Number(m.net_tx_kb || 0).toFixed(1);
    const hbText = s.last_heartbeat ? new Date(Number(s.last_heartbeat)).toLocaleTimeString('id-ID') : '-';
    const uptimeVal = s.uptime_percent !== undefined ? `${s.uptime_percent}%` : '100%';
    const osLabel = osInfo.platform ? `${osInfo.platform} (${osInfo.arch || '-'})` : (s.target || s.type);
    const compName = s.company_name || 'Internal Infrastructure';
    const pubIp = s.public_ip || '-';
    const lanIp = s.private_ip || '-';
    const clMode = (s.closed_loop_mode || 'AUTO').toUpperCase();
    const clBadge = clMode === 'AUTO'
      ? '<span class="px-1.5 py-0.5 rounded bg-cyan-950 text-cyan-300 border border-cyan-700/60 text-[10px] font-mono">AUTO SELF-HEAL</span>'
      : clMode === 'MANUAL'
        ? '<span class="px-1.5 py-0.5 rounded bg-amber-950 text-amber-300 border border-amber-700/60 text-[10px] font-mono">MANUAL</span>'
        : '<span class="px-1.5 py-0.5 rounded bg-slate-800 text-slate-300 text-[10px] font-mono">MONITOR</span>';

    const statusBadge = s.status === 'online'
      ? '<span class="px-2 py-0.5 rounded-full bg-emerald-950 text-emerald-400 border border-emerald-800 text-[10px] font-mono font-bold">● ONLINE</span>'
      : s.status === 'degraded'
        ? '<span class="px-2 py-0.5 rounded-full bg-amber-950 text-amber-400 border border-amber-800 text-[10px] font-mono font-bold">● DEGRADED</span>'
        : '<span class="px-2 py-0.5 rounded-full bg-slate-800 text-slate-400 border border-slate-700 text-[10px] font-mono">○ OFFLINE</span>';

    const secBadge = s.is_under_attack
      ? `<span class="px-2 py-0.5 rounded-md bg-rose-950 text-rose-300 border border-rose-700 text-[10px] font-bold animate-pulse">🚨 DISERANG LVL ${s.defense_level || 1}</span>`
      : '<span class="px-2 py-0.5 rounded-md bg-emerald-950/50 text-emerald-400 border border-emerald-800/40 text-[10px] font-mono">AMAN</span>';

    const installBtn = s.token
      ? `<button onclick="showServerInstallCommands('${safeHtml(s.id)}')" title="Perintah Install Agent" class="px-2 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-cyan-300 border border-slate-700"><i class="fa-solid fa-terminal"></i></button>`
      : '';
    const deleteBtn = s.id !== 'local-host'
      ? `<button onclick="deleteManagedServer('${safeHtml(s.id)}', event)" title="Hapus Server" class="px-2 py-1.5 rounded-lg bg-slate-800 hover:bg-rose-900/60 text-slate-400 hover:text-rose-300 border border-slate-700"><i class="fa-solid fa-trash-can"></i></button>`
      : '';

    return `
      <tr class="hover:bg-slate-50 transition ${s.is_under_attack ? 'bg-rose-50/70' : ''}">
        <td class="py-3 px-3">
          <div class="text-[10px] font-bold text-indigo-600 uppercase tracking-wide">${safeHtml(compName)} <span class="text-slate-400">(${safeHtml(s.environment || 'prod')})</span></div>
          <div class="font-bold text-slate-800">${safeHtml(s.name)}</div>
          <div class="text-[11px] font-mono text-slate-500">${safeHtml(s.id)} ${s.tags ? `• <span class="text-indigo-600">${safeHtml(s.tags)}</span>` : ''}</div>
        </td>
        <td class="py-3 px-3 font-mono text-[11px]">
          <div class="text-emerald-700 font-semibold">Pub: ${safeHtml(pubIp)}</div>
          <div class="text-slate-500">LAN: ${safeHtml(lanIp)} • ${safeHtml(osLabel)}</div>
        </td>
        <td class="py-3 px-3">
          <div class="flex items-center gap-1 flex-wrap">${statusBadge} ${clBadge}</div>
          <div class="text-[10px] font-mono text-slate-500 mt-1">Uptime: ${uptimeVal} | HB: ${hbText}</div>
        </td>
        <td class="py-3 px-3 font-mono text-[11px]">
          <div class="text-indigo-700">CPU: <strong>${cpu}%</strong> | RAM: <strong>${ram}%</strong></div>
          <div class="text-slate-500">Disk: ${disk}% | Latency: ${Number(m.response_time_ms || 0)}ms</div>
        </td>
        <td class="py-3 px-3 font-mono text-[11px]">
          <div class="text-emerald-700">RX: ${rx} KB/s</div>
          <div class="text-indigo-600">TX: ${tx} KB/s</div>
        </td>
        <td class="py-3 px-3">${secBadge}</td>
        <td class="py-3 px-3 text-right">
          <div class="inline-flex items-center gap-1.5">
            <button onclick="inspectRemoteServer('${safeHtml(s.id)}')" class="px-2.5 py-1.5 rounded-lg bg-[#ECEFFE] hover:bg-indigo-100 text-[#4348B5] border border-indigo-200 font-semibold flex items-center gap-1 transition">
              <i class="fa-solid fa-magnifying-glass-chart"></i> <span>Cek Kinerja</span>
            </button>
            <button onclick="switchTab('overview'); onGlobalNodeChange('${safeHtml(s.id)}')" title="Buka Grafik Netdata Node Ini" class="px-2 py-1.5 rounded-lg bg-slate-100 hover:bg-slate-200 text-slate-700 border border-slate-200">
              <i class="fa-solid fa-gauge-high"></i>
            </button>
            ${installBtn}${deleteBtn}
          </div>
        </td>
      </tr>
    `;
  }).join('');
}

function setFleetCompanyFilter(company) {
  state.fleetCompanyFilter = company || 'all';
  renderFleetDashboard();
}

async function bulkToggleFleetClosedLoop(mode) {
  const company = state.fleetCompanyFilter || 'all';
  try {
    const res = await authFetch('/api/fleet/policy', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ company_name: company, closed_loop_mode: mode })
    });
    const data = await res.json();
    if (!res.ok) {
      showToast('Gagal Update Mode', data.error || 'Akses ditolak.', 'danger');
      return;
    }
    await populateGlobalNodeSelector();
    showToast('Kebijakan Armada Diperbarui', `${data.updated_count} server diset ke mode ${mode} & akan tersinkronisasi otomatis ke agent.`, 'success');
  } catch (_) {
    showToast('Error', 'Gagal memperbarui kebijakan massal armada.', 'danger');
  }
}

function setFleetFilter(status) {
  state.fleetFilterStatus = status;
  ['all', 'online', 'attack', 'offline'].forEach(k => {
    const b = document.getElementById(`flt-btn-${k}`);
    if (!b) return;
    b.className = k === status
      ? 'px-3 py-1.5 rounded-xl text-xs font-semibold bg-[#4F46E5] text-white border border-[#4F46E5]'
      : 'px-3 py-1.5 rounded-xl text-xs font-medium bg-white text-slate-600 border border-[#E5E9F2] hover:bg-slate-50';
  });
  renderFleetDashboard();
}

function onFleetSearchChange(val) {
  state.fleetSearchQuery = val || '';
  renderFleetDashboard();
}

async function runFleetHealthSweep() {
  const icon = document.getElementById('icon-fleet-sweep');
  const btn = document.getElementById('btn-fleet-sweep');
  if (icon) icon.classList.add('fa-spin');
  if (btn) btn.disabled = true;
  try {
    const res = await authFetch('/api/fleet/check-all', { method: 'POST' });
    const data = await res.json();
    if (!res.ok) {
      showToast('Gagal Cek Armada', data.error || 'Autentikasi admin diperlukan.', 'danger');
      return;
    }
    state.serversList = data.servers || [];
    state.lastFleetSweepSummary = data.summary || null;
    state.lastFleetSweepAt = data.checked_at || Date.now();
    renderFleetCards(state.serversList);
    renderFleetDashboard(state.serversList);
    showToast(
      'Pengecekan Keseluruhan Selesai',
      `${data.summary.online}/${data.summary.total} server online (Skor Kesehatan: ${data.summary.overall_health_score}%).`,
      data.summary.under_attack > 0 ? 'warning' : 'success'
    );
  } catch (err) {
    showToast('Error', 'Gagal menjalankan pengecekan armada server.', 'danger');
  } finally {
    if (icon) icon.classList.remove('fa-spin');
    if (btn) btn.disabled = false;
  }
}

async function inspectRemoteServer(serverId) {
  if (!serverId) return;
  state.inspectedServerId = serverId;
  const modal = document.getElementById('modal-server-inspect');
  const icon = document.getElementById('icon-insp-refresh');
  if (modal) modal.classList.remove('hidden');
  if (icon) icon.classList.add('fa-spin');

  try {
    const res = await authFetch(`/api/servers/${encodeURIComponent(serverId)}/check`, { method: 'POST' });
    const data = await res.json();
    if (!res.ok) {
      showToast('Gagal Inspeksi', data.error || 'Autentikasi diperlukan.', 'danger');
      return;
    }
    renderServerInspectModal(data);
    populateGlobalNodeSelector();
  } catch (err) {
    showToast('Error', 'Gagal memeriksa server secara remote.', 'danger');
  } finally {
    if (icon) setTimeout(() => icon.classList.remove('fa-spin'), 400);
  }
}

function renderServerInspectModal(data) {
  const s = data.server || {};
  const m = data.latest_metrics || {};
  const os = s.os_info || {};

  document.getElementById('insp-title').textContent = s.name || s.id;
  document.getElementById('insp-subtitle').textContent = `ID: ${s.id} • Tipe: ${s.type} • Target: ${s.target || '-'} • Dicek: ${new Date(data.checked_at || Date.now()).toLocaleTimeString('id-ID')}`;

  const stBadge = document.getElementById('insp-status-badge');
  stBadge.className = s.status === 'online'
    ? 'text-[11px] font-mono px-2.5 py-0.5 rounded-full bg-emerald-950 text-emerald-400 border border-emerald-800 font-bold'
    : 'text-[11px] font-mono px-2.5 py-0.5 rounded-full bg-slate-800 text-slate-400 border border-slate-700';
  stBadge.textContent = (s.status || 'offline').toUpperCase();

  const defBadge = document.getElementById('insp-defense-badge');
  if (s.is_under_attack) {
    defBadge.className = 'text-[11px] font-mono px-2.5 py-0.5 rounded-full bg-rose-950 text-rose-300 border border-rose-700 animate-pulse font-bold';
    defBadge.textContent = `🚨 DISERANG (LEVEL ${s.defense_level || 1})`;
  } else {
    defBadge.className = 'text-[11px] font-mono px-2.5 py-0.5 rounded-full bg-emerald-950 text-emerald-400 border border-emerald-800';
    defBadge.textContent = 'AMAN (LEVEL 0)';
  }

  document.getElementById('insp-cpu').textContent = `${Number(m.cpu_percent || 0).toFixed(1)}%`;
  document.getElementById('insp-ram').textContent = `${Number(m.memory_percent || 0).toFixed(1)}%`;
  document.getElementById('insp-ram-detail').textContent = `${Number(m.memory_used_gb || 0).toFixed(1)} / ${Number(m.memory_total_gb || 0).toFixed(1)} GB`;
  document.getElementById('insp-disk').textContent = `${Number(m.disk_percent || 0).toFixed(1)}%`;
  document.getElementById('insp-latency').textContent = `Latency: ${Number(m.response_time_ms || 0)} ms`;
  document.getElementById('insp-net').textContent = `${Number(m.net_rx_kb || 0)} / ${Number(m.net_tx_kb || 0)} KB/s`;
  document.getElementById('insp-uptime').textContent = `Uptime: ${s.uptime_percent !== undefined ? s.uptime_percent : 100}%`;

  const hbStr = s.last_heartbeat ? new Date(Number(s.last_heartbeat)).toLocaleString('id-ID') : '-';
  document.getElementById('insp-os-strip').innerHTML = `
    <div><span class="text-slate-500 block">Hostname</span><strong class="text-slate-200 font-mono">${safeHtml(os.hostname || s.name)}</strong></div>
    <div><span class="text-slate-500 block">OS / Arsitektur</span><strong class="text-slate-200 font-mono">${safeHtml(os.platform || '-')} ${safeHtml(os.arch || '')}</strong></div>
    <div><span class="text-slate-500 block">CPU Cores</span><strong class="text-cyan-300 font-mono">${os.cpus || '-'} Core</strong></div>
    <div><span class="text-slate-500 block">Heartbeat Terakhir</span><strong class="text-slate-200 font-mono">${safeHtml(hbStr)}</strong></div>
  `;

  // Top Processes table
  const procs = Array.isArray(m.top_processes) ? m.top_processes : [];
  const pBody = document.getElementById('insp-processes-tbody');
  if (procs.length === 0) {
    pBody.innerHTML = '<tr><td colspan="4" class="py-4 text-center text-slate-500">Belum ada data proses dari server ini.</td></tr>';
  } else {
    pBody.innerHTML = procs.map(p => `
      <tr>
        <td class="py-1.5 text-slate-400">${safeHtml(p.pid)}</td>
        <td class="py-1.5 text-white font-semibold truncate max-w-[160px]">${safeHtml(p.name)}</td>
        <td class="py-1.5 text-right text-cyan-300">${Number(p.cpu_percent || 0).toFixed(1)}%</td>
        <td class="py-1.5 text-right text-purple-300">${Number(p.memory_percent || 0).toFixed(1)}%</td>
      </tr>
    `).join('');
  }

  // Mini Performance Chart
  const hist = data.history || [];
  const ctx = document.getElementById('chart-inspect-perf')?.getContext('2d');
  if (ctx) {
    if (state.charts.fleetInspectPerf) state.charts.fleetInspectPerf.destroy();
    state.charts.fleetInspectPerf = new Chart(ctx, {
      type: 'line',
      data: {
        labels: hist.map(h => new Date(Number(h.timestamp)).toLocaleTimeString('id-ID')),
        datasets: [
          { label: 'CPU %', data: hist.map(h => Number(h.cpu_percent || 0)), borderColor: '#06b6d4', backgroundColor: 'rgba(6,182,212,0.12)', fill: true, tension: 0.3 },
          { label: 'RAM %', data: hist.map(h => Number(h.memory_percent || 0)), borderColor: '#a855f7', backgroundColor: 'rgba(168,85,247,0.08)', fill: true, tension: 0.3 }
        ]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { labels: { color: '#cbd5e1', boxWidth: 10, font: { size: 10 } } } },
        scales: {
          x: { ticks: { color: '#64748b', maxTicksLimit: 6, font: { size: 9 } }, grid: { display: false } },
          y: { min: 0, max: 100, ticks: { color: '#64748b', font: { size: 9 } }, grid: { color: 'rgba(51,65,85,0.4)' } }
        }
      }
    });
  }

  // DDoS Incidents & Attackers on this server
  const incEl = document.getElementById('insp-ddos-summary');
  const incs = data.ddos_incidents || [];
  incEl.innerHTML = incs.length === 0
    ? '<div class="text-slate-500 py-2">Belum ada insiden serangan tercatat khusus untuk server ini.</div>'
    : incs.slice(0, 5).map(i => `
        <div class="p-2.5 rounded-xl bg-slate-900/70 border border-slate-800 flex items-center justify-between gap-2">
          <div class="min-w-0">
            <div class="font-bold text-slate-200 truncate">${safeHtml(i.attack_type)}</div>
            <div class="text-[10px] font-mono text-slate-400">${safeHtml(i.incident_id)} • Level ${i.mitigation_level} • ${new Date(Number(i.created_at)).toLocaleString('id-ID')}</div>
          </div>
          <span class="text-[10px] font-mono px-2 py-0.5 rounded bg-slate-800 text-cyan-300 shrink-0">${safeHtml(i.status)}</span>
        </div>
      `).join('');

  const attEl = document.getElementById('insp-attackers-list');
  const atts = data.attackers || [];
  attEl.innerHTML = atts.length === 0
    ? '<div class="text-slate-500">Tidak ada profil IP penyerang tercatat.</div>'
    : atts.slice(0, 6).map(a => `
        <div class="flex items-center justify-between bg-slate-900/50 px-2.5 py-1.5 rounded-lg border border-slate-800/80 font-mono">
          <span class="text-rose-300 font-bold">${safeHtml(a.ip_address)}</span>
          <span class="text-slate-400">${safeHtml(a.device_os)} • ${a.request_count} req</span>
        </div>
      `).join('');

  // Populate Closed-Loop Policy Editor
  const pol = s.defense_policy || {};
  const polComp = document.getElementById('insp-pol-company');
  if (polComp) {
    polComp.value = s.company_name || 'Internal Infrastructure';
    polComp.disabled = state.adminUser && state.adminUser.company_scope && state.adminUser.company_scope !== '*';
  }
  const polMode = document.getElementById('insp-pol-mode');
  if (polMode) polMode.value = (s.closed_loop_mode || 'AUTO').toUpperCase();
  const polFw = document.getElementById('insp-pol-fw');
  if (polFw) polFw.value = pol.firewall_mode || 'sandbox';
  const polRate = document.getElementById('insp-pol-rate');
  if (polRate) polRate.value = pol.rate_limit_per_10s || 20;
  const polTtl = document.getElementById('insp-pol-ttl');
  if (polTtl) polTtl.value = pol.block_ttl_sec || 45;
  const polPorts = document.getElementById('insp-pol-ports');
  if (polPorts) polPorts.value = Array.isArray(pol.protected_ports) ? pol.protected_ports.join(',') : '80,443,8080';
  const polWl = document.getElementById('insp-pol-whitelist');
  if (polWl) polWl.value = Array.isArray(pol.whitelist_ips) ? pol.whitelist_ips.join(', ') : '';
}

async function saveInspectServerPolicy() {
  const sid = state.inspectedServerId;
  if (!sid) return;
  const ports = (document.getElementById('insp-pol-ports')?.value || '80,443,8080')
    .split(',').map(p => parseInt(p.trim(), 10)).filter(p => p > 0 && p <= 65535);
  const whitelist = (document.getElementById('insp-pol-whitelist')?.value || '')
    .split(',').map(ip => ip.trim()).filter(Boolean);

  try {
    const res = await authFetch(`/api/servers/${encodeURIComponent(sid)}/policy`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        company_name: document.getElementById('insp-pol-company')?.value?.trim(),
        closed_loop_mode: document.getElementById('insp-pol-mode')?.value || 'AUTO',
        defense_policy: {
          firewall_mode: document.getElementById('insp-pol-fw')?.value || 'sandbox',
          rate_limit_per_10s: parseInt(document.getElementById('insp-pol-rate')?.value, 10) || 20,
          block_ttl_sec: parseInt(document.getElementById('insp-pol-ttl')?.value, 10) || 45,
          protected_ports: ports.length ? ports : [80, 443, 8080],
          whitelist_ips: whitelist
        }
      })
    });
    const data = await res.json();
    if (!res.ok) {
      showToast('Gagal Simpan Kebijakan', data.error || 'Akses ditolak.', 'danger');
      return;
    }
    await populateGlobalNodeSelector();
    showToast('Kebijakan Tersimpan', `Kebijakan closed-loop ${sid} disimpan & akan disinkronkan ke agent pada heartbeat berikutnya.`, 'success');
  } catch (_) {
    showToast('Error', 'Gagal memperbarui kebijakan closed-loop server.', 'danger');
  }
}

function closeInspectModal() {
  const modal = document.getElementById('modal-server-inspect');
  if (modal) modal.classList.add('hidden');
}

async function triggerInspectMitigation(level) {
  if (!state.inspectedServerId) return;
  const res = await authFetch('/api/ddos/mitigate', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ level, server_id: state.inspectedServerId })
  });
  if (res.ok) {
    showToast('Perintah Dikirim', `Mitigasi Level ${level} diantrekan/diterapkan pada ${state.inspectedServerId}.`, 'success');
    inspectRemoteServer(state.inspectedServerId);
  }
}

async function triggerInspectRecovery() {
  if (!state.inspectedServerId) return;
  const res = await authFetch('/api/ddos/recovery', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ server_id: state.inspectedServerId })
  });
  if (res.ok) {
    showToast('Recovery Dikirim', `Normalisasi Level 0 dikirim ke ${state.inspectedServerId}.`, 'info');
    inspectRemoteServer(state.inspectedServerId);
  }
}

function openAddServerModal() {
  const modal = document.getElementById('modal-add-server');
  const resultBox = document.getElementById('new-srv-result');
  if (resultBox) resultBox.classList.add('hidden');
  if (modal) modal.classList.remove('hidden');
}

function closeAddServerModal() {
  const modal = document.getElementById('modal-add-server');
  if (modal) modal.classList.add('hidden');
}

function toggleNewServerTargetInput() {
  const type = document.getElementById('new-srv-type')?.value;
  const wrap = document.getElementById('new-srv-target-wrap');
  if (wrap) {
    wrap.querySelector('label').textContent = type === 'agent'
      ? 'IP / URL Target (Opsional untuk Agent)'
      : 'URL / Host:Port Target Probe (Contoh: https://example.com)';
  }
}

function switchProvisioningTab(tab) {
  ['cli', 'service', 'cloud'].forEach(t => {
    const pane = document.getElementById(`prov-pane-${t}`);
    const btn = document.getElementById(`prov-tab-${t}`);
    if (pane) pane.classList.toggle('hidden', t !== tab);
    if (btn) {
      btn.className = t === tab
        ? 'px-2 py-1 rounded bg-cyan-600 text-white font-semibold'
        : 'px-2 py-1 rounded bg-slate-800 text-slate-300';
    }
  });
}

async function handleCreateServer(event) {
  event.preventDefault();
  const company_name = (document.getElementById('new-srv-company')?.value || '').trim() || 'Internal Infrastructure';
  const name = document.getElementById('new-srv-name').value.trim();
  const type = document.getElementById('new-srv-type').value;
  const environment = document.getElementById('new-srv-env')?.value || 'production';
  const closed_loop_mode = document.getElementById('new-srv-cl-mode')?.value || 'AUTO';
  const firewall_mode = document.getElementById('new-srv-fw-mode')?.value || 'sandbox';
  const ports = (document.getElementById('new-srv-ports')?.value || '80,443,8080')
    .split(',').map(p => parseInt(p.trim(), 10)).filter(p => p > 0 && p <= 65535);
  const tags = document.getElementById('new-srv-tags').value.trim();
  const target = document.getElementById('new-srv-target').value.trim();
  const btn = document.getElementById('btn-create-srv');

  btn.disabled = true;
  try {
    const res = await authFetch('/api/servers', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        company_name, name, type, environment, closed_loop_mode,
        defense_policy: { firewall_mode, protected_ports: ports.length ? ports : [80, 443, 8080] },
        tags, target
      })
    });
    const data = await res.json();
    if (!res.ok) {
      showToast('Gagal Menambah Server', data.error || 'Sesi admin tidak valid.', 'danger');
      return;
    }

    await populateGlobalNodeSelector();
    if (data.token) {
      await showServerInstallCommands(data.id);
    } else {
      closeAddServerModal();
    }
    document.getElementById('form-add-server').reset();
    showToast('Server Didaftarkan', `${data.name} (${data.company_name}) berhasil ditambahkan ke armada.`, 'success');
  } catch (err) {
    showToast('Error', 'Gagal mendaftarkan server baru.', 'danger');
  } finally {
    btn.disabled = false;
  }
}

async function showServerInstallCommands(serverId) {
  const srv = state.serversList.find(s => s.id === serverId);
  const baseUrl = (APP_CONFIG.API_BASE || window.location.origin).replace(/\/+$/, '');
  openAddServerModal();
  switchProvisioningTab('cli');
  document.getElementById('install-srv-title').textContent = `Provisioning Kit untuk "${srv ? srv.name : serverId}":`;
  document.getElementById('new-srv-result').classList.remove('hidden');

  try {
    const res = await authFetch(`/api/servers/${encodeURIComponent(serverId)}/provisioning`);
    if (res.ok) {
      const kit = await res.json();
      document.getElementById('cmd-install-linux').textContent = kit.install_linux;
      document.getElementById('cmd-install-win').textContent = kit.install_windows;
      document.getElementById('cmd-install-linux-svc').textContent = kit.install_linux_service;
      document.getElementById('cmd-install-win-svc').textContent = kit.install_windows_service;
      document.getElementById('cmd-cloud-init').textContent = kit.cloud_init_yaml;
      document.getElementById('cmd-docker-compose').textContent = kit.docker_compose_yaml;
      return;
    }
  } catch (_) {}

  if (srv && srv.token) {
    document.getElementById('cmd-install-linux').textContent = `curl -sSL "${baseUrl}/install.sh?token=${srv.token}&target_port=8080" | bash`;
    document.getElementById('cmd-install-win').textContent = `iwr "${baseUrl}/install.ps1?token=${srv.token}&target_port=8080" -UseBasicParsing | iex`;
  }
}

async function fetchTenantOperators() {
  const container = document.getElementById('tenant-operators-list');
  if (!container) return;
  try {
    const res = await authFetch('/api/auth/users');
    if (!res.ok) return;
    const users = await res.json();
    container.innerHTML = users.map(u => {
      const isMain = u.username === 'admin';
      const delBtn = !isMain
        ? `<button type="button" onclick="deleteOperatorUser('${safeHtml(u.username)}')" class="text-rose-400 hover:text-rose-300 font-semibold">Hapus</button>`
        : '<span class="text-slate-500">Utama</span>';
      return `
        <div class="flex items-center justify-between bg-slate-900/60 border border-slate-800 rounded-xl px-3 py-2 font-mono">
          <div>
            <span class="text-white font-bold">${safeHtml(u.username)}</span>
            <span class="text-slate-400"> • ${safeHtml(u.role)}</span>
            <span class="text-cyan-300"> • Perusahaan: ${safeHtml(u.company_scope || '*')}</span>
          </div>
          ${delBtn}
        </div>
      `;
    }).join('');
  } catch (_) {}
}

async function handleCreateOperatorUser(event) {
  event.preventDefault();
  const username = document.getElementById('op-username').value.trim();
  const password = document.getElementById('op-password').value;
  const company_scope = document.getElementById('op-company').value.trim();
  try {
    const res = await authFetch('/api/auth/users', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password, full_name: `IT Admin (${company_scope})`, role: 'company_admin', company_scope })
    });
    const data = await res.json();
    if (!res.ok) {
      showToast('Gagal Tambah Admin', data.error || 'Input tidak valid.', 'danger');
      return;
    }
    event.target.reset();
    fetchTenantOperators();
    showToast('Operator Dibuat', `Akun ${username} untuk ${company_scope} aktif.`, 'success');
  } catch (_) {
    showToast('Error', 'Gagal membuat operator perusahaan.', 'danger');
  }
}

async function deleteOperatorUser(username) {
  if (!confirm(`Hapus operator "${username}"?`)) return;
  const res = await authFetch(`/api/auth/users/${encodeURIComponent(username)}`, { method: 'DELETE' });
  if (res.ok) {
    fetchTenantOperators();
    showToast('Operator Dihapus', `Akun ${username} dicabut.`, 'info');
  }
}

async function deleteManagedServer(serverId, event) {
  if (event) event.stopPropagation();
  if (!confirm(`Hapus server "${serverId}" beserta riwayat metriknya?`)) return;
  try {
    const res = await authFetch(`/api/servers/${encodeURIComponent(serverId)}`, { method: 'DELETE' });
    if (res.ok) {
      if (state.selectedNodeId === serverId) state.selectedNodeId = 'all';
      await populateGlobalNodeSelector();
      syncNetdataNow();
      showToast('Server Dihapus', `Node ${serverId} dihapus dari armada.`, 'info');
    } else {
      const d = await res.json();
      showToast('Gagal Hapus', d.error || 'Autentikasi diperlukan.', 'danger');
    }
  } catch (err) {
    showToast('Error', 'Gagal menghapus server.', 'danger');
  }
}

async function copyTextCommand(elemId) {
  const txt = document.getElementById(elemId)?.textContent || '';
  if (!txt) return;
  try {
    await navigator.clipboard.writeText(txt);
    showToast('Disalin', 'Perintah instalasi disalin ke clipboard.', 'success');
  } catch (_) {}
}

function onGlobalNodeChange(nodeId) {
  state.selectedNodeId = nodeId;
  console.log('[Fleet] Target Node beralih ke:', nodeId);
  syncNetdataNow();
  loadNetdataHistory(state.selectedTimeRange);
  fetchDdosIntel();
  refreshAnsibleLogs();
  showToast('Node Berpindah', `Memantau telemetri target: ${nodeId === 'all' ? 'Seluruh Armada' : nodeId}`, 'info');
}

async function syncNetdataNow() {
  const icon = document.getElementById('icon-sync');
  if (icon) icon.classList.add('fa-spin');

  try {
    const nodeParam = state.selectedNodeId && state.selectedNodeId !== 'all' ? `?server_id=${state.selectedNodeId}` : '';
    const res = await fetch(apiUrl(`/api/netdata/live${nodeParam}`));
    const data = await res.json();
    if (data.success) {
      renderNetdataHostInfo(data.host_info);
      renderNetdataLiveTelemetry(data.telemetry);
    }
  } catch (err) {
    console.error('Error syncing Netdata:', err);
  } finally {
    if (icon) setTimeout(() => icon.classList.remove('fa-spin'), 600);
  }
}

async function fetchNetdataLiveMetrics() {
  if (state.activeTab !== 'overview' || !state.adminToken) return;
  try {
    const nodeParam = state.selectedNodeId && state.selectedNodeId !== 'all' ? `?server_id=${state.selectedNodeId}` : '';
    const res = await fetch(apiUrl(`/api/netdata/live${nodeParam}`));
    const data = await res.json();
    if (data.success) {
      renderNetdataLiveTelemetry(data.telemetry);
    }
  } catch (err) {
    // Fail silently on polling
  }
}

function renderNetdataHostInfo(info) {
  if (!info) return;
  const headerHost = document.getElementById('header-target-host');
  if (headerHost) headerHost.textContent = `${info.hostname}`;
  const ndHost = document.getElementById('nd-hostname');
  if (ndHost) ndHost.textContent = info.hostname;
  const ndBadge = document.getElementById('nd-connection-badge');
  if (ndBadge) {
    if (info.online && info.remote_agent) {
      ndBadge.className = 'text-xs font-normal px-2.5 py-1 rounded-lg bg-cyan-950/70 text-cyan-300 border border-cyan-700/70 font-mono';
      ndBadge.textContent = 'ONLINE (REMOTE AGENT)';
    } else if (info.online) {
      ndBadge.className = 'text-xs font-normal px-2.5 py-1 rounded-lg bg-emerald-950/60 text-emerald-400 border border-emerald-800/60 font-mono';
      ndBadge.textContent = 'ONLINE';
    } else {
      ndBadge.className = 'text-xs font-normal px-2.5 py-1 rounded-lg bg-amber-950/60 text-amber-400 border border-amber-800/60 font-mono';
      ndBadge.textContent = 'OFFLINE (CLOUD / AGENT UNREACHABLE)';
    }
  }
  const ndTargetUrl = document.getElementById('nd-target-url');
  if (ndTargetUrl) {
    const activeServer = state.serversList.find(s => s.id === state.selectedNodeId);
    ndTargetUrl.textContent = activeServer ? (activeServer.netdata_url || activeServer.target) : 'http://localhost:19999';
  }
  document.getElementById('nd-os-name').textContent = `${info.os_name} ${info.os_version}`;
  document.getElementById('nd-kernel-info').textContent = info.kernel || '-';
  document.getElementById('nd-cores-info').textContent = info.cores_total > 0 ? `${info.cores_total} Core (${info.hostname})` : '0 Core (Offline)';
  document.getElementById('nd-ram-total').textContent = `${info.ram_total_gb} GB RAM Total`;
  document.getElementById('nd-version-tag').textContent = info.online ? `${info.version} (1-sec sampling)` : 'Netdata Offline (Metrik Real Nonaktif di Cloud)';
}

function renderNetdataLiveTelemetry(telemetry) {
  if (!telemetry) return;

  // CPU
  const cpu = telemetry.cpu || { total: 0, user: 0, system: 0, softirq: 0 };
  document.getElementById('nd-cpu-val').textContent = `${cpu.total}%`;
  document.getElementById('nd-cpu-bar').style.width = `${Math.min(100, Math.max(0, cpu.total))}%`;
  document.getElementById('nd-cpu-user').textContent = `${cpu.user}%`;
  document.getElementById('nd-cpu-sys').textContent = `${cpu.system}%`;
  document.getElementById('nd-cpu-softirq').textContent = `${cpu.softirq}%`;

  // Memory
  const ram = telemetry.ram || { percent: 0, used_gb: 0, total_gb: 0, free_gb: 0 };
  document.getElementById('nd-ram-val').textContent = `${ram.percent}%`;
  document.getElementById('nd-ram-bar').style.width = `${Math.min(100, Math.max(0, ram.percent))}%`;
  document.getElementById('nd-ram-used-num').textContent = `${ram.used_gb} GB`;
  document.getElementById('nd-ram-free-num').textContent = `${ram.free_gb} GB`;
  document.getElementById('nd-ram-used-detail').textContent = `Used: ${ram.used_gb} GB | Free: ${ram.free_gb} GB`;

  // Network
  const net = telemetry.net || { rx_kbps: 0, tx_kbps: 0 };
  document.getElementById('nd-net-rx').textContent = `${net.rx_kbps.toLocaleString()} KB/s`;
  document.getElementById('nd-net-tx').textContent = `${net.tx_kbps.toLocaleString()} KB/s`;

  // Alarms
  const alarms = telemetry.active_alarms || [];
  const countBadge = document.getElementById('nd-alarms-count-badge');
  const summaryBox = document.getElementById('nd-alarms-summary');
  const statusLabel = document.getElementById('nd-alarm-status');

  if (telemetry.online === false) {
    countBadge.className = 'px-2 py-0.5 rounded-full text-[10px] font-mono bg-amber-950 text-amber-400 border border-amber-800';
    countBadge.textContent = 'Offline';
    statusLabel.innerHTML = `<i class="fa-solid fa-plug-circle-xmark text-xs text-amber-400"></i> <span class="text-amber-400">Netdata Agent Offline / Unreachable dari Cloud</span>`;
    summaryBox.innerHTML = `
      <div class="flex items-center gap-2 text-amber-400/90 font-medium text-xs">
        <i class="fa-solid fa-cloud text-sm"></i>
        <span>Menunggu koneksi Netdata lokal (:19999) — tidak menampilkan metrik acak</span>
      </div>
    `;
    return;
  }

  const criticals = alarms.filter(a => a.status === 'CRITICAL');
  if (criticals.length > 0) {
    countBadge.className = 'px-2 py-0.5 rounded-full text-[10px] font-mono bg-rose-950 text-rose-400 border border-rose-800 animate-pulse font-bold';
    countBadge.textContent = `${criticals.length} CRITICAL`;
    statusLabel.innerHTML = `<i class="fa-solid fa-triangle-exclamation text-xs text-rose-400"></i> <span class="text-rose-400">Serangan Terdeteksi (${criticals.length} Alarm)</span>`;

    summaryBox.innerHTML = criticals.map(a => `
      <div class="text-[11px] font-mono text-rose-300 flex items-center justify-between">
        <span class="truncate max-w-[200px]">${a.name}</span>
        <span class="bg-rose-900/60 px-1.5 py-0.5 rounded">${a.value || 'CRITICAL'}</span>
      </div>
    `).join('');
  } else {
    countBadge.className = 'px-2 py-0.5 rounded-full text-[10px] font-mono bg-emerald-950 text-emerald-400 border border-emerald-800';
    countBadge.textContent = '0 Critical';
    statusLabel.innerHTML = `<i class="fa-solid fa-circle-check text-xs text-emerald-400"></i> <span class="text-emerald-400">Normal (Semua Metrik Aman)</span>`;
    summaryBox.innerHTML = `
      <div class="flex items-center gap-2 text-emerald-400 font-semibold text-xs">
        <i class="fa-solid fa-shield-heart text-sm"></i>
        <span>Seluruh threshold lalu lintas dalam batas wajar</span>
      </div>
    `;
  }
}

// -------------------------------------------------------------------
// TIME RANGE SCRUBBER (-5m, -15m, -1h, -6h, -24h)
// -------------------------------------------------------------------
function switchTimeRange(seconds) {
  state.selectedTimeRange = seconds;
  const ranges = [-300, -900, -3600, -21600, -86400];

  ranges.forEach(r => {
    const btn = document.getElementById(`btn-range-${Math.abs(r)}`);
    if (btn) {
      if (r === seconds) {
        btn.className = 'px-2.5 py-1 rounded-lg text-xs font-semibold bg-[#4F46E5] text-white transition';
      } else {
        btn.className = 'px-2.5 py-1 rounded-lg text-xs font-medium text-slate-500 hover:text-slate-800 transition';
      }
    }
  });

  loadNetdataHistory(seconds);
}

async function loadNetdataHistory(afterSeconds) {
  try {
    const nodeParam = state.selectedNodeId && state.selectedNodeId !== 'all' ? `&server_id=${state.selectedNodeId}` : '';
    const [cpuRes, netRes] = await Promise.all([
      fetch(apiUrl(`/api/netdata/history?chart=system.cpu&after=${afterSeconds}&points=40${nodeParam}`)),
      fetch(apiUrl(`/api/netdata/history?chart=system.net&after=${afterSeconds}&points=40${nodeParam}`))
    ]);

    const cpuData = await cpuRes.json();
    const netData = await netRes.json();

    updateNetdataCpuChart(cpuData);
    updateNetdataNetChart(netData);
  } catch (err) {
    console.error('Failed to load Netdata history charts:', err);
  }
}

// -------------------------------------------------------------------
// CLOSED-LOOP MODE TOGGLE (AUTO vs MANUAL)
// -------------------------------------------------------------------
async function toggleClosedLoopMode() {
  const newMode = state.closedLoopMode === 'auto' ? 'manual' : 'auto';
  try {
    const res = await authFetch('/api/ddos/mode', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mode: newMode })
    });
    const result = await res.json();
    if (res.ok && result.success) {
      updateModeUI(result.mode);
      showToast('Mode Diperbarui', result.message, 'success');
    } else {
      showToast('Akses Ditolak', result.error || 'Autentikasi admin diperlukan.', 'danger');
    }
  } catch (err) {
    showToast('Error', 'Gagal mengubah mode Closed-Loop.', 'danger');
  }
}

function updateModeUI(mode) {
  state.closedLoopMode = mode;
  const btn = document.getElementById('btn-toggle-mode');
  const textState = document.getElementById('text-mode-state');
  const bannerPill = document.getElementById('banner-mode-pill');

  if (mode === 'auto') {
    btn.className = 'px-3 py-1.5 rounded-xl text-xs font-semibold flex items-center gap-1.5 transition border bg-emerald-50 border-emerald-200 text-emerald-700 hover:bg-emerald-100 shadow-sm';
    textState.textContent = 'CLOSED-LOOP OTOMATIS';
    bannerPill.className = 'text-xs font-mono px-2.5 py-0.5 bg-emerald-50 text-emerald-700 border border-emerald-200 rounded-full';
    bannerPill.textContent = 'Mode: OTOMATIS';
  } else {
    btn.className = 'px-3 py-1.5 rounded-xl text-xs font-semibold flex items-center gap-1.5 transition border bg-amber-50 border-amber-200 text-amber-700 hover:bg-amber-100 shadow-sm';
    textState.textContent = 'MANUAL OVERRIDE';
    bannerPill.className = 'text-xs font-mono px-2.5 py-0.5 bg-amber-50 text-amber-700 border border-amber-200 rounded-full';
    bannerPill.textContent = 'Mode: MANUAL OVERRIDE';
  }
}

// -------------------------------------------------------------------
// ATTACKER INTEL & DEVICE FORENSICS
// -------------------------------------------------------------------
async function fetchDdosIntel() {
  try {
    const [statsRes, deviceRes, hourlyRes] = await Promise.all([
      fetch(apiUrl('/api/ddos/stats')),
      fetch(apiUrl('/api/ddos/device-stats')),
      fetch(apiUrl('/api/ddos/hourly-stats'))
    ]);

    const stats = await statsRes.json();
    const deviceStats = await deviceRes.json();
    const hourlyStats = await hourlyRes.json();

    renderDdosKpiStats(stats, deviceStats);
    renderDeviceDistributionChart(deviceStats);
    renderHourlyAttacksChart(hourlyStats);
    fetchAttackersTable();
  } catch (err) {
    console.error('Failed to fetch DDoS Threat Intel:', err);
  }
}

function renderDdosKpiStats(stats, deviceStats) {
  // KPI Cards
  document.getElementById('stat-ddos-total-incidents').textContent = (stats.total_incidents || 0).toLocaleString();
  document.getElementById('stat-ddos-blocked-attackers').textContent = (stats.total_attackers_blocked || 0).toLocaleString();
  
  // Top Device
  if (deviceStats && deviceStats.distribution && deviceStats.distribution.length > 0) {
    const top = deviceStats.distribution[0];
    document.getElementById('stat-ddos-top-device').textContent = top.os || 'Windows 11';
    document.getElementById('stat-ddos-device-percent').textContent = `${top.percentage}% dari seluruh serangan`;
  }

  // Active Mitigation Level
  const lvl = stats.current_defense_level || 0;
  document.getElementById('stat-ddos-active-level').textContent = `Level ${lvl}`;
  const descEl = document.getElementById('stat-ddos-active-level-desc');

  const pill = document.getElementById('ddos-status-pill');
  const badgeLevel = document.getElementById('badge-ddos-level');

  if (lvl === 0) {
    pill.className = 'px-4 py-2.5 rounded-2xl bg-emerald-950/70 border border-emerald-800 text-emerald-400 flex items-center gap-2.5 text-sm font-bold shadow-lg';
    pill.innerHTML = `<span class="w-3 h-3 rounded-full bg-emerald-400 animate-ping"></span><span>STATUS: NORMAL (LEVEL 0)</span>`;
    descEl.textContent = 'Pertahanan Pasif Normal';
    badgeLevel.classList.add('hidden');
  } else if (lvl === 1) {
    pill.className = 'px-4 py-2.5 rounded-2xl bg-cyan-950/70 border border-cyan-800 text-cyan-300 flex items-center gap-2.5 text-sm font-bold shadow-lg';
    pill.innerHTML = `<span class="w-3 h-3 rounded-full bg-cyan-400 animate-ping"></span><span>MITIGASI: LEVEL 1 (L3 RATE-LIMIT)</span>`;
    descEl.textContent = 'IPTables ICMP Rate-Limit Aktif';
    badgeLevel.textContent = 'L1';
    badgeLevel.classList.remove('hidden');
  } else if (lvl === 2) {
    pill.className = 'px-4 py-2.5 rounded-2xl bg-rose-950/70 border border-rose-800 text-rose-300 flex items-center gap-2.5 text-sm font-bold shadow-lg';
    pill.innerHTML = `<span class="w-3 h-3 rounded-full bg-rose-400 animate-ping"></span><span>MITIGASI: LEVEL 2 (SYN DROP)</span>`;
    descEl.textContent = 'Kernel ipset Dropping SYN Malicious IPs';
    badgeLevel.textContent = 'L2';
    badgeLevel.classList.remove('hidden');
  } else if (lvl === 3) {
    pill.className = 'px-4 py-2.5 rounded-2xl bg-purple-950/70 border border-purple-800 text-purple-300 flex items-center gap-2.5 text-sm font-bold shadow-lg animate-pulse';
    pill.innerHTML = `<span class="w-3 h-3 rounded-full bg-purple-400 animate-ping"></span><span>MITIGASI: LEVEL 3 (L7 THROTTLE)</span>`;
    descEl.textContent = 'Nginx Dynamic Throttling & Self-Healing Active';
    badgeLevel.textContent = 'L3';
    badgeLevel.classList.remove('hidden');
  }
}

async function fetchAttackersTable() {
  try {
    const params = new URLSearchParams();
    if (state.selectedNodeId && state.selectedNodeId !== 'all') params.append('server_id', state.selectedNodeId);
    if (state.selectedOsFilter !== 'all') params.append('os', state.selectedOsFilter);
    if (state.searchQuery.trim().length > 0) params.append('search', state.searchQuery.trim());
    params.append('limit', 100);

    const res = await authFetch(`/api/ddos/attackers?${params.toString()}`);
    const attackers = await res.json();
    renderAttackersTable(attackers);
  } catch (err) {
    console.error('Error fetching attackers table:', err);
  }
}

function renderAttackersTable(attackers) {
  const tbody = document.getElementById('attackers-table-body');
  if (!attackers || attackers.length === 0) {
    tbody.innerHTML = `
      <tr>
        <td colspan="9" class="py-12 text-center text-slate-500 font-sans">
          <i class="fa-solid fa-shield-check text-3xl text-emerald-500 mb-3 block"></i>
          Sistem dalam status aman. Tidak ada profil penyerang yang cocok dengan kriteria filter.
        </td>
      </tr>
    `;
    return;
  }

  tbody.innerHTML = attackers.map(a => {
    // OS Badge Styling
    let badgeClass = 'badge-os badge-windows';
    let iconClass = 'fa-brands fa-windows text-sky-400';
    const osName = a.device_os || 'Windows 11';

    if (osName.includes('Linux') || osName.includes('Ubuntu')) {
      badgeClass = 'badge-os badge-linux';
      iconClass = 'fa-brands fa-linux text-amber-400';
    } else if (osName.includes('macOS') || osName.includes('Mac')) {
      badgeClass = 'badge-os badge-macos';
      iconClass = 'fa-brands fa-apple text-purple-400';
    } else if (osName.includes('Android')) {
      badgeClass = 'badge-os badge-android';
      iconClass = 'fa-brands fa-android text-emerald-400';
    } else if (osName.includes('Bot') || osName.includes('Script') || osName.includes('hping') || osName.includes('LOIC')) {
      badgeClass = 'badge-os badge-bot';
      iconClass = 'fa-solid fa-robot text-rose-400';
    }

    // Country Flag Emoji Helper
    const flag = getFlagEmoji(a.country_code);

    // Relative Time calculation
    const elapsedMinutes = Math.max(0, Math.round((Date.now() - a.created_at) / 60000));
    const relTime = elapsedMinutes < 1 ? 'Baru saja' : `${elapsedMinutes} mnt lalu`;

    return `
      <tr class="hover:bg-slate-800/40 transition">
        <td class="py-3 px-4 text-slate-200">
          <div class="font-bold text-xs text-white">${a.day_name || 'Rabu'}</div>
          <div class="text-[11px] text-slate-400 font-sans">${a.attack_date || '-'}</div>
        </td>
        <td class="py-3 px-4">
          <div class="font-bold text-rose-300 font-mono text-xs">${a.attack_time || '-'}</div>
          <span class="text-[10px] text-slate-500 font-sans">${relTime}</span>
        </td>
        <td class="py-3 px-4 font-bold text-white flex items-center gap-1.5 pt-4">
          <i class="fa-solid fa-ban text-rose-500 text-xs"></i>
          <span class="text-rose-400 font-mono">${a.ip_address}</span>
        </td>
        <td class="py-3 px-4">
          <span class="${badgeClass}">
            <i class="${iconClass}"></i> <span>${osName}</span>
          </span>
        </td>
        <td class="py-3 px-4">
          <span class="px-2 py-0.5 rounded-md bg-slate-900 border border-slate-700/80 text-cyan-300 font-mono text-[11px] font-semibold">
            Port ${a.target_port || 80}
          </span>
        </td>
        <td class="py-3 px-4 font-sans text-xs">
          <div class="text-slate-200 font-medium flex items-center gap-1">
            <span>${flag}</span> <span>${a.country || 'Unknown'}</span>
          </div>
          <div class="text-[10px] text-slate-400 truncate max-w-[160px]" title="${a.asn_org || a.isp}">
            ${a.asn_number || ''} ${a.asn_org || a.isp || ''}
          </div>
        </td>
        <td class="py-3 px-4 text-amber-300 font-sans text-xs font-medium">
          ${a.attack_vector || 'HTTP Flood'}
        </td>
        <td class="py-3 px-4 text-right text-white font-mono font-bold text-xs">
          ${(a.request_count || 1).toLocaleString()}
        </td>
        <td class="py-3 px-4 text-center">
          <span class="px-2 py-0.5 rounded text-[10px] font-bold font-mono bg-rose-950 text-rose-300 border border-rose-800">
            ${a.action_taken || 'BLOCKED_IPSET'}
          </span>
        </td>
      </tr>
    `;
  }).join('');
}

function getFlagEmoji(countryCode) {
  if (!countryCode || countryCode === 'XX') return '🌐';
  const codePoints = countryCode
    .toUpperCase()
    .split('')
    .map(char => 127397 + char.charCodeAt(0));
  return String.fromCodePoint(...codePoints);
}

// OS Filter buttons
function filterByOs(osType) {
  state.selectedOsFilter = osType;
  const osButtons = ['all', 'Windows', 'Linux', 'macOS', 'Android', 'Bot'];

  osButtons.forEach(os => {
    const btn = document.getElementById(`btn-os-${os}`);
    if (btn) {
      if (os === osType) {
        btn.className = 'px-2.5 py-1 rounded-lg text-xs font-semibold bg-cyan-600 text-white transition';
      } else {
        btn.className = 'px-2.5 py-1 rounded-lg text-xs font-medium text-slate-400 hover:text-white bg-slate-900 border border-slate-800 transition';
      }
    }
  });

  fetchAttackersTable();
}

let searchTimer = null;
function handleAttackerSearch(event) {
  clearTimeout(searchTimer);
  searchTimer = setTimeout(() => {
    state.searchQuery = event.target.value;
    fetchAttackersTable();
  }, 250);
}

// -------------------------------------------------------------------
// FORENSIC DATA EXPORT (CSV / JSON)
// -------------------------------------------------------------------
function exportForensicLogs(format = 'csv') {
  showToast('Mengunduh Laporan', `Menyiapkan berkas forensik .${format.toUpperCase()}...`, 'info');
  const url = apiUrl(`/api/ddos/export?format=${format}`);
  
  const a = document.createElement('a');
  a.href = url;
  a.download = `forensik_penyerang_ddos.${format}`;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
}

// -------------------------------------------------------------------
// SIMULATION & DEFENSE RESET (REQUIRES AUTH)
// -------------------------------------------------------------------
async function simulateDdosAttack() {
  try {
    showToast('Memulai Simulasi', 'Menginjeksi skenario serangan multi-perangkat...', 'info');
    const res = await authFetch('/api/ddos/simulate', { method: 'POST' });
    const data = await res.json();
    if (res.ok && data.success) {
      showToast('Simulasi Berhasil!', `Insiden ${data.incident_id} terdeteksi. 6 IP penyerang heterogen diisolasi.`, 'success');
      fetchDdosIntel();
      refreshAnsibleLogs();
    } else if (res.status === 403 && data.simulation_disabled) {
      showToast('Mode Data Real Aktif', data.error, 'warning');
    } else {
      showToast('Akses Ditolak', data.error || 'Sesi admin tidak valid. Silakan login kembali.', 'danger');
    }
  } catch (err) {
    showToast('Error', 'Gagal memicu simulasi serangan.', 'danger');
  }
}

async function resetDdosDefense() {
  try {
    const targetServer = state.selectedNodeId || 'local-host';
    const res = await authFetch('/api/ddos/recovery', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ server_id: targetServer })
    });
    const data = await res.json();
    if (res.ok && data.success) {
      showToast('Pertahanan Dinormalkan', `Seluruh rule sementara dibersihkan pada [${targetServer}]. Status kembali ke Level 0.`, 'success');
      fetchDdosIntel();
      refreshAnsibleLogs();
    } else {
      showToast('Akses Ditolak', data.error || 'Sesi admin tidak valid.', 'danger');
    }
  } catch (err) {
    showToast('Error', 'Gagal mereset pertahanan.', 'danger');
  }
}

// -------------------------------------------------------------------
// 3-LEVEL MITIGATION CONTROL PANEL (REQUIRES AUTH)
// -------------------------------------------------------------------
async function triggerManualMitigation(level) {
  try {
    const targetServer = state.selectedNodeId || 'local-host';
    showToast('Mengeksekusi Playbook', `Menjalankan remedi mitigasi Level ${level} via Ansible pada node [${targetServer}]...`, 'info');
    const res = await authFetch('/api/ddos/mitigate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ level, server_id: targetServer })
    });
    const data = await res.json();
    if (res.ok && data.success) {
      showToast('Mitigasi Berhasil!', `Level ${level} aktif pada node [${targetServer}]. Playbook ${data.mitigation.playbook} selesai.`, 'success');
      fetchDdosIntel();
      refreshAnsibleLogs();
    } else {
      showToast('Akses Ditolak', data.error || 'Autentikasi admin diperlukan.', 'danger');
    }
  } catch (err) {
    showToast('Error', 'Gagal mengeksekusi mitigasi.', 'danger');
  }
}

async function triggerRecoveryLoop() {
  await resetDdosDefense();
}

async function refreshAnsibleLogs() {
  try {
    const res = await fetch(apiUrl('/api/ddos/logs'));
    const logs = await res.json();
    const container = document.getElementById('ansible-terminal-log');

    if (!logs || logs.length === 0) {
      container.innerHTML = `<div class="text-slate-500">Belum ada aktivitas Ansible yang tercatat. Sistem siap memitigasi.</div>`;
      return;
    }

    container.innerHTML = logs.map(l => {
      let color = 'text-slate-300';
      if (l.level === 1) color = 'text-cyan-400';
      else if (l.level === 2) color = 'text-rose-400';
      else if (l.level === 3) color = 'text-purple-400';
      else if (l.level === 0) color = 'text-emerald-400';

      return `
        <div class="flex items-start gap-2">
          <span class="text-slate-500 font-mono text-[11px] whitespace-nowrap">[${l.timeStr}]</span>
          <span class="${color} font-mono text-xs leading-relaxed">${escapeHtml(l.message)}</span>
        </div>
      `;
    }).join('');
  } catch (err) {
    console.error('Error fetching Ansible logs:', err);
  }
}

// -------------------------------------------------------------------
// INCIDENTS HISTORY
// -------------------------------------------------------------------
async function fetchIncidentsHistory() {
  try {
    const res = await authFetch('/api/ddos/incidents?limit=25');
    const incidents = await res.json();
    const tbody = document.getElementById('incidents-history-table-body');

    if (!incidents || incidents.length === 0) {
      tbody.innerHTML = `<tr><td colspan="7" class="py-10 text-center text-slate-500 font-sans">Belum ada riwayat insiden tercatat.</td></tr>`;
      return;
    }

    tbody.innerHTML = incidents.map(inc => {
      let lvlBadge = '<span class="px-2 py-0.5 rounded text-[10px] bg-cyan-950 text-cyan-400 border border-cyan-800">Level 1</span>';
      if (inc.mitigation_level === 2) {
        lvlBadge = '<span class="px-2 py-0.5 rounded text-[10px] bg-rose-950 text-rose-400 border border-rose-800 font-bold">Level 2 (ipset)</span>';
      } else if (inc.mitigation_level === 3) {
        lvlBadge = '<span class="px-2 py-0.5 rounded text-[10px] bg-purple-950 text-purple-400 border border-purple-800 font-bold">Level 3 (Self-Heal)</span>';
      }

      const statusBadge = inc.status === 'SELF_HEALED'
        ? `<span class="text-emerald-400 font-semibold"><i class="fa-solid fa-circle-check mr-1"></i> Self-Healed</span>`
        : `<span class="text-rose-400 font-bold animate-pulse"><i class="fa-solid fa-triangle-exclamation mr-1"></i> Active</span>`;

      return `
        <tr class="hover:bg-slate-800/40 transition">
          <td class="py-3 px-6 text-white font-bold font-mono">${inc.incident_id}</td>
          <td class="py-3 px-6 text-slate-300 font-sans">${inc.attack_type}</td>
          <td class="py-3 px-6">${lvlBadge}</td>
          <td class="py-3 px-6 text-purple-300 font-mono">${inc.confidence_score}%</td>
          <td class="py-3 px-6 font-sans">${statusBadge}</td>
          <td class="py-3 px-6 text-slate-300 font-mono">${inc.attackers ? inc.attackers.length : 0} IP</td>
          <td class="py-3 px-6 text-slate-400 font-sans">${new Date(inc.created_at).toLocaleString('id-ID')}</td>
        </tr>
      `;
    }).join('');
  } catch (err) {
    console.error('Error fetching incidents:', err);
  }
}

// -------------------------------------------------------------------
// SETTINGS
// -------------------------------------------------------------------
async function fetchSettings() {
  try {
    const res = await fetch(apiUrl('/api/settings'));
    const cfg = await res.json();
    if (cfg.netdata_host) document.getElementById('setting-netdata-host').value = cfg.netdata_host;
    if (cfg.telegram_bot_token) document.getElementById('setting-tg-token').value = cfg.telegram_bot_token;
    if (cfg.telegram_chat_id) document.getElementById('setting-tg-chatid').value = cfg.telegram_chat_id;
    if (cfg.discord_webhook_url) document.getElementById('setting-discord-url').value = cfg.discord_webhook_url;
    if (cfg.closed_loop_mode) updateModeUI(cfg.closed_loop_mode);
  } catch (err) {
    console.error('Failed to fetch settings:', err);
  }
}

async function saveAllSettings() {
  const payload = {
    netdata_host: document.getElementById('setting-netdata-host').value.trim(),
    telegram_bot_token: document.getElementById('setting-tg-token').value.trim(),
    telegram_chat_id: document.getElementById('setting-tg-chatid').value.trim(),
    discord_webhook_url: document.getElementById('setting-discord-url').value.trim()
  };

  try {
    const res = await authFetch('/api/settings', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });
    const result = await res.json();
    if (res.ok && result.message) {
      showToast('Berhasil', 'Pengaturan berhasil disimpan ke basis data.', 'success');
    } else {
      showToast('Akses Ditolak', result.error || 'Autentikasi admin diperlukan.', 'danger');
    }
  } catch (err) {
    showToast('Error', 'Gagal menyimpan pengaturan.', 'danger');
  }
}

async function testNotificationAlert() {
  try {
    showToast('Mengirim Notifikasi Uji Coba...', 'Menghubungi Telegram & Discord Webhook...', 'info');
    const res = await fetch(apiUrl('/api/alerts/test'), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        telegram_token: document.getElementById('setting-tg-token').value.trim(),
        telegram_chat_id: document.getElementById('setting-tg-chatid').value.trim(),
        discord_url: document.getElementById('setting-discord-url').value.trim()
      })
    });
    const result = await res.json();
    if (result.telegram || result.discord) {
      showToast('Terkirim!', `Notifikasi berhasil dikirim (Telegram: ${result.telegram ? 'OK' : 'No'}, Discord: ${result.discord ? 'OK' : 'No'})`, 'success');
    } else {
      showToast('Gagal', result.errors ? result.errors.join(', ') : 'Periksa kembali Token atau URL Webhook Anda.', 'danger');
    }
  } catch (err) {
    showToast('Error', 'Gagal menguji notifikasi.', 'danger');
  }
}

// -------------------------------------------------------------------
// CHART.JS INITIALIZATION & UPDATES
// -------------------------------------------------------------------
function initThemeCharts() {
  Chart.defaults.color = '#64748b';
  Chart.defaults.font.family = "'Inter', sans-serif";
  Chart.defaults.font.size = 11;
  Chart.defaults.borderColor = '#e2e8f0';

  // 1. Netdata CPU Chart (ThingsBoard clean dual/multi sharp line style)
  const ctxNdCpu = document.getElementById('chart-netdata-cpu').getContext('2d');
  state.charts.netdataCpu = new Chart(ctxNdCpu, {
    type: 'line',
    data: {
      labels: [],
      datasets: [
        {
          label: 'User Space (%)',
          data: [],
          borderColor: '#5c6bc0',
          backgroundColor: 'rgba(92, 107, 192, 0.08)',
          fill: true,
          tension: 0.15,
          borderWidth: 2,
          pointRadius: 2,
          pointBackgroundColor: '#5c6bc0'
        },
        {
          label: 'System Kernel (%)',
          data: [],
          borderColor: '#334155',
          backgroundColor: 'rgba(51, 65, 85, 0.04)',
          fill: false,
          tension: 0.15,
          borderWidth: 1.8,
          pointRadius: 1.5,
          pointBackgroundColor: '#334155'
        },
        {
          label: 'SoftIRQ (Traffic) (%)',
          data: [],
          borderColor: '#e11d48',
          backgroundColor: 'rgba(225, 29, 72, 0.08)',
          fill: false,
          tension: 0.15,
          borderWidth: 1.8,
          pointRadius: 0
        }
      ]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: {
        legend: { position: 'bottom', labels: { boxWidth: 12, color: '#475569' } },
        tooltip: { mode: 'index', intersect: false }
      },
      scales: {
        y: { beginAtZero: true, max: 100, grid: { color: '#e2e8f0', borderDash: [4, 4] } },
        x: { grid: { display: false } }
      }
    }
  });

  // 2. Netdata Network Chart
  const ctxNdNet = document.getElementById('chart-netdata-net').getContext('2d');
  state.charts.netdataNet = new Chart(ctxNdNet, {
    type: 'line',
    data: {
      labels: [],
      datasets: [
        {
          label: 'Inbound RX (KB/s)',
          data: [],
          borderColor: '#4f46e5',
          backgroundColor: 'rgba(79, 70, 229, 0.08)',
          fill: true,
          tension: 0.15,
          borderWidth: 2,
          pointRadius: 1.5
        },
        {
          label: 'Outbound TX (KB/s)',
          data: [],
          borderColor: '#059669',
          backgroundColor: 'rgba(5, 150, 105, 0.05)',
          fill: false,
          tension: 0.15,
          borderWidth: 1.8,
          pointRadius: 1.5
        }
      ]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: {
        legend: { position: 'bottom', labels: { boxWidth: 12, color: '#475569' } },
        tooltip: { mode: 'index', intersect: false }
      },
      scales: {
        y: { beginAtZero: true, grid: { color: '#e2e8f0', borderDash: [4, 4] } },
        x: { grid: { display: false } }
      }
    }
  });

  // 2b. Overview Top-Right Monochrome Indigo Pie Chart (Matching "Electricity usage by days")
  const ctxFleetPie = document.getElementById('chart-fleet-pie')?.getContext('2d');
  if (ctxFleetPie) {
    state.charts.fleetPie = new Chart(ctxFleetPie, {
      type: 'pie',
      data: {
        labels: ['Local Hub'],
        datasets: [{
          data: [100],
          backgroundColor: ['#5C6BC0'],
          borderWidth: 2,
          borderColor: '#FFFFFF',
          hoverOffset: 10
        }]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
          legend: { display: false }
        }
      }
    });
  }

  // 3. Attacker Device Distribution Doughnut
  const ctxDevice = document.getElementById('chart-device-distribution').getContext('2d');
  state.charts.deviceDistribution = new Chart(ctxDevice, {
    type: 'doughnut',
    data: {
      labels: ['Windows', 'Linux', 'macOS', 'Android', 'Bots & Scripts'],
      datasets: [{
        data: [40, 25, 15, 10, 10],
        backgroundColor: [
          '#38bdf8',
          '#fbbf24',
          '#a78bfa',
          '#34d399',
          '#fb7185'
        ],
        borderWidth: 2,
        borderColor: '#ffffff',
        hoverOffset: 6
      }]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      cutout: '70%',
      plugins: {
        legend: { position: 'bottom', labels: { boxWidth: 10, color: '#475569', padding: 12 } }
      }
    }
  });

  // 4. Hourly Attack Distribution Bar Chart
  const ctxHourly = document.getElementById('chart-hourly-attacks').getContext('2d');
  state.charts.hourlyAttacks = new Chart(ctxHourly, {
    type: 'bar',
    data: {
      labels: Array.from({ length: 24 }, (_, i) => `${String(i).padStart(2, '0')}:00`),
      datasets: [{
        label: 'Frekuensi Serangan (Hits)',
        data: Array(24).fill(0),
        backgroundColor: 'rgba(79, 70, 229, 0.75)',
        hoverBackgroundColor: '#4338ca',
        borderRadius: 4
      }]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: {
        legend: { display: false },
        tooltip: {
          callbacks: {
            title: (items) => `Waktu Penyerangan: ${items[0].label} WIB`,
            label: (item) => `Total Insiden / Hits: ${item.formattedValue}`
          }
        }
      },
      scales: {
        y: { beginAtZero: true, grid: { color: '#e2e8f0', borderDash: [4, 4] } },
        x: { grid: { display: false }, ticks: { maxRotation: 0, autoSkip: true, maxTicksLimit: 12 } }
      }
    }
  });
}

function updateNetdataCpuChart(data) {
  if (!state.charts.netdataCpu || !data.labels) return;
  state.charts.netdataCpu.data.labels = data.labels;
  
  if (data.series) {
    state.charts.netdataCpu.data.datasets[0].data = data.series.user || [];
    state.charts.netdataCpu.data.datasets[1].data = data.series.system || [];
    state.charts.netdataCpu.data.datasets[2].data = data.series.softirq || [];
  }
  state.charts.netdataCpu.update();
}

function updateNetdataNetChart(data) {
  if (!state.charts.netdataNet || !data.labels) return;
  state.charts.netdataNet.data.labels = data.labels;

  if (data.series) {
    const inData = data.series.InOctets || data.series.received || [];
    const outData = data.series.OutOctets || data.series.sent || [];
    state.charts.netdataNet.data.datasets[0].data = inData.map(v => Math.abs(v));
    state.charts.netdataNet.data.datasets[1].data = outData.map(v => Math.abs(v));
  }
  state.charts.netdataNet.update();
}

function renderDeviceDistributionChart(deviceStats) {
  if (!state.charts.deviceDistribution || !deviceStats) return;

  const labels = [];
  const counts = [];
  const dist = deviceStats.distribution || [];

  let winPct = 0, linPct = 0, macPct = 0;

  for (const d of dist) {
    labels.push(d.os);
    counts.push(d.count);
    if (d.os === 'Windows') winPct = d.percentage;
    if (d.os === 'Linux') linPct = d.percentage;
    if (d.os === 'macOS') macPct = d.percentage;
  }

  document.getElementById('sum-os-windows').textContent = `${winPct}%`;
  document.getElementById('sum-os-linux').textContent = `${linPct}%`;
  document.getElementById('sum-os-macos').textContent = `${macPct}%`;

  if (counts.length > 0) {
    state.charts.deviceDistribution.data.labels = labels;
    state.charts.deviceDistribution.data.datasets[0].data = counts;
    state.charts.deviceDistribution.update();
  }
}

function renderHourlyAttacksChart(hourlyStats) {
  if (!state.charts.hourlyAttacks || !Array.isArray(hourlyStats)) return;

  const labels = hourlyStats.map(h => h.hour);
  const data = hourlyStats.map(h => h.hits);

  state.charts.hourlyAttacks.data.labels = labels;
  state.charts.hourlyAttacks.data.datasets[0].data = data;
  state.charts.hourlyAttacks.update();
}

// -------------------------------------------------------------------
// UTILITIES: TOAST NOTIFICATIONS & SANITIZATION
// -------------------------------------------------------------------
function showToast(title, message, type = 'info') {
  const container = document.getElementById('toast-container');
  const toast = document.createElement('div');

  let borderColor = 'border-indigo-300 text-indigo-700';
  let icon = 'fa-circle-info';
  if (type === 'success') {
    borderColor = 'border-emerald-300 text-emerald-700';
    icon = 'fa-circle-check';
  } else if (type === 'danger') {
    borderColor = 'border-rose-300 text-rose-700';
    icon = 'fa-triangle-exclamation';
  }

  toast.className = `p-4 rounded-xl bg-white border ${borderColor} shadow-xl flex items-start gap-3 pointer-events-auto transition transform animate-scaleUp`;
  toast.innerHTML = `
    <i class="fa-solid ${icon} text-base mt-0.5"></i>
    <div class="flex-1">
      <h5 class="text-xs font-bold text-slate-800">${escapeHtml(title)}</h5>
      <p class="text-[11px] text-slate-600 mt-0.5 leading-snug">${escapeHtml(message)}</p>
    </div>
  `;

  container.appendChild(toast);
  setTimeout(() => {
    toast.style.opacity = '0';
    toast.style.transform = 'translateY(10px)';
    setTimeout(() => toast.remove(), 300);
  }, 4500);
}

function escapeHtml(text) {
  if (!text) return '';
  return String(text)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
}

// -------------------------------------------------------------------
// TAILSCALE MESH STATUS & COPY HELPERS
// -------------------------------------------------------------------
let currentTailscaleIp = '100.79.15.102';
let currentLanDashboardUrl = '';
let currentPublicHubUrl = '';

async function initTailscaleStatus() {
  try {
    const res = await fetch(apiUrl('/api/tailscale/status'));
    if (res.ok) {
      const data = await res.json();
      if (data.lan_dashboard_url) currentLanDashboardUrl = data.lan_dashboard_url;
      if (data.public_hub_url) currentPublicHubUrl = data.public_hub_url;
      const badge = document.getElementById('tailscale-mesh-badge');
      const ipDisplay = document.getElementById('tailscale-ip-display');
      if (data.ip) {
        currentTailscaleIp = data.ip;
        if (ipDisplay) ipDisplay.textContent = data.ip;
        if (badge) badge.classList.remove('hidden');
      } else if (badge) {
        badge.classList.add('hidden');
      }
    }
  } catch (e) {
    // Non-critical mesh status query
  }
}

function openTermuxTesterModal() {
  const modal = document.getElementById('modal-termux-tester');
  if (!modal) return;
  const fallbackOrigin = window.location.origin;
  const isOriginPublic = !/^(localhost|127\.0\.0\.1|192\.168\.|10\.|100\.|172\.)/i.test(window.location.hostname || '');
  const pubBase = (isOriginPublic ? fallbackOrigin : currentPublicHubUrl).replace(/\/+$/, '');
  const lanBase = (currentLanDashboardUrl || fallbackOrigin).replace(/\/+$/, '');
  const tsBase = currentTailscaleIp ? `http://${currentTailscaleIp}:3000` : '';

  const pubWrap = document.getElementById('termux-pub-wrap');
  const pubHint = document.getElementById('termux-pub-hint');
  const pubEl = document.getElementById('cmd-termux-pub');
  if (pubBase && pubEl) {
    pubEl.textContent = `curl -sSL "${pubBase}/attack-fleet.sh" | bash`;
    if (pubWrap) pubWrap.classList.remove('hidden');
    if (pubHint) pubHint.classList.add('hidden');
  } else {
    if (pubWrap) pubWrap.classList.add('hidden');
    if (pubHint) pubHint.classList.remove('hidden');
  }

  const lanEl = document.getElementById('cmd-termux-lan');
  if (lanEl) lanEl.textContent = `curl -sSL "${lanBase}/attack-fleet.sh" | bash`;

  const tsWrap = document.getElementById('termux-ts-wrap');
  const tsEl = document.getElementById('cmd-termux-ts');
  if (tsBase && tsEl) {
    tsEl.textContent = `curl -sSL "${tsBase}/attack-fleet.sh" | bash`;
    if (tsWrap) tsWrap.classList.remove('hidden');
  } else if (tsWrap) {
    tsWrap.classList.add('hidden');
  }

  const previewEl = document.getElementById('termux-targets-preview');
  if (previewEl) {
    const servers = state.serversList || [];
    const lines = [];
    servers.forEach(s => {
      if (s.type === 'probe') {
        lines.push(`<div class="flex items-center justify-between bg-slate-900/60 px-2.5 py-1.5 rounded-lg text-slate-400"><span>⏭️ ${safeHtml(s.name)} (${safeHtml(s.target || '-')})</span><span class="text-amber-400">DILEWATI (Probe Eksternal)</span></div>`);
      } else if (s.id === 'local-host') {
        lines.push(`<div class="flex items-center justify-between bg-emerald-950/30 border border-emerald-800/40 px-2.5 py-1.5 rounded-lg text-emerald-300"><span>🎯 ${safeHtml(s.name)} (${safeHtml(lanBase)}/api/target &amp; :80)</span><span>SAH DIUJI</span></div>`);
      } else {
        const port = s.os_info?.target_port || 8080;
        const ip = s.private_ip || ((s.public_ip && s.public_ip !== '127.0.0.1') ? s.public_ip : (new URL(lanBase).hostname));
        lines.push(`<div class="flex items-center justify-between bg-cyan-950/30 border border-cyan-800/40 px-2.5 py-1.5 rounded-lg text-cyan-300"><span>🎯 [${safeHtml(s.company_name || 'Tenant')}] ${safeHtml(s.name)} (http://${safeHtml(ip)}:${port}/)</span><span>SAH DIUJI</span></div>`);
      }
    });
    previewEl.innerHTML = lines.join('') || '<div class="text-slate-500">Belum ada server terdaftar.</div>';
  }

  modal.classList.remove('hidden');
}

function closeTermuxTesterModal() {
  const modal = document.getElementById('modal-termux-tester');
  if (modal) modal.classList.add('hidden');
}

function copyTailscaleIp() {
  if (navigator.clipboard && currentTailscaleIp) {
    navigator.clipboard.writeText(currentTailscaleIp).then(() => {
      showToast('success', 'IP Mesh Disalin!', `Alamat IP ${currentTailscaleIp} siap dikirimkan ke laptop teman.`);
    }).catch(() => {
      prompt('Salin IP Target Tailscale:', currentTailscaleIp);
    });
  } else {
    prompt('Salin IP Target Tailscale:', currentTailscaleIp);
  }
}
