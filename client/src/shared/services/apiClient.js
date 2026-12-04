const TOKEN_KEY = 'sp_admin_token';
const USER_KEY = 'sp_admin_user';

export function getApiConfig() {
  const raw = (typeof window !== 'undefined' && window.SERVERPULSE_CONFIG) || {};
  return {
    API_BASE: (raw.API_BASE || '').replace(/\/+$/, ''),
    WS_URL: (raw.WS_URL || '').trim()
  };
}

export function apiUrl(endpoint) {
  const { API_BASE } = getApiConfig();
  if (!endpoint.startsWith('/')) return `${API_BASE}/${endpoint}`;
  return `${API_BASE}${endpoint}`;
}

export function getStoredToken() {
  try { return localStorage.getItem(TOKEN_KEY) || ''; } catch (_) { return ''; }
}

export function setStoredSession(token, user) {
  try {
    localStorage.setItem(TOKEN_KEY, token);
    localStorage.setItem(USER_KEY, JSON.stringify(user));
  } catch (_) {}
}

export function clearStoredSession() {
  try {
    localStorage.removeItem(TOKEN_KEY);
    localStorage.removeItem(USER_KEY);
  } catch (_) {}
}

export function getStoredUser() {
  try {
    const raw = localStorage.getItem(USER_KEY);
    return raw ? JSON.parse(raw) : null;
  } catch (_) {
    return null;
  }
}

export async function authFetch(endpoint, options = {}, onUnauthorized = null) {
  const token = getStoredToken();
  const headers = {
    ...(options.headers || {}),
    ...(token ? { Authorization: `Bearer ${token}` } : {})
  };
  if (options.body && !(options.body instanceof FormData) && !headers['Content-Type']) {
    headers['Content-Type'] = 'application/json';
  }

  const res = await fetch(apiUrl(endpoint), { ...options, headers });
  if (res.status === 401 && typeof onUnauthorized === 'function') {
    onUnauthorized();
  }
  return res;
}
