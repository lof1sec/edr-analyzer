const API_URL = import.meta.env.VITE_API_URL || 'http://localhost:8000';
let csrfToken = null;
let csrfPromise = null;

async function getCsrfToken() {
  if (!csrfPromise) {
    csrfPromise = fetch(`${API_URL}/api/auth/csrf`, { credentials: 'include' })
      .then(async response => {
        if (!response.ok) throw new Error('Unable to obtain CSRF token');
        csrfToken = (await response.json()).token;
        return csrfToken;
      }).catch(error => {
        csrfPromise = null;
        throw error;
      });
  }
  return csrfPromise;
}

/**
 * Perform a request against the backend API and normalise errors.
 *
 * Sends cookies (the session is an httpOnly cookie) and turns non-2xx
 * responses into an Error carrying the backend `detail` message, so callers can
 * show something meaningful to the user. A 401 is surfaced with `status` so the
 * app can react to an expired session.
 */
async function request(path, options = {}) {
  const method = (options.method || 'GET').toUpperCase();
  const headers = { ...options.headers };
  if (!['GET', 'HEAD', 'OPTIONS'].includes(method)) {
    headers['X-CSRF-Token'] = await getCsrfToken();
  }
  const response = await fetch(`${API_URL}${path}`, {
    credentials: 'include',
    ...options,
    headers,
  });

  if (!response.ok) {
    let detail = `Request failed (${response.status})`;
    try {
      const body = await response.json();
      if (body && body.detail) detail = body.detail;
    } catch {
      // Not a JSON error body; keep the generic message.
    }
    const error = new Error(detail);
    error.status = response.status;
    throw error;
  }

  if (response.status === 204) {
    if (path === '/api/auth/logout') {
      csrfToken = null;
      csrfPromise = null;
    }
    return null;
  }
  return response.json();
}

function postJson(path, body) {
  return request(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
}

/**
 * Build a URL with a query string from `params`, skipping null/undefined/empty
 * values (so an inactive time filter adds nothing). `0` is kept.
 */
function buildQuery(path, params = {}) {
  const search = new URLSearchParams();
  Object.entries(params).forEach(([key, value]) => {
    if (value !== null && value !== undefined && value !== '') {
      search.set(key, String(value));
    }
  });
  const qs = search.toString();
  return qs ? `${path}?${qs}` : path;
}

export const api = {
  // Authentication
  authStatus: () => request('/api/auth/status'),

  setup: (username, password) => postJson('/api/auth/setup', { username, password }),

  login: (username, password) => postJson('/api/auth/login', { username, password }),

  logout: () => request('/api/auth/logout', { method: 'POST' }),

  me: () => request('/api/auth/me'),

  changePassword: (currentPassword, newPassword) =>
    postJson('/api/auth/change-password', {
      current_password: currentPassword,
      new_password: newPassword,
    }),

  // Datasets
  listDatasets: () => request('/api/datasets'),

  uploadDataset: (formData) =>
    request('/api/datasets/upload', { method: 'POST', body: formData }),

  appendDataset: (id, formData) =>
    request(`/api/datasets/${id}/append`, { method: 'POST', body: formData }),

  importDefender: (payload) =>
    postJson('/api/datasets/import/defender', payload),

  listFalconProfiles: () => request('/api/datasets/falcon/profiles'),

  createFalconProfile: (payload) =>
    postJson('/api/datasets/falcon/profiles', payload),

  deleteFalconProfile: (id) =>
    request(`/api/datasets/falcon/profiles/${id}`, { method: 'DELETE' }),

  importFalcon: (payload) =>
    postJson('/api/datasets/import/falcon', payload),

  downloadDataset: async (id, format = 'jsonl', fallbackBase = '') => {
    const response = await fetch(
      `${API_URL}${buildQuery(`/api/datasets/${id}/download`, { format })}`,
      { credentials: 'include' },
    );
    if (!response.ok) {
      let detail = `Download failed (${response.status})`;
      try {
        const body = await response.json();
        if (body && body.detail) detail = body.detail;
      } catch {
        // Not a JSON error body; keep the generic message.
      }
      const error = new Error(detail);
      error.status = response.status;
      throw error;
    }

    const disposition = response.headers.get('Content-Disposition') || '';
    const match = disposition.match(/filename="([^"]+)"/i);
    const safeBase = (fallbackBase || `dataset_${id}`).replace(/[^A-Za-z0-9._-]+/g, '_');
    const filename = match ? match[1] : `${safeBase}.${format}`;

    const blob = await response.blob();
    const url = URL.createObjectURL(blob);
    try {
      const link = document.createElement('a');
      link.href = url;
      link.download = filename;
      document.body.appendChild(link);
      link.click();
      link.remove();
    } finally {
      URL.revokeObjectURL(url);
    }
    return { filename };
  },

  deleteDataset: (id) =>
    request(`/api/datasets/${id}`, { method: 'DELETE' }),

  // Graph
  getGraph: (id, { from = null, to = null } = {}) =>
    request(buildQuery(`/api/graph/${id}`, { from, to })),

  getGraphElements: (id, { offset = 0, limit = 500, from = null, to = null } = {}) =>
    request(buildQuery(`/api/graph/${id}/elements`, { offset, limit, from, to })),

  getTimeRange: (id) => request(`/api/graph/${id}/time-range`),

  getElementLogs: (id, elementId, { from = null, to = null } = {}) =>
    request(buildQuery(`/api/graph/${id}/element-logs`, { element_id: elementId, from, to })),

  getUnmappedLogs: (id, eventType, { offset = 0, limit = 25, from = null, to = null } = {}) =>
    request(buildQuery(`/api/graph/${id}/unmapped-logs`, { event_type: eventType, offset, limit, from, to })),

  getFocusElements: (id, elementId, { from = null, to = null } = {}) =>
    request(buildQuery(`/api/graph/${id}/focus`, { element_id: elementId, from, to })),

  searchGraph: (id, query, { from = null, to = null } = {}) =>
    request(buildQuery(`/api/graph/${id}/search`, { q: query, from, to })),

  buildSubgraph: (id, {
    terms,
    matchMode = 'any',
    regex = false,
    includeAncestry = true,
    includeDescendants = true,
    hops = 1,
    from = null,
    to = null,
  }) => {
    const body = {
      terms,
      match_mode: matchMode,
      regex,
      include_ancestry: includeAncestry,
      include_descendants: includeDescendants,
      hops,
    };
    if (from != null) body.from = from;
    if (to != null) body.to = to;
    return postJson(`/api/graph/${id}/subgraph`, body);
  },

  getCluster: (id, clusterId, { from = null, to = null } = {}) =>
    request(buildQuery(`/api/graph/${id}/clusters/${encodeURIComponent(clusterId)}`, { from, to })),

  getNeighbors: (id, elementId, depth = 1, { from = null, to = null } = {}) =>
    request(buildQuery(`/api/graph/${id}/neighbors`, { element_id: elementId, depth, from, to })),

  getLayout: (id) => request(`/api/graph/${id}/layout`),

  getView: (id) => request(`/api/graph/${id}/view`),
  saveView: (id, view) => request(`/api/graph/${id}/view`, {
    method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(view),
  }),
  deleteView: (id) => request(`/api/graph/${id}/view`, { method: 'DELETE' }),

  saveLayout: (id, positions) =>
    request(`/api/graph/${id}/layout`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ positions }),
    }),

  getTimeline: (id, { offset = 0, limit = 200, eventType = '', q = '',
    from = null, to = null, graphQ = '', hiddenEventTypes = [], hiddenUsers = [], hiddenPids = [] } = {}) => {
    const params = new URLSearchParams();
    params.set('offset', String(offset));
    params.set('limit', String(limit));
    if (eventType) params.set('event_type', eventType);
    if (q) params.set('q', q);
    if (from != null) params.set('from', String(from));
    if (to != null) params.set('to', String(to));
    if (graphQ) params.set('graph_q', graphQ);
    hiddenEventTypes.forEach(type => params.append('hidden_event_type', type));
    hiddenUsers.forEach(user => params.append('hidden_user', user));
    hiddenPids.forEach(pid => params.append('hidden_pid', pid));
    return request(`/api/graph/${id}/timeline?${params.toString()}`);
  },
};

export { API_URL };
