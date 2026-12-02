const API_BASE_URL = (import.meta.env.VITE_API_BASE_URL || 'http://127.0.0.1:8000').replace(/\/$/, '');

async function request(endpoint, options = {}) {
  const url = `${API_BASE_URL}${endpoint}`;
  const config = {
    headers: {
      'Content-Type': 'application/json',
      ...(options.headers || {}),
    },
    ...options,
  };

  let response;
  try {
    response = await fetch(url, config);
  } catch (networkErr) {
    const error = new Error(
      `Unable to reach FastAPI backend at ${API_BASE_URL}. Ensure the Python server is running.`
    );
    error.isNetworkError = true;
    throw error;
  }

  let data = null;
  const contentType = response.headers.get('content-type') || '';
  if (contentType.includes('application/json')) {
    try {
      data = await response.json();
    } catch {
      data = null;
    }
  }

  if (!response.ok) {
    const detail =
      (data && (typeof data.detail === 'string' ? data.detail : JSON.stringify(data.detail))) ||
      `HTTP ${response.status} ${response.statusText}`;
    const error = new Error(detail);
    error.status = response.status;
    throw error;
  }

  return data;
}

export const api = {
  baseUrl: API_BASE_URL,

  getHealth() {
    return request('/api/health');
  },

  getAgents() {
    return request('/api/agents');
  },

  updateAgentStatus(agentId, isOnline) {
    return request(`/api/agents/${encodeURIComponent(agentId)}/status`, {
      method: 'PATCH',
      body: JSON.stringify({ is_online: Boolean(isOnline) }),
    });
  },

  getTrafficSamples(category = 'mixed', limit = 12) {
    const params = new URLSearchParams({
      category: String(category),
      limit: String(limit),
    });
    return request(`/api/traffic/samples?${params.toString()}`);
  },

  analyzeTraffic(sampleId, sourceId = null) {
    const payload = { sample_id: sampleId };
    if (sourceId && String(sourceId).trim()) {
      payload.source_id = String(sourceId).trim();
    }
    return request('/api/analyze', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  getBlockedSources() {
    return request('/api/mitigation/blocked');
  },

  resetBlocklist() {
    return request('/api/mitigation/reset', {
      method: 'POST',
    });
  },

  getLogs(limit = 50) {
    return request(`/api/logs?limit=${encodeURIComponent(limit)}`);
  },

  getMetrics() {
    return request('/api/metrics');
  },

  startReplay(count = 10, intervalSeconds = 0.5, category = 'mixed') {
    return request('/api/replay/start', {
      method: 'POST',
      body: JSON.stringify({
        count: Number(count),
        interval_seconds: Number(intervalSeconds),
        category: String(category),
      }),
    });
  },

  getReplayStatus() {
    return request('/api/replay/status');
  },

  stopReplay() {
    return request('/api/replay/stop', {
      method: 'POST',
    });
  },

  getIncidents(limit = 15, offset = 0) {
    const params = new URLSearchParams({
      limit: String(limit),
      offset: String(offset),
    });
    return request(`/api/incidents?${params.toString()}`);
  },

  getIncidentsSummary() {
    return request('/api/incidents/summary');
  },

  getIncidentById(incidentId) {
    return request(`/api/incidents/${encodeURIComponent(incidentId)}`);
  },

  runChallenge(sampleId, scenario = 'one_fault') {
    return request('/api/challenge', {
      method: 'POST',
      body: JSON.stringify({
        sample_id: sampleId,
        scenario: scenario,
      }),
    });
  },

  getPhysicalStatus() {
    return request('/api/physical/status');
  },

  startPhysicalMonitoring() {
    return request('/api/physical/start', {
      method: 'POST',
    });
  },

  stopPhysicalMonitoring() {
    return request('/api/physical/stop', {
      method: 'POST',
    });
  },

  updatePhysicalZone(zoneConfig) {
    return request('/api/physical/zone', {
      method: 'PATCH',
      body: JSON.stringify(zoneConfig),
    });
  },

  clearPhysicalEvents() {
    return request('/api/physical/events/clear', {
      method: 'POST',
    });
  },

  getPhysicalStreamUrl() {
    return `${API_BASE_URL}/api/physical/stream`;
  },
};
