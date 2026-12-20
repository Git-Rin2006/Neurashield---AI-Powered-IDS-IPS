/* NeuraShield Security Operations Center - High-Density Clean Telemetry Controller */

let trafficChart = null;
let threatChart = null;
let currentActiveTab = 'tab-overview';
let activeFlowsData = [];
let adminApiKey = '';
let adminAuthenticated = false;
let adminAuthConfigured = null;
let authNoticeTimer = null;
let authGeneration = 0;
let pollSequence = 0;
let pollInFlight = null;
let pollQueued = false;
let pollTimer = null;
let incidentSearchTimer = null;
const panelReady = new Set();
const observedChartWrappers = new WeakSet();
const POLL_INTERVAL = 2000;
const HIDDEN_POLL_INTERVAL = 15000;

const $ = id => document.getElementById(id);
const escapeHTML = value => String(value ?? '-').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

document.addEventListener('DOMContentLoaded', () => {
  updateClock();
  setInterval(updateClock, 1000);
  initTabs();
  initCharts();
  initActionDelegation();
  initSearchControls();
  document.addEventListener('visibilitychange', handleVisibilityChange);
  refreshAuthStatus();

  pollActiveTabData(true);
  scheduleNextPoll();
});

function updateClock() {
  const clockEl = $('live-clock');
  if (clockEl) {
    clockEl.textContent = new Date().toLocaleTimeString([], { hour12: false });
  }
}

function initTabs() {
  document.querySelectorAll('.nav-tab-btn').forEach(btn => {
    btn.addEventListener('click', () => switchTab(btn.dataset.tab));
  });
}

function initSearchControls() {
  $('flow-search')?.addEventListener('input', renderActiveFlows);
  $('log-search')?.addEventListener('input', scheduleIncidentSearch);
  $('filter-severity')?.addEventListener('change', scheduleIncidentSearch);
}

function initActionDelegation() {
  document.addEventListener('click', event => {
    const action = event.target.closest('[data-action]');
    if (!action) return;
    const id = action.dataset.action;
    if (id === 'download-pdf') downloadPDFReport(action.dataset.incidentId);
    if (id === 'unblock') handleUnblock(action.dataset.target);
    if (id === 'verify-evidence') verifyEvidenceIntegrity(action.dataset.incidentId);
    if (id === 'download-pcap') downloadEvidencePcap(action.dataset.incidentId);
  });
}

function switchTab(tabId) {
  currentActiveTab = tabId;
  document.querySelectorAll('.nav-tab-btn').forEach(b => {
    b.classList.toggle('active', b.dataset.tab === tabId);
  });
  document.querySelectorAll('.tab-panel').forEach(p => {
    p.classList.toggle('active', p.id === tabId);
    p.hidden = p.id !== tabId;
  });
  pollActiveTabData(true);
}

function handleVisibilityChange() {
  if (document.hidden) {
    if (pollTimer) clearTimeout(pollTimer);
    pollTimer = null;
    setEngineState('PAUSED', 'POLLING PAUSED', 'Tab hidden; telemetry polling is paused.');
    return;
  }
  scheduleNextPoll(true);
  pollActiveTabData(true);
}

function scheduleNextPoll(immediate = false) {
  if (pollTimer) clearTimeout(pollTimer);
  if (document.hidden) return;
  pollTimer = setTimeout(async () => {
    await pollActiveTabData();
    scheduleNextPoll();
  }, immediate ? 0 : (document.hidden ? HIDDEN_POLL_INTERVAL : POLL_INTERVAL));
}

function requestContext(tab = currentActiveTab) {
  return { sequence: ++pollSequence, tab, auth: authGeneration };
}

function isFresh(context, tabScoped = true) {
  return Boolean(context && context.auth === authGeneration &&
    (!tabScoped || context.tab === currentActiveTab) && !document.hidden);
}

function beginPanel(panel, context) {
  const hasData = panelReady.has(panel);
  setPanelState(panel, hasData ? 'stale' : 'loading', hasData ? 'Refreshing…' : 'Loading…');
  return context;
}

function completePanel(panel, context) {
  if (!isFresh(context)) return false;
  panelReady.add(panel);
  setPanelState(panel, 'ready', '');
  return true;
}

function failPanel(panel, context, message) {
  if (!isFresh(context)) return false;
  setPanelState(panel, panelReady.has(panel) ? 'error' : 'error', message);
  return true;
}

function setPanelState(panel, state, message) {
  const element = document.querySelector(`[data-panel="${panel}"]`);
  if (!element) return;
  element.dataset.state = state;
  element.setAttribute('aria-busy', String(state === 'loading' || state === 'stale'));
  let stateEl = element.querySelector(':scope > .panel-state');
  if (!stateEl) {
    stateEl = document.createElement('div');
    stateEl.className = 'panel-state';
    element.appendChild(stateEl);
  }
  stateEl.textContent = message || '';
  stateEl.hidden = !message;
}

function setTableState(tbody, colspan, state, message) {
  if (!tbody) return;
  tbody.innerHTML = `<tr><td colspan="${colspan}" class="table-empty table-state-${state}">${escapeHTML(message)}</td></tr>`;
}

function setEngineState(state, label, detail = '') {
  const engine = $('engine-status');
  const engineText = $('engine-status-text');
  const footer = $('footer-state');
  if (engine) engine.dataset.state = state;
  if (engineText) engineText.textContent = label;
  if (engine) engine.title = detail || label;
  if (footer) footer.textContent = detail || label;
}

function setMonitoringChips(status) {
  const copy = status === 'ACTIVE' ? 'AUTO-MONITORING ACTIVE' :
    status === 'OFFLINE' ? 'OFFLINE / NO CAPTURE' :
    status === 'PAUSED' ? 'POLLING PAUSED' : 'MONITORING DEGRADED';
  document.querySelectorAll('.live-chip').forEach(chip => {
    chip.innerHTML = `<span class="pulse"></span> ${copy}`;
  });
}

function scheduleIncidentSearch() {
  clearTimeout(incidentSearchTimer);
  incidentSearchTimer = setTimeout(() => pollActiveTabData(true), 300);
}

async function apiRequest(url, options = {}) {
  const { requireAuth = false, ...requestOptions } = options;
  if (requireAuth && !adminAuthenticated) {
    throw new Error('Admin authentication required');
  }

  try {
    const headers = new Headers(requestOptions.headers || {});
    if (adminApiKey && !headers.has('X-API-Key')) {
      headers.set('X-API-Key', adminApiKey);
    }
    const res = await fetch(url, { ...requestOptions, headers });
    if (!res.ok) {
      if (requireAuth && (res.status === 401 || res.status === 403)) {
        clearAdminSession('Admin session expired or is no longer valid. Sign in again.');
      }
      if (requireAuth && res.status === 503) {
        clearAdminSession('Admin authentication is not configured. Protected evidence is locked.');
      }
      throw new Error(`HTTP ${res.status}: ${res.statusText}`);
    }
    const contentType = res.headers.get('content-type') || '';
    if (contentType.includes('application/json')) {
      return await res.json();
    }
    return res;
  } catch (err) {
    console.warn(`[API] Error fetching ${url}:`, err);
    throw err;
  }
}

async function refreshAuthStatus() {
  try {
    const policy = await apiRequest('/api/auth/status');
    adminAuthConfigured = Boolean(policy.configured);
    if (!adminAuthConfigured) {
      clearAdminSession('Admin authentication is not configured. Protected evidence is locked.');
      return;
    }
    if (adminAuthenticated) return;
    updateAdminSession(false, policy.authentication_required
      ? 'Admin actions require a session.'
      : 'Admin actions are available.');
  } catch (err) {
    if (adminAuthenticated) return;
    updateAdminSession(false, 'Unable to read admin authentication status.');
    console.warn('[AUTH] Unable to read authentication status:', err);
  }
}

function toggleAdminLogin() {
  const form = $('admin-login-form');
  if (!form) return;
  form.hidden = !form.hidden;
  $('btn-admin-login')?.setAttribute('aria-expanded', String(!form.hidden));
  if (!form.hidden) $('admin-api-key')?.focus();
}

async function handleAdminLogin(event) {
  event.preventDefault();
  const input = $('admin-api-key');
  const candidate = input?.value.trim() || '';
  if (!candidate) {
    showActionNotice('Enter an admin API key to sign in.');
    return;
  }

  const loginButton = $('admin-login-form')?.querySelector('button[type="submit"]');
  if (loginButton) loginButton.disabled = true;
  try {
    // Discover the server policy first, then validate the candidate key without
    // persisting it anywhere. The key only enters memory after this succeeds.
    const policyResponse = await fetch('/api/auth/status', { cache: 'no-store' });
    if (!policyResponse.ok) throw new Error(`HTTP ${policyResponse.status}: ${policyResponse.statusText}`);
    const policy = await policyResponse.json();
    if (!policy.configured) throw new Error('The server has no configured admin key.');
    adminAuthConfigured = true;

    const checkResponse = await fetch('/api/auth/check', {
      headers: { 'X-API-Key': candidate },
      cache: 'no-store'
    });
    if (!checkResponse.ok) throw new Error('Invalid admin API key.');

    adminApiKey = candidate;
    adminAuthenticated = true;
    authGeneration += 1;
    updateAdminSession(true, 'Admin session active in memory.');
    if (input) input.value = '';
    const form = $('admin-login-form');
    if (form) {
      form.hidden = true;
      $('btn-admin-login')?.setAttribute('aria-expanded', 'false');
    }
    showActionNotice('Admin session started. Protected actions and downloads are enabled.');
    if (currentActiveTab === 'tab-forensics') pollActiveTabData(true);
  } catch (err) {
    clearAdminSession();
    if (input) input.value = '';
    showActionNotice(`Admin sign-in failed: ${err.message}`);
  } finally {
    if (loginButton) loginButton.disabled = false;
  }
}

function logoutAdmin() {
  clearAdminSession('Admin session ended.');
}

function clearAdminSession(message = '') {
  adminApiKey = '';
  adminAuthenticated = false;
  authGeneration += 1;
  clearForensicContent();
  updateAdminSession(false, 'Admin: signed out');
  if (message) showActionNotice(message);
}

function updateAdminSession(authenticated, detail = '') {
  adminAuthenticated = authenticated;
  const state = $('admin-session-state');
  const loginButton = $('btn-admin-login');
  const logoutButton = $('btn-admin-logout');
  if (state) {
    state.textContent = authenticated ? 'Admin: authenticated' : 'Admin: signed out';
    state.dataset.state = authenticated ? 'signed-in' : 'signed-out';
    state.title = detail;
  }
  if (loginButton) loginButton.hidden = authenticated;
  if (logoutButton) logoutButton.hidden = !authenticated;
}

function requireAdminAccess(action) {
  if (adminAuthenticated && adminApiKey) return true;
  showActionNotice(adminAuthConfigured === false
    ? `Admin authentication is not configured; unable to ${action}.`
    : `Admin authentication required to ${action}. Use Admin login above.`);
  return false;
}

async function pollActiveTabData(force = false) {
  if (document.hidden && !force) return;
  if (pollInFlight) {
    pollQueued = true;
    return pollInFlight;
  }

  const context = requestContext();
  pollInFlight = (async () => {
    await fetchSystemStatus(context);
    if (!isFresh(context, false)) return;
    await fetchBlockedIPs(context);
    if (!isFresh(context)) return;
    if (context.tab === 'tab-overview') await fetchDashboardData(context);
    if (context.tab === 'tab-flows') await fetchActiveFlows(context);
    if (context.tab === 'tab-db-logs') await fetchIncidents(context);
    if (context.tab === 'tab-ips-rules') await fetchRules(context);
    if (context.tab === 'tab-forensics' && adminAuthenticated) await fetchForensicEvidence(context);
  })();

  try {
    await pollInFlight;
  } finally {
    pollInFlight = null;
    if (pollQueued) {
      pollQueued = false;
      scheduleNextPoll(true);
    }
  }
}

// --- SYSTEM STATUS & INTERFACE DISCOVERY ---
async function fetchSystemStatus(context = requestContext()) {
  const firstStatus = !panelReady.has('system');
  if (firstStatus) setEngineState('LOADING', 'CHECKING ENGINE', 'Connecting to the NeuraShield API…');
  try {
    const status = await apiRequest('/api/status');
    if (!isFresh(context, false)) return;

    $('val-packets').textContent = (status.total_packets || status.processed_packets || 0).toLocaleString();
    $('val-flows').textContent = (status.active_flows || 0).toLocaleString();
    $('val-threats').textContent = (status.total_incidents || 0).toLocaleString();
    $('nav-incident-count').textContent = (status.total_incidents || 0).toLocaleString();

    // Render auto-discovered interfaces
    const ifaces = status.configured_interfaces || status.interfaces || ['ens33', 'ens37', 'ens38'];
    const ifaceText = ifaces.length ? ifaces.join(' · ') : 'auto-discover';
    $('engine-interfaces').innerHTML = `<i class="fa-solid fa-satellite-dish"></i> AUTO-MONITORING (${escapeHTML(ifaceText)})`;

    // Status text
    const state = status.status === 'ACTIVE' ? 'ACTIVE' :
      status.status === 'OFFLINE' ? 'OFFLINE' : 'DEGRADED';
    const label = state === 'ACTIVE' ? 'ENGINE ONLINE' :
      state === 'OFFLINE' ? 'ENGINE OFFLINE' : 'ENGINE DEGRADED';
    setMonitoringChips(state);
    setEngineState(state, label, state === 'ACTIVE'
      ? `API connected · ${status.ips_enabled ? 'IPS enabled' : 'IDS monitoring'}`
      : (status.ips_status?.last_error || 'API connected with reduced capability'));
    panelReady.add('system');

  } catch (e) {
    if (isFresh(context, false)) {
      $('engine-interfaces').innerHTML = '<i class="fa-solid fa-triangle-exclamation"></i> API UNAVAILABLE';
      setEngineState('ERROR', 'API UNAVAILABLE', 'API unavailable · retrying');
    }
    console.warn('[STATUS]', e);
  }
}

// --- DASHBOARD TELEMETRY & CHARTS ---
async function fetchDashboardData(context = requestContext()) {
  beginPanel('traffic', context);
  beginPanel('threats', context);
  beginPanel('topology', context);
  beginPanel('warnings', context);
  try {
    const [topo, stats, summary] = await Promise.all([
      apiRequest('/api/topology'),
      apiRequest('/api/stats/traffic?limit=30'),
      apiRequest('/api/summary')
    ]);

    if (!isFresh(context)) return;
    updateTopologyNodes(topo);
    updateTrafficChart(stats.history || []);
    updateThreatChart(summary.top_threats || []);
    completePanel('topology', context);
    completePanel('traffic', context);
    completePanel('threats', context);
    await fetchGroupedWarnings(context);
  } catch (e) {
    failPanel('traffic', context, 'Telemetry unavailable; showing the last successful sample.');
    failPanel('threats', context, 'Threat summary unavailable.');
    failPanel('topology', context, 'Topology unavailable; showing the last successful sample.');
    failPanel('warnings', context, 'Alert feed unavailable; retrying.');
    console.warn('[OVERVIEW]', e);
  }
}

function updateTopologyNodes(topo) {
  if (!topo) return;
  const nodesContainer = $('topology-nodes');
  if (!nodesContainer) return;

  const vm1 = topo.vm1 || {};
  const vm2 = topo.vm2 || {};
  const vm3 = topo.vm3_gateway || {};
  const host = topo.host_machine || {};
  const endpoints = topo.discovered_endpoints || [];

  const vm1Alert = vm1.status === 'ALERT';
  const vm2Alert = vm2.status === 'ALERT';
  const statusClass = status => status === 'ALERT' ? 'bad' :
    ['ACTIVE', 'OBSERVED', 'CONNECTED', 'ONLINE'].includes(status) ? 'good' : 'neutral';
  const statusText = status => escapeHTML(status || 'UNSEEN');

  let endpointsHTML = endpoints.map(ep => `
    <div class="node mini">
      <span class="node-icon"><i class="fa-solid fa-network-wired"></i></span>
      <div>
        <strong>${escapeHTML(ep.label || ep.ip)}</strong>
        <small>${escapeHTML(ep.ip)} · ${escapeHTML(ep.interface || 'eth0')}</small>
      </div>
      <span class="status good">MONITORED</span>
    </div>
  `).join('');

  nodesContainer.innerHTML = `
    <div class="node gateway">
      <span class="node-icon"><i class="fa-solid fa-server"></i></span>
      <div>
        <strong>NeuraShield Gateway (VM3)</strong>
        <small>${escapeHTML(vm3.ip || '10.1.1.101 / 10.10.10.1')}</small>
      </div>
       <span class="status ${statusClass(vm3.status)}">${statusText(vm3.status)}</span>
    </div>
    <div class="node ${vm1Alert ? 'alert' : ''}">
      <span class="node-icon"><i class="fa-solid fa-desktop"></i></span>
      <div>
        <strong>Office Workstation 1 (VM1)</strong>
        <small>${escapeHTML(vm1.ip || '10.10.10.10')} · ${vm1Alert ? escapeHTML(vm1.latest_threat || 'Threat Alert') : 'Subnet 10.10.10.0/24'}</small>
      </div>
       <span class="status ${statusClass(vm1.status)}">${vm1Alert ? 'THREAT ALERT' : statusText(vm1.status)}</span>
    </div>
    <div class="node ${vm2Alert ? 'alert' : ''}">
      <span class="node-icon"><i class="fa-solid fa-desktop"></i></span>
      <div>
        <strong>Office Workstation 2 (VM2)</strong>
        <small>${escapeHTML(vm2.ip || '10.10.20.10')} · ${vm2Alert ? escapeHTML(vm2.latest_threat || 'Threat Alert') : 'Subnet 10.10.20.0/24'}</small>
      </div>
       <span class="status ${statusClass(vm2.status)}">${vm2Alert ? 'THREAT ALERT' : statusText(vm2.status)}</span>
    </div>
    <div class="node">
      <span class="node-icon"><i class="fa-solid fa-globe"></i></span>
      <div>
        <strong>Physical Host / WAN Gateway</strong>
        <small>${escapeHTML(host.ip || '10.1.1.1')} · Interface ${escapeHTML(host.interface || 'ens33')}</small>
      </div>
       <span class="status ${statusClass(host.status)}">${statusText(host.status)}</span>
    </div>
    ${endpointsHTML}
  `;
}

async function fetchGroupedWarnings(context = requestContext()) {
  beginPanel('warnings', context);
  try {
    const data = await apiRequest('/api/incidents/grouped?limit=6');
    if (!isFresh(context)) return;
    const alerts = data.alerts || [];
    const container = $('warnings-container');
    if (!alerts.length) {
      container.innerHTML = '<div class="empty-state"><i class="fa-solid fa-shield-check"></i><p>No active threats detected.</p></div>';
      completePanel('warnings', context);
      return;
    }
    container.innerHTML = alerts.map(x => `
      <div class="incident ${escapeHTML(x.severity)}">
        <i class="fa-solid fa-triangle-exclamation"></i>
        <div class="incident-body">
          <div class="incident-title">${escapeHTML(x.threat)} <span class="mono">(${x.count}x)</span></div>
          <div class="incident-sub">${escapeHTML(x.source_ip)} → ${escapeHTML(x.destination_ip)} · Rule ${escapeHTML(x.rule_id)}</div>
        </div>
        <span class="severity ${escapeHTML(x.severity)}">${escapeHTML(x.severity)}</span>
      </div>
    `).join('');
    completePanel('warnings', context);
  } catch (e) {
    failPanel('warnings', context, 'Alert feed unavailable; retrying.');
    console.warn('[WARNINGS]', e);
  }
}

// --- CHARTS INITIALIZATION ---
function initCharts() {
  const trafficCanvas = $('chart-traffic');
  if (trafficCanvas) trafficChart = { canvas: trafficCanvas, history: [] };
  const threatCanvas = $('chart-threats');
  if (threatCanvas) threatChart = { canvas: threatCanvas, threats: [] };
  [trafficCanvas, threatCanvas].forEach(canvas => {
    const wrapper = canvas?.closest('.chart-wrap');
    if (!wrapper || observedChartWrappers.has(wrapper)) return;
    observedChartWrappers.add(wrapper);
    if (typeof ResizeObserver === 'function') {
      new ResizeObserver(() => {
        if (canvas === trafficCanvas) drawTrafficChart(trafficChart);
        if (canvas === threatCanvas) drawThreatChart(threatChart);
      }).observe(wrapper);
    }
  });
  window.addEventListener('resize', () => {
    if (!window.ResizeObserver) {
      if (trafficChart) drawTrafficChart(trafficChart);
      if (threatChart) drawThreatChart(threatChart);
    }
  });
}

function updateTrafficChart(history) {
  if (!trafficChart) return;
  trafficChart.history = history;
  drawTrafficChart(trafficChart);
}

function updateThreatChart(threats) {
  if (!threatChart) return;
  threatChart.threats = threats;
  drawThreatChart(threatChart);
}

function fitCanvas(canvas) {
  const wrapper = canvas.closest('.chart-wrap') || canvas.parentElement;
  const rect = wrapper?.getBoundingClientRect() || canvas.getBoundingClientRect();
  const styles = wrapper ? getComputedStyle(wrapper) : null;
  const horizontalPadding = styles ? parseFloat(styles.paddingLeft) + parseFloat(styles.paddingRight) : 0;
  const verticalPadding = styles ? parseFloat(styles.paddingTop) + parseFloat(styles.paddingBottom) : 0;
  const width = Math.max(240, Math.floor(rect.width - horizontalPadding || canvas.parentElement?.clientWidth || 640));
  const height = Math.max(160, Math.floor(rect.height - verticalPadding || 240));
  const ratio = Math.max(1, window.devicePixelRatio || 1);
  canvas.style.width = `${width}px`;
  canvas.style.height = `${height}px`;
  const pixelWidth = Math.round(width * ratio);
  const pixelHeight = Math.round(height * ratio);
  if (canvas.width !== pixelWidth || canvas.height !== pixelHeight) {
    canvas.width = pixelWidth;
    canvas.height = pixelHeight;
  }
  const ctx = canvas.getContext('2d');
  ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
  return { ctx, width, height };
}

function drawTrafficChart(chart) {
  const { ctx, width, height } = fitCanvas(chart.canvas);
  const history = chart.history || [];
  ctx.clearRect(0, 0, width, height);
  const left = 42, right = 12, top = 18, bottom = 28;
  const plotWidth = width - left - right, plotHeight = height - top - bottom;
  const flowValues = history.map(x => Number(x.active_flows || 0));
  const packetValues = history.map(x => Number(x.packet_rate || x.total_packets || 0));
  const max = Math.max(1, ...flowValues, ...packetValues);
  ctx.font = '10px JetBrains Mono, monospace';
  ctx.fillStyle = '#64748b';
  ctx.strokeStyle = 'rgba(255,255,255,0.08)';
  for (let i = 0; i <= 3; i += 1) {
    const y = top + plotHeight * i / 3;
    ctx.beginPath(); ctx.moveTo(left, y); ctx.lineTo(width - right, y); ctx.stroke();
    ctx.fillText(String(Math.round(max * (3 - i) / 3)), 4, y + 3);
  }
  const drawSeries = (values, color) => {
    if (!values.length) return;
    ctx.strokeStyle = color; ctx.lineWidth = 2; ctx.beginPath();
    values.forEach((value, index) => {
      const x = left + (values.length === 1 ? plotWidth / 2 : plotWidth * index / (values.length - 1));
      const y = top + plotHeight * (1 - value / max);
      index ? ctx.lineTo(x, y) : ctx.moveTo(x, y);
    });
    ctx.stroke();
  };
  drawSeries(flowValues, '#00f2fe');
  drawSeries(packetValues, '#3b82f6');
  ctx.fillStyle = '#94a3b8';
  ctx.fillText('flows', left, height - 8);
  ctx.fillStyle = '#3b82f6';
  ctx.fillText('packets/s', left + 52, height - 8);
}

function drawThreatChart(chart) {
  const { ctx, width, height } = fitCanvas(chart.canvas);
  const threats = chart.threats || [];
  ctx.clearRect(0, 0, width, height);
  const values = threats.length ? threats.map(x => Number(x.count || 0)) : [1];
  const labels = threats.length ? threats.map(x => x.threat || 'Unknown') : ['No threats'];
  const colors = ['#ef4444', '#f59e0b', '#eab308', '#a855f7', '#3b82f6'];
  const total = Math.max(1, values.reduce((sum, value) => sum + value, 0));
  const cx = width * 0.32, cy = height * 0.46, radius = Math.min(width, height) * 0.34;
  let angle = -Math.PI / 2;
  values.forEach((value, index) => {
    const next = angle + Math.PI * 2 * value / total;
    ctx.beginPath(); ctx.moveTo(cx, cy); ctx.arc(cx, cy, radius, angle, next); ctx.closePath();
    ctx.fillStyle = threats.length ? colors[index % colors.length] : '#1e293b'; ctx.fill();
    angle = next;
  });
  ctx.beginPath(); ctx.fillStyle = '#0f172a'; ctx.arc(cx, cy, radius * 0.58, 0, Math.PI * 2); ctx.fill();
  ctx.font = '10px DM Sans, sans-serif';
  labels.slice(0, 5).forEach((label, index) => {
    const y = 22 + index * 20;
    ctx.fillStyle = threats.length ? colors[index % colors.length] : '#64748b';
    ctx.fillRect(width * 0.58, y - 8, 8, 8);
    ctx.fillStyle = '#94a3b8'; ctx.fillText(String(label).slice(0, 22), width * 0.58 + 14, y);
  });
}

// --- LIVE PACKET FLOWS TAB ---
async function fetchActiveFlows(context = requestContext()) {
  beginPanel('flows', context);
  try {
    const data = await apiRequest('/api/flows/active?limit=100');
    if (!isFresh(context)) return;
    activeFlowsData = data.flows || [];
    renderActiveFlows();
    completePanel('flows', context);
  } catch (e) {
    failPanel('flows', context, 'Live traffic unavailable; showing the last successful sample.');
    console.warn('[FLOWS]', e);
  }
}

function renderActiveFlows() {
  const tbody = $('flows-tbody');
  const countEl = $('flows-count');
  if (!tbody) return;

  const query = ($('flow-search')?.value || '').trim().toLowerCase();
  const items = activeFlowsData.filter(f => {
    if (!query) return true;
    return [f.source_ip, f.destination_ip, f.protocol, f.source_port, f.destination_port]
      .some(v => String(v || '').toLowerCase().includes(query));
  });

  if (countEl) {
    countEl.textContent = `${items.length} active packet flow(s)`;
  }

  if (!items.length) {
    setTableState(tbody, 8, 'empty', 'No active packet flows matching the filter.');
    return;
  }

  tbody.innerHTML = items.map(f => {
    const dur = ((f.flow_duration_ms || 0) / 1000).toFixed(2);
    const proto = f.protocol === 6 ? 'TCP' : f.protocol === 17 ? 'UDP' : f.protocol === 1 ? 'ICMP' : f.protocol;
    return `
      <tr>
        <td><code>${escapeHTML(f.source_ip)}:${escapeHTML(f.source_port)}</code></td>
        <td><code>${escapeHTML(f.destination_ip)}:${escapeHTML(f.destination_port)}</code></td>
        <td><span class="badge">${escapeHTML(proto)}</span></td>
        <td>${dur}s</td>
        <td>${(f.total_packets || 0).toLocaleString()}</td>
        <td>${(f.total_bytes || 0).toLocaleString()} B</td>
        <td>${(f.packet_rate || 0).toFixed(1)} /s</td>
        <td>${f.syn_count || 0} / ${f.ack_count || 0}</td>
      </tr>
    `;
  }).join('');
}

// --- INCIDENTS QUEUE TAB ---
async function fetchIncidents(context = requestContext()) {
  beginPanel('incidents', context);
  try {
    const sev = $('filter-severity')?.value || '';
    const query = ($('log-search')?.value || '').trim().toLowerCase();
    let url = '/api/incidents?limit=100';
    if (sev) url += `&severity=${encodeURIComponent(sev)}`;

    const data = await apiRequest(url);
    if (!isFresh(context)) return;
    const incidents = (data.incidents || []).filter(x => {
      if (!query) return true;
      return [x.source_ip, x.destination_ip, x.threat, x.rule_id, x.evidence]
        .some(v => String(v || '').toLowerCase().includes(query));
    });

    $('incidents-count').textContent = `${incidents.length} incident records`;
    const tbody = $('incidents-tbody');
    if (!tbody) return;

    if (!incidents.length) {
      setTableState(tbody, 8, 'empty', 'No incident records match the current filter.');
      completePanel('incidents', context);
      return;
    }

    tbody.innerHTML = incidents.map(i => `
      <tr>
        <td><span class="mono">#${escapeHTML(i.id)}</span><br><small class="muted">${escapeHTML(i.timestamp)}</small></td>
        <td><strong>${escapeHTML(i.threat)}</strong><br><span class="mono muted">${escapeHTML(i.rule_id)}</span></td>
        <td><span class="severity ${escapeHTML(i.severity)}">${escapeHTML(i.severity)}</span></td>
        <td>${escapeHTML(i.confidence || 95)}%</td>
        <td><code>${escapeHTML(i.source_ip)}</code></td>
        <td><code>${escapeHTML(i.destination_ip)}</code></td>
        <td><small>${escapeHTML(i.evidence)}</small></td>
        <td>
          <button class="btn secondary sm" data-action="download-pdf" data-incident-id="${escapeHTML(Number(i.id))}"><i class="fa-solid fa-file-pdf"></i> PDF</button>
        </td>
      </tr>
    `).join('');
    completePanel('incidents', context);
  } catch (e) {
    if (isFresh(context)) {
      const tbody = $('incidents-tbody');
      if (!panelReady.has('incidents')) setTableState(tbody, 8, 'error', 'Unable to load incident records.');
      failPanel('incidents', context, 'Incident API unavailable; retrying.');
    }
    console.warn('[INCIDENTS]', e);
  }
}

// --- IPS FIREWALL TAB ---
async function fetchBlockedIPs(context = requestContext()) {
  beginPanel('blocked', context);
  try {
    const data = await apiRequest('/api/ips/blocked');
    if (!isFresh(context, false)) return;
    $('val-blocked').textContent = (data.active_count || 0).toLocaleString();
    renderBlockedIPsTable(data.history || data.active || []);
    completePanel('blocked', context);
  } catch (e) {
    failPanel('blocked', context, 'Firewall status unavailable; showing the last successful sample.');
    console.warn('[BLOCKED]', e);
  }
}

function renderBlockedIPsTable(history) {
  const tbody = $('blocked-tbody');
  if (!tbody) return;

  if (!history.length) {
    setTableState(tbody, 8, 'empty', 'No host IPs or subnets currently in quarantine.');
    return;
  }

  tbody.innerHTML = history.map(x => {
    const isActive = x.is_active === 1 || x.is_active === true || x.status === 'ACTIVE';
    const target = x.ip || x.ip_address || x.subnet;
    return `
      <tr>
        <td><code>${escapeHTML(target)}</code></td>
        <td>${escapeHTML(x.threat || 'Manual Block')}</td>
        <td><span class="severity ${escapeHTML(x.severity || 'HIGH')}">${escapeHTML(x.severity || 'HIGH')}</span></td>
        <td><small>${escapeHTML(x.blocked_at)}</small></td>
        <td><small>${escapeHTML(x.unblock_at || '15 min')}</small></td>
        <td><small>${escapeHTML(x.action_by || 'AUTOMATED_IPS')}</small></td>
        <td><span class="status ${isActive ? 'bad' : 'good'}">${isActive ? 'IPTABLES DROP' : 'EXPIRED'}</span></td>
        <td>
           ${isActive ? `<button class="btn danger sm" data-action="unblock" data-target="${escapeHTML(target)}"><i class="fa-solid fa-unlock"></i> Unblock</button>` : '—'}
        </td>
      </tr>
    `;
  }).join('');
}

async function handleManualBlock(e) {
  e.preventDefault();
  if (!requireAdminAccess('quarantine an IP')) return;
  const ip = $('block-target-ip').value.trim();
  const reason = $('block-reason').value.trim() || 'MANUAL_ADMIN_BLOCK';
  const duration = $('block-duration').value;

  if (!ip) return;

  try {
    const data = await apiRequest(`/api/ips/block?ip=${encodeURIComponent(ip)}&threat=${encodeURIComponent(reason)}&duration=${duration}`, { method: 'POST', requireAuth: true });
    if (data) {
      $('block-target-ip').value = '';
      $('block-reason').value = '';
      showActionNotice(`Quarantined IP ${ip} successfully for ${duration}s.`);
       pollActiveTabData(true);
    }
  } catch (err) {
    alert(`Failed to quarantine target ${ip}: ` + err.message);
  }
}

async function handleUnblock(ip) {
  if (!requireAdminAccess('unblock an IP')) return;
  if (!confirm(`Unblock target ${ip} and release iptables drop rule?`)) return;
  try {
    await apiRequest(`/api/ips/unblock?ip=${encodeURIComponent(ip)}`, { method: 'POST', requireAuth: true });
    showActionNotice(`Released firewall drop rule for ${ip}.`);
    pollActiveTabData(true);
  } catch (e) {
    alert(`Unable to unblock ${ip}: ` + e.message);
  }
}

async function fetchRules(context = requestContext()) {
  beginPanel('rules', context);
  beginPanel('ml', context);
  try {
    const data = await apiRequest('/api/rules');
    if (!isFresh(context)) return;
    const rules = data.heuristic_rules || [];
    const tbody = $('rules-tbody');
    if (tbody) {
      tbody.innerHTML = rules.map(r => `
        <tr>
          <td><span class="mono">${escapeHTML(r.id)}</span></td>
          <td><strong>${escapeHTML(r.name)}</strong></td>
          <td><span class="mono muted">${escapeHTML(r.threshold)}</span></td>
          <td><span class="severity ${escapeHTML(r.severity)}">${escapeHTML(r.severity)}</span></td>
          <td><span class="badge red">IPTABLES DROP</span></td>
        </tr>
      `).join('') || '<tr><td colspan="5" class="table-empty">No rules registered.</td></tr>';
    }
    renderMLStatusBox(data.ml_status || {});
    completePanel('rules', context);
    completePanel('ml', context);
  } catch (e) {
    failPanel('rules', context, 'Rule registry unavailable; retrying.');
    failPanel('ml', context, 'ML engine status unavailable; retrying.');
    console.warn('[RULES]', e);
  }
}

function renderMLStatusBox(ml) {
  const box = $('ml-status-box');
  if (!box) return;
  const ensemble = ml.layer2_multi_model_ensemble || (ml.layer2_random_forest_loaded && ml.layer2_xgboost_loaded);
  box.innerHTML = [
    ['Layer 1 · Heuristic threshold rule engine (Deterministic)', true],
    ['Layer 2 · RF + XGBoost multi-model ensemble', ensemble],
    ['Layer 3 · Self-learning anomaly engine (Isolation Forest)', ml.layer3_self_learning_loaded]
  ].map(x => `
    <div class="model-row">
      <span>${x[0]}</span>
      <strong class="status ${x[1] ? 'good' : 'neutral'}">${x[1] ? 'ACTIVE' : 'OFFLINE'}</strong>
    </div>
  `).join('') + `
    <p class="muted" style="margin-top:14px; font-size:12px;">
      Dataset Trained: ${escapeHTML(ml.dataset_trained || 'NSL-KDD + CICIDS2017')}<br>
      Strategy: Soft-probability weighted ensemble &amp; online baseline scoring.
    </p>
  `;
}

// --- FORENSICS VAULT TAB ---
async function fetchForensicEvidence(context) {
  if (!context) return pollActiveTabData(true);
  if (!requireAdminAccess('view forensic evidence')) {
    clearForensicContent();
    return;
  }
  beginPanel('forensics', context);
  try {
    const data = await apiRequest('/api/forensics/evidence?limit=50', { requireAuth: true });
    if (!isFresh(context)) return;
    renderForensicsTable(data.evidence || []);
    completePanel('forensics', context);
  } catch (e) {
    if (isFresh(context)) {
      clearForensicContent('Unable to load protected evidence. Sign in again if the session expired.');
      failPanel('forensics', context, 'Protected evidence unavailable; retrying.');
    }
    console.warn('[FORENSICS]', e);
  }
}

function clearForensicContent(message = 'Protected forensic evidence is locked. Sign in to view the vault.') {
  const tbody = $('forensics-tbody');
  if (tbody) setTableState(tbody, 7, 'locked', message);
  panelReady.delete('forensics');
  setPanelState('forensics', 'locked', message);
}

function renderForensicsTable(artifacts) {
  const tbody = $('forensics-tbody');
  if (!tbody) return;

  if (!artifacts.length) {
    setTableState(tbody, 7, 'empty', 'No PCAP evidence artifacts currently in vault.');
    return;
  }

  tbody.innerHTML = artifacts.map(x => `
    <tr>
      <td><span class="mono">#${escapeHTML(x.incident_id)}</span><br><small class="muted">${escapeHTML(x.timestamp)}</small></td>
      <td><strong>${escapeHTML(x.threat)}</strong><br><span class="mono muted">${escapeHTML(x.rule_id)}</span></td>
      <td><code>${escapeHTML(x.source_ip)} → ${escapeHTML(x.destination_ip)}</code></td>
      <td><code>${escapeHTML(x.pcap_path || 'record_only')}</code></td>
      <td><code title="${escapeHTML(x.sha256_hash)}">${escapeHTML(x.sha256_hash ? x.sha256_hash.slice(0, 16) + '…' : 'pending')}</code></td>
      <td><span class="status good" id="integrity-badge-${Number(x.incident_id)}">VERIFIED INTACT</span></td>
      <td>
        <button class="btn secondary sm" data-action="verify-evidence" data-incident-id="${escapeHTML(Number(x.incident_id))}"><i class="fa-solid fa-check-double"></i> Verify</button>
        ${x.pcap_path ? `<button class="btn secondary sm" data-action="download-pcap" data-incident-id="${escapeHTML(Number(x.incident_id))}"><i class="fa-solid fa-file-arrow-down"></i> PCAP</button>` : ''}
      </td>
    </tr>
  `).join('');
}

async function verifyEvidenceIntegrity(incidentId) {
  if (!requireAdminAccess('verify evidence')) return;
  try {
    const data = await apiRequest(`/api/forensics/verify?incident_id=${incidentId}`, { method: 'POST', requireAuth: true });
    const badge = $(`integrity-badge-${incidentId}`);
    if (badge) {
      const isOk = data.valid;
      badge.textContent = isOk ? 'VERIFIED INTACT' : 'TAMPER WARNING';
      badge.className = `status ${isOk ? 'good' : 'bad'}`;
    }
    showActionNotice(`Incident #${incidentId} evidence verification: ${data.message || (data.valid ? 'Cryptographic SHA-256 Hash Verified Intact' : 'Hash Mismatch!')}`);
  } catch (e) {
    alert(`Verification failed for incident #${incidentId}: ` + e.message);
  }
}

async function verifyForensicChain() {
  if (!requireAdminAccess('verify the evidence chain')) return;
  try {
    const data = await apiRequest('/api/forensics/verify-chain', { requireAuth: true });
    const isOk = data.valid;
    alert(`${isOk ? '✅ Merkle Evidence Chain Verified' : '⚠️ Evidence Chain Warning'}\n${data.message || data.status || ''}`);
  } catch (e) {
    alert('Unable to verify evidence chain: ' + e.message);
  }
}

// --- ATTACK SIMULATION & ACTIONS ---
async function triggerSimulatedAttack() {
  if (!requireAdminAccess('simulate an attack')) return;
  const attacks = ['PORT_SCAN', 'SYN_FLOOD', 'EXFILTRATION', 'BOTNET_SUBNET'];
  const chosen = attacks[Math.floor(Math.random() * attacks.length)];
  try {
    showActionNotice(`Simulating threat attack vector: ${chosen}…`);
    const res = await apiRequest(`/api/simulate/attack?attack_type=${chosen}`, { method: 'POST', requireAuth: true });
    showActionNotice(`⚡ ${res.message || `Attack '${res.threat}' simulated. Incident #${res.incident_id} logged.`}`);
    pollActiveTabData(true);
  } catch (e) {
    alert('Attack simulation failed: ' + e.message);
  }
}

async function handleClearLogs() {
  if (!requireAdminAccess('clear incident logs')) return;
  if (!confirm('Clear all historical incident logs from database?')) return;
  try {
    const res = await apiRequest('/api/incidents/clear', { method: 'POST', requireAuth: true });
    showActionNotice(res.message || 'Cleared incident logs.');
    pollActiveTabData(true);
  } catch (e) {
    alert('Failed to clear logs: ' + e.message);
  }
}

async function downloadProtectedFile(url, filename, action) {
  if (!requireAdminAccess(action)) return;
  try {
    const response = await apiRequest(url, { requireAuth: true });
    const blob = await response.blob();
    const objectUrl = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = objectUrl;
    anchor.download = filename;
    anchor.rel = 'noopener';
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
    showActionNotice(`${action.charAt(0).toUpperCase() + action.slice(1)} ready for download.`);
  } catch (err) {
    showActionNotice(`Unable to ${action}: ${err.message}`);
  }
}

function downloadPDFReport(incidentId) {
  const id = Number(incidentId);
  if (!Number.isInteger(id) || id < 1) {
    showActionNotice('Unable to download the PDF: invalid incident ID.');
    return;
  }
  return downloadProtectedFile(`/api/reports/pdf/${id}`, `neurashield-incident-${id}.pdf`, 'download the PDF report');
}

function downloadEvidencePcap(incidentId) {
  const id = Number(incidentId);
  if (!Number.isInteger(id) || id < 1) {
    showActionNotice('Unable to download the PCAP: invalid incident ID.');
    return;
  }
  return downloadProtectedFile(`/api/forensics/download/${id}`, `neurashield-evidence-${id}.pcap`, 'download the PCAP evidence');
}

function exportCSVLog() {
  return downloadProtectedFile('/api/logs/export', 'neurashield-incidents.csv', 'export the incident CSV');
}

function showActionNotice(msg) {
  const el = $('action-message');
  if (!el) return;
  el.textContent = msg;
  el.hidden = !msg;
  if (authNoticeTimer) clearTimeout(authNoticeTimer);
  if (msg) {
    authNoticeTimer = setTimeout(() => { el.hidden = true; }, 5000);
  }
}
