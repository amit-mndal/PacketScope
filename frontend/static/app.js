/* ============================================================
   PacketScope — app.js
   All dashboard logic: Auth, WebSocket, Charts, API calls,
   Live table, Logs search, Rules CRUD, Alerts
   ============================================================ */

'use strict';

// ── Config ────────────────────────────────────────────────────────────────────
const API  = '';           // same origin — FastAPI serves the frontend
const WS_URL = `ws://${location.host}/ws`;

// ── Auth guard ────────────────────────────────────────────────────────────────
const token = localStorage.getItem('ps_token');
if (!token) { window.location.href = '/login'; }

function authHeaders() {
  return { 'Authorization': `Bearer ${token}`, 'Content-Type': 'application/json' };
}

async function apiFetch(path, opts = {}) {
  const res = await fetch(API + path, {
    ...opts,
    headers: { ...authHeaders(), ...(opts.headers || {}) },
  });
  if (res.status === 401) {
    localStorage.removeItem('ps_token');
    window.location.href = '/login';
  }
  return res;
}

// ── Navigation ────────────────────────────────────────────────────────────────
const pageTitles = {
  live:   'Live Monitor',
  logs:   'Packet Logs',
  alerts: 'Alerts',
  rules:  'Rules',
};

document.querySelectorAll('.nav-item[data-page]').forEach(item => {
  item.addEventListener('click', () => navigateTo(item.dataset.page));
});

function navigateTo(pageId) {
  document.querySelectorAll('.nav-item[data-page]').forEach(n => n.classList.remove('active'));
  document.querySelector(`.nav-item[data-page="${pageId}"]`)?.classList.add('active');
  document.querySelectorAll('.page').forEach(p => p.classList.remove('active'));
  document.getElementById(`page-${pageId}`)?.classList.add('active');
  document.getElementById('pageTitle').textContent = pageTitles[pageId] || pageId;

  if (pageId === 'logs')   loadLogs();
  if (pageId === 'alerts') loadAlerts();
  if (pageId === 'rules')  loadRules();
}

document.getElementById('signOutBtn').addEventListener('click', () => {
  localStorage.removeItem('ps_token');
  localStorage.removeItem('ps_user');
  window.location.href = '/login';
});

// ── Helpers ───────────────────────────────────────────────────────────────────
function fmtBytes(b) {
  if (b == null) return '0 B';
  if (b < 1024)       return b + ' B';
  if (b < 1048576)    return (b / 1024).toFixed(1) + ' KB';
  if (b < 1073741824) return (b / 1048576).toFixed(2) + ' MB';
  return (b / 1073741824).toFixed(2) + ' GB';
}

function fmtTime(ts) {
  if (!ts) return '—';
  const d = new Date(ts * 1000);
  return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

function fmtNum(n) {
  return (n || 0).toLocaleString();
}

function actionPill(action) {
  const map = { allow: 'pill-allow', block: 'pill-block', log: 'pill-log' };
  return `<span class="pill ${map[action] || 'pill-log'}">${action}</span>`;
}

function escHtml(s) {
  return String(s || '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
}

// App colours for bar chart
const APP_COLORS = {
  YouTube:   '#ff4444',
  Netflix:   '#e50914',
  Facebook:  '#1877f2',
  Instagram: '#c13584',
  TikTok:    '#010101',
  Twitter:   '#1da1f2',
  WhatsApp:  '#25d366',
  Spotify:   '#1db954',
  Discord:   '#5865f2',
  Zoom:      '#2d8cff',
  Google:    '#4285f4',
  Amazon:    '#ff9900',
  GitHub:    '#6e5494',
  Telegram:  '#2ca5e0',
  Reddit:    '#ff4500',
  DNS:       '#94a3b8',
  HTTP:      '#64748b',
  SSH:       '#f59e0b',
  Unknown:   '#3f3f46',
};

function appColor(name) {
  return APP_COLORS[name] || '#6366f1';
}

// ── Bandwidth Chart (Canvas) ───────────────────────────────────────────────────
const BW_POINTS = 30;
const bwData    = Array(BW_POINTS).fill(0);
let   bwLabels  = Array(BW_POINTS).fill('');
let   bwChart   = null;

function initBwChart() {
  const canvas = document.getElementById('bwChart');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');

  // Resize canvas to wrapper
  function resize() {
    const wrap = canvas.parentElement;
    canvas.width  = wrap.clientWidth  * devicePixelRatio;
    canvas.height = wrap.clientHeight * devicePixelRatio;
    canvas.style.width  = wrap.clientWidth  + 'px';
    canvas.style.height = wrap.clientHeight + 'px';
    ctx.scale(devicePixelRatio, devicePixelRatio);
    drawChart(ctx, canvas.clientWidth, canvas.clientHeight);
  }

  window.addEventListener('resize', resize);
  resize();
  bwChart = { ctx, canvas, resize };
}

function drawChart(ctx, w, h) {
  ctx.clearRect(0, 0, w, h);

  const pad = { top: 8, right: 8, bottom: 22, left: 40 };
  const cw = w - pad.left - pad.right;
  const ch = h - pad.top  - pad.bottom;

  const max = Math.max(...bwData, 10);

  // Grid lines
  ctx.strokeStyle = 'rgba(255,255,255,0.05)';
  ctx.lineWidth   = 1;
  [0.25, 0.5, 0.75, 1].forEach(frac => {
    const y = pad.top + ch * (1 - frac);
    ctx.beginPath();
    ctx.moveTo(pad.left, y);
    ctx.lineTo(pad.left + cw, y);
    ctx.stroke();

    // Y labels
    ctx.fillStyle = '#52525b';
    ctx.font      = '10px Inter, system-ui';
    ctx.textAlign = 'right';
    ctx.fillText(fmtBytes(max * frac), pad.left - 4, y + 3);
  });

  // Area fill
  const pts = bwData.map((v, i) => ({
    x: pad.left + (i / (BW_POINTS - 1)) * cw,
    y: pad.top  + ch * (1 - v / max),
  }));

  const grad = ctx.createLinearGradient(0, pad.top, 0, pad.top + ch);
  grad.addColorStop(0,   'rgba(99,102,241,0.22)');
  grad.addColorStop(1,   'rgba(99,102,241,0)');

  ctx.beginPath();
  ctx.moveTo(pts[0].x, pad.top + ch);
  pts.forEach(p => ctx.lineTo(p.x, p.y));
  ctx.lineTo(pts[pts.length-1].x, pad.top + ch);
  ctx.closePath();
  ctx.fillStyle = grad;
  ctx.fill();

  // Line
  ctx.beginPath();
  ctx.strokeStyle = '#6366f1';
  ctx.lineWidth   = 1.5;
  ctx.lineJoin    = 'round';
  pts.forEach((p, i) => i === 0 ? ctx.moveTo(p.x, p.y) : ctx.lineTo(p.x, p.y));
  ctx.stroke();

  // X axis time labels (every 5 points)
  ctx.fillStyle = '#52525b';
  ctx.font      = '10px Inter, system-ui';
  ctx.textAlign = 'center';
  pts.forEach((p, i) => {
    if (i % 5 === 0 && bwLabels[i]) {
      ctx.fillText(bwLabels[i], p.x, pad.top + ch + 14);
    }
  });
}

function pushBwPoint(bytes) {
  bwData.push(bytes);
  bwLabels.push(new Date().toLocaleTimeString([], { minute: '2-digit', second: '2-digit' }));
  if (bwData.length   > BW_POINTS) bwData.shift();
  if (bwLabels.length > BW_POINTS) bwLabels.shift();
  if (bwChart) {
    const { ctx, canvas } = bwChart;
    ctx.setTransform(devicePixelRatio, 0, 0, devicePixelRatio, 0, 0);
    drawChart(ctx, canvas.clientWidth, canvas.clientHeight);
  }
}

// ── Stats polling ─────────────────────────────────────────────────────────────
let lastTotal = 0;
let ppsWindow = [];

async function fetchStats() {
  try {
    const res  = await apiFetch('/api/stats');
    const data = await res.json();

    document.getElementById('m-total').textContent       = fmtNum(data.total);
    document.getElementById('m-allowed').textContent     = fmtNum(data.allowed);
    document.getElementById('m-blocked').textContent     = fmtNum(data.blocked);
    document.getElementById('m-bytes').textContent       = fmtBytes(data.total_bytes);
    document.getElementById('m-proto-sub').textContent   = `TCP ${fmtNum(data.tcp)} · UDP ${fmtNum(data.udp)}`;
    document.getElementById('liveCounter').textContent   = fmtNum(data.total) + ' pkts';

    // Pass rate
    const passRate = data.total > 0 ? Math.round(data.allowed / data.total * 100) : 0;
    document.getElementById('m-allowed-sub').textContent = `${passRate}% pass rate`;
    document.getElementById('m-blocked-sub').textContent = data.blocked > 0
      ? `${data.blocked} rule matches` : 'No blocks yet';
    document.getElementById('m-total-sub').textContent   = `${fmtNum(data.total)} packets seen`;

    // PPS
    const now  = Date.now();
    const diff = data.total - lastTotal;
    lastTotal  = data.total;
    ppsWindow.push({ t: now, v: diff });
    ppsWindow = ppsWindow.filter(p => now - p.t < 10000);
    const pps = Math.round(ppsWindow.reduce((a, p) => a + p.v, 0) / 10);
    document.getElementById('ppsBadge').textContent = `${pps} pps`;

    // Bandwidth history from DB
    if (data.bandwidth_history?.length) {
      const latest = data.bandwidth_history[data.bandwidth_history.length - 1];
      pushBwPoint(latest.byte_count || 0);
    }

    // Alert badge
    const unseen = data.unseen_alerts || 0;
    const badge  = document.getElementById('alertBadge');
    if (unseen > 0) {
      badge.textContent = unseen;
      badge.classList.remove('hidden');
    } else {
      badge.classList.add('hidden');
    }

    // Engine status
    const engineBadge = document.getElementById('engineBadge');
    if (data.engine_running) {
      engineBadge.textContent  = '● Running';
      engineBadge.className    = 'badge badge-green';
    } else {
      engineBadge.textContent  = '○ Stopped';
      engineBadge.className    = 'badge badge-amber';
    }

    // Top apps bar chart
    renderAppBars(data.top_apps || []);

    // Top talkers
    renderStatList('topTalkers', data.top_talkers || [], r =>
      `<span class="stat-label">${escHtml(r.src_ip)}</span>
       <span class="stat-value">${fmtNum(r.cnt)} pkts</span>`
    );

    // Top domains
    renderStatList('topDomains', data.top_domains || [], r =>
      `<span class="stat-label" style="color:var(--blue)">${escHtml(r.domain)}</span>
       <span class="stat-value">${fmtNum(r.cnt)}</span>`
    );

  } catch (e) {
    console.warn('Stats fetch failed', e);
  }
}

function renderAppBars(apps) {
  const el  = document.getElementById('appBars');
  if (!apps.length) return;
  const max = apps[0].cnt || 1;
  el.innerHTML = apps.map(a => `
    <div class="bar-row">
      <span class="bar-label">${escHtml(a.app)}</span>
      <div class="bar-track">
        <div class="bar-fill" style="width:${Math.round(a.cnt/max*100)}%;background:${appColor(a.app)}"></div>
      </div>
      <span class="bar-count">${fmtNum(a.cnt)}</span>
    </div>
  `).join('');
}

function renderStatList(elId, items, rowFn) {
  const el = document.getElementById(elId);
  if (!items.length) {
    el.innerHTML = '<div class="empty-state" style="padding:16px"><p>No data yet</p></div>';
    return;
  }
  el.innerHTML = items.map(r =>
    `<div class="stat-row">${rowFn(r)}</div>`
  ).join('');
}

// ── WebSocket live table ───────────────────────────────────────────────────────
let wsPaused   = false;
let liveBuffer = [];
const MAX_LIVE  = 120;

const pauseBtn = document.getElementById('pauseBtn');
pauseBtn.addEventListener('click', () => {
  wsPaused = !wsPaused;
  pauseBtn.textContent = wsPaused ? 'Resume' : 'Pause';
  pauseBtn.className   = wsPaused ? 'btn btn-danger' : 'btn btn-ghost';
  pauseBtn.style.cssText = 'padding:4px 10px;font-size:11px';
});

function connectWS() {
  const ws      = new WebSocket(WS_URL);
  const wsBadge = document.getElementById('wsBadge');

  ws.onopen = () => {
    wsBadge.textContent = '● Connected';
    wsBadge.className   = 'badge badge-green';
  };

  ws.onclose = () => {
    wsBadge.textContent = '○ Reconnecting…';
    wsBadge.className   = 'badge badge-amber';
    setTimeout(connectWS, 3000);
  };

  ws.onerror = () => ws.close();

  ws.onmessage = (e) => {
    try {
      const pkt = JSON.parse(e.data);
      if (pkt.type === 'ping') return;
      if (wsPaused) return;

      liveBuffer.unshift(pkt);
      if (liveBuffer.length > MAX_LIVE) liveBuffer.length = MAX_LIVE;
      renderLiveTable();
    } catch {}
  };
}

function renderLiveTable() {
  const tbody = document.getElementById('liveTable');
  if (!liveBuffer.length) return;

  tbody.innerHTML = liveBuffer.map(p => `
    <tr>
      <td class="mono" style="color:var(--text-muted)">${fmtTime(p.ts)}</td>
      <td class="td-ip">${escHtml(p.src_ip)}</td>
      <td class="td-ip">${escHtml(p.dst_ip)}</td>
      <td class="td-port">${escHtml(p.protocol)}/${p.dst_port}</td>
      <td>${escHtml(p.app || '—')}</td>
      <td class="td-domain">${escHtml(p.domain || '—')}</td>
      <td class="mono" style="color:var(--text-muted)">${fmtBytes(p.bytes)}</td>
      <td>${actionPill(p.action)}</td>
    </tr>
  `).join('');
}

// ── Packet Logs (search + pagination) ────────────────────────────────────────
let logsOffset = 0;
const LOGS_LIMIT = 100;

function getLogFilters() {
  return {
    src_ip:   document.getElementById('f-srcip').value.trim(),
    dst_ip:   document.getElementById('f-dstip').value.trim(),
    domain:   document.getElementById('f-domain').value.trim(),
    app:      document.getElementById('f-app').value.trim(),
    protocol: document.getElementById('f-proto').value,
    action:   document.getElementById('f-action').value,
  };
}

async function loadLogs() {
  const filters  = getLogFilters();
  const params   = new URLSearchParams({ limit: LOGS_LIMIT, offset: logsOffset });
  Object.entries(filters).forEach(([k, v]) => v && params.set(k, v));

  try {
    const res  = await apiFetch(`/api/packets?${params}`);
    const data = await res.json();
    renderLogsTable(data.packets || []);
    document.getElementById('logsCount').textContent =
      `${fmtNum(data.total)} total · showing ${logsOffset + 1}–${Math.min(logsOffset + LOGS_LIMIT, data.total)}`;
    document.getElementById('logsPrevBtn').disabled = logsOffset === 0;
    document.getElementById('logsNextBtn').disabled = logsOffset + LOGS_LIMIT >= data.total;
  } catch (e) {
    console.warn('Logs fetch failed', e);
  }
}

function renderLogsTable(packets) {
  const tbody = document.getElementById('logsTable');
  if (!packets.length) {
    tbody.innerHTML = '<tr><td colspan="11"><div class="empty-state"><p>No packets match your filters</p></div></td></tr>';
    return;
  }
  tbody.innerHTML = packets.map(p => `
    <tr>
      <td class="mono" style="color:var(--text-muted)">${p.id}</td>
      <td class="mono" style="color:var(--text-muted)">${fmtTime(p.ts)}</td>
      <td class="td-ip">${escHtml(p.src_ip)}</td>
      <td class="td-ip">${escHtml(p.dst_ip)}</td>
      <td class="mono">${escHtml(p.protocol)}</td>
      <td class="td-port">${p.src_port}→${p.dst_port}</td>
      <td>${escHtml(p.app || '—')}</td>
      <td class="td-domain">${escHtml(p.domain || '—')}</td>
      <td class="mono" style="color:var(--text-muted)">${fmtBytes(p.bytes)}</td>
      <td class="mono" style="color:var(--text-muted);font-size:11px">${escHtml(p.flags || '—')}</td>
      <td>${actionPill(p.action)}</td>
    </tr>
  `).join('');
}

document.getElementById('searchBtn').addEventListener('click', () => {
  logsOffset = 0; loadLogs();
});

document.getElementById('clearBtn').addEventListener('click', () => {
  ['f-srcip','f-dstip','f-domain','f-app','f-proto','f-action']
    .forEach(id => { document.getElementById(id).value = ''; });
  logsOffset = 0; loadLogs();
});

document.getElementById('logsPrevBtn').addEventListener('click', () => {
  logsOffset = Math.max(0, logsOffset - LOGS_LIMIT); loadLogs();
});

document.getElementById('logsNextBtn').addEventListener('click', () => {
  logsOffset += LOGS_LIMIT; loadLogs();
});

// Search on Enter key
['f-srcip','f-dstip','f-domain','f-app'].forEach(id => {
  document.getElementById(id).addEventListener('keydown', e => {
    if (e.key === 'Enter') { logsOffset = 0; loadLogs(); }
  });
});

// ── Alerts ────────────────────────────────────────────────────────────────────
async function loadAlerts() {
  try {
    const res    = await apiFetch('/api/alerts?limit=60');
    const alerts = await res.json();
    renderAlerts(alerts);
    document.getElementById('alertBadge').classList.add('hidden');
  } catch (e) {
    console.warn('Alerts fetch failed', e);
  }
}

function renderAlerts(alerts) {
  const el = document.getElementById('alertsList');
  if (!alerts.length) {
    el.innerHTML = '<div class="empty-state"><p>No alerts — traffic looks clean ✓</p></div>';
    return;
  }
  el.innerHTML = alerts.map(a => {
    const cls  = a.severity === 'danger' ? 'alert-danger' : 'alert-warning';
    const icon = a.severity === 'danger' ? '🔴' : '⚠️';
    return `
      <div class="alert-item ${cls}">
        <span style="font-size:15px">${icon}</span>
        <div class="alert-body">
          <div class="alert-title">${escHtml(a.title)}</div>
          <div class="alert-detail">${escHtml(a.detail)}</div>
        </div>
        <span class="alert-time">${fmtTime(a.ts)}</span>
      </div>
    `;
  }).join('');
}

document.getElementById('refreshAlertsBtn').addEventListener('click', loadAlerts);

// ── Rules ─────────────────────────────────────────────────────────────────────
async function loadRules() {
  try {
    const res   = await apiFetch('/api/rules');
    const rules = await res.json();
    renderRules(rules);
    document.getElementById('rulesCount').textContent = `${rules.length} rules`;
  } catch (e) {
    console.warn('Rules fetch failed', e);
  }
}

function renderRules(rules) {
  const tbody = document.getElementById('rulesTable');
  if (!rules.length) {
    tbody.innerHTML = '<tr><td colspan="7"><div class="empty-state"><p>No rules yet</p></div></td></tr>';
    return;
  }
  tbody.innerHTML = rules.map(r => `
    <tr>
      <td><span class="rule-type rule-${r.type}">${r.type}</span></td>
      <td class="mono" style="color:var(--text-primary)">${escHtml(r.value)}</td>
      <td>${actionPill(r.action)}</td>
      <td class="mono">${r.priority}</td>
      <td style="color:var(--text-secondary);max-width:200px">${escHtml(r.description || '—')}</td>
      <td>
        <button class="toggle-btn ${r.enabled ? 'on' : 'off'}"
                onclick="toggleRule(${r.id}, this)"
                title="${r.enabled ? 'Disable' : 'Enable'} rule"></button>
      </td>
      <td>
        <button class="btn btn-danger" style="padding:3px 10px;font-size:11px"
                onclick="deleteRule(${r.id})">Delete</button>
      </td>
    </tr>
  `).join('');
}

async function toggleRule(id, btn) {
  try {
    const res  = await apiFetch(`/api/rules/${id}/toggle`, { method: 'PATCH' });
    const rule = await res.json();
    btn.className = `toggle-btn ${rule.enabled ? 'on' : 'off'}`;
  } catch (e) {
    console.warn('Toggle failed', e);
  }
}

async function deleteRule(id) {
  if (!confirm('Delete this rule?')) return;
  try {
    await apiFetch(`/api/rules/${id}`, { method: 'DELETE' });
    loadRules();
  } catch (e) {
    console.warn('Delete failed', e);
  }
}

document.getElementById('addRuleBtn').addEventListener('click', async () => {
  const type  = document.getElementById('ruleType').value;
  const value = document.getElementById('ruleValue').value.trim();
  const action= document.getElementById('ruleAction').value;
  const prio  = parseInt(document.getElementById('rulePriority').value) || 5;
  const desc  = document.getElementById('ruleDesc').value.trim();
  const msg   = document.getElementById('ruleMsg');

  if (!value) { msg.textContent = '⚠ Value is required'; msg.style.color = 'var(--red)'; return; }

  try {
    const res = await apiFetch('/api/rules', {
      method: 'POST',
      body: JSON.stringify({ type, value, action, priority: prio, description: desc }),
    });
    if (!res.ok) {
      const err = await res.json();
      throw new Error(err.detail || 'Failed to add rule');
    }
    document.getElementById('ruleValue').value = '';
    document.getElementById('ruleDesc').value  = '';
    msg.textContent    = '✓ Rule added';
    msg.style.color    = 'var(--green)';
    setTimeout(() => { msg.textContent = ''; }, 3000);
    loadRules();
  } catch (e) {
    msg.textContent = '⚠ ' + e.message;
    msg.style.color = 'var(--red)';
  }
});

// ── Export CSV ────────────────────────────────────────────────────────────────
document.getElementById('exportCsvBtn').addEventListener('click', async () => {
  const res  = await apiFetch('/api/export/csv');
  const blob = await res.blob();
  const url  = URL.createObjectURL(blob);
  const a    = document.createElement('a');
  a.href     = url;
  a.download = `packets_${Date.now()}.csv`;
  a.click();
  URL.revokeObjectURL(url);
});

// ── Init ──────────────────────────────────────────────────────────────────────
initBwChart();
connectWS();
fetchStats();
setInterval(fetchStats, 4000);   // poll stats every 4 seconds