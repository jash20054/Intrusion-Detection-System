/* ═══════════════════════════════════════════════════════════════
   IDS-ML Dashboard  –  Main JavaScript
   ═══════════════════════════════════════════════════════════════ */
'use strict';

// ── Constants ──────────────────────────────────────────────────
const POLL_INTERVAL_MS = 2500;
const SPARKLINE_MAX    = 40;   // data points in packet-rate chart
const CHART_COLORS = {
  accent:  'rgba(56,189,248,',
  accent2: 'rgba(129,140,248,',
  danger:  'rgba(244,63,94,',
  warn:    'rgba(251,146,60,',
  ok:      'rgba(52,211,153,',
};
const SEV_COLORS = { high: '#f43f5e', medium: '#fb923c', low: '#34d399' };
const PROTO_PALETTE = ['#38bdf8','#818cf8','#34d399','#fb923c','#f43f5e','#a78bfa'];

// ── State ───────────────────────────────────────────────────────
let prevStats   = null;
let allAlerts   = [];
let packetSpark = [];
let alertCount  = 0;
let prevAlertTs = null;

// ── Chart instances ─────────────────────────────────────────────
let packetChart, protoChart, sevChart, protoBarChart, alertTimeChart, accChart, f1Chart;

// ── Chart defaults ──────────────────────────────────────────────
Chart.defaults.color            = '#637083';
Chart.defaults.font.family      = "'Inter', sans-serif";
Chart.defaults.font.size        = 11;
Chart.defaults.borderColor      = 'rgba(255,255,255,0.06)';
Chart.defaults.plugins.legend.display = false;

const gridOpts = {
  color: 'rgba(255,255,255,0.05)',
  drawBorder: false,
};
const tickOpts = { maxTicksLimit: 5 };

// ── Utility helpers ─────────────────────────────────────────────
const $  = (id) => document.getElementById(id);
const fmtNum   = (n) => n == null ? '–' : Number(n).toLocaleString();
const fmtPct   = (n) => (n * 100).toFixed(1) + '%';
const fmtScore = (s) => s == null ? '–' : Number(s).toFixed(3);
const fmtTime  = (ts) => {
  if (!ts) return '–';
  const d = new Date(ts * 1000);
  return d.toLocaleTimeString();
};
const fmtUptime = (s) => {
  if (s == null) return '–';
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const sc = Math.floor(s % 60);
  return h > 0 ? `${h}h ${m}m ${sc}s` : m > 0 ? `${m}m ${sc}s` : `${sc}s`;
};

// ── Navigation ──────────────────────────────────────────────────
const sections = ['overview', 'alerts', 'traffic', 'models'];
const sectionTitles = { overview: 'Overview', alerts: 'Alerts', traffic: 'Traffic Analysis', models: 'Model Performance' };

function showSection(name) {
  sections.forEach(s => {
    $(`sec-${s}`).classList.toggle('hidden', s !== name);
    const link = document.querySelector(`.nav-item[data-section="${s}"]`);
    if (link) link.classList.toggle('active', s === name);
  });
  $('pageTitle').textContent = sectionTitles[name] || name;
}

document.querySelectorAll('.nav-item').forEach(item => {
  item.addEventListener('click', (e) => {
    e.preventDefault();
    showSection(item.dataset.section);
    if (item.dataset.section === 'models') loadMetrics();
    if (window.innerWidth <= 768) $('sidebar').classList.remove('open');
  });
});

$('sidebarToggle').addEventListener('click', () => {
  $('sidebar').classList.toggle('open');
});

// ── Toast notifications ─────────────────────────────────────────
function showToast(sev, title, msg) {
  const iconSvg = `<svg class="toast-icon ${sev}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
    <path d="M10.29 3.86L1.82 18a2 2 0 001.71 3h16.94a2 2 0 001.71-3L13.71 3.86a2 2 0 00-3.42 0z"/>
    <line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/>
  </svg>`;
  const el = document.createElement('div');
  el.className = `toast ${sev}`;
  el.innerHTML = `${iconSvg}<div class="toast-body"><div class="toast-title">${title}</div><div class="toast-msg">${msg}</div></div>`;
  $('toastContainer').prepend(el);
  setTimeout(() => {
    el.classList.add('leaving');
    setTimeout(() => el.remove(), 260);
  }, 4500);
}

// ── KPI update helper ───────────────────────────────────────────
function updateKPI(id, rawVal, formatted) {
  const el = $(id);
  if (!el) return;
  const prev = el.dataset.raw;
  if (prev !== String(rawVal)) {
    el.textContent = formatted;
    el.dataset.raw = rawVal;
    el.classList.remove('bump');
    void el.offsetWidth; // force reflow
    el.classList.add('bump');
  }
}

// ── Chart init ──────────────────────────────────────────────────
function initCharts() {
  // Packet rate sparkline
  packetChart = new Chart($('packetChart'), {
    type: 'line',
    data: {
      labels: [],
      datasets: [{
        data: [],
        borderColor: '#38bdf8',
        backgroundColor: 'rgba(56,189,248,0.08)',
        borderWidth: 2,
        pointRadius: 0,
        fill: true,
        tension: 0.4,
      }]
    },
    options: {
      responsive: true, maintainAspectRatio: false, animation: { duration: 300 },
      scales: {
        x: { display: false },
        y: { grid: gridOpts, ticks: tickOpts, border: { display: false } }
      },
      plugins: { tooltip: { callbacks: { label: ctx => ` ${fmtNum(ctx.parsed.y)} pkts` } } }
    }
  });

  // Protocol doughnut
  protoChart = new Chart($('protoChart'), {
    type: 'doughnut',
    data: { labels: [], datasets: [{ data: [], backgroundColor: PROTO_PALETTE, borderWidth: 0, hoverOffset: 4 }] },
    options: {
      responsive: true, maintainAspectRatio: false, cutout: '72%', animation: { duration: 500 },
      plugins: { tooltip: { callbacks: { label: ctx => ` ${ctx.label}: ${fmtNum(ctx.parsed)}` } } }
    }
  });

  // Severity bar
  sevChart = new Chart($('sevChart'), {
    type: 'bar',
    data: {
      labels: ['High', 'Medium', 'Low'],
      datasets: [{ data: [0,0,0], backgroundColor: [SEV_COLORS.high, SEV_COLORS.medium, SEV_COLORS.low], borderRadius: 5 }]
    },
    options: {
      responsive: true, maintainAspectRatio: false, animation: { duration: 400 },
      scales: {
        x: { grid: { display: false }, border: { display: false } },
        y: { grid: gridOpts, ticks: tickOpts, border: { display: false } }
      }
    }
  });
}

function initTrafficCharts() {
  protoBarChart = new Chart($('protoBarChart'), {
    type: 'bar',
    data: { labels: [], datasets: [{ data: [], backgroundColor: PROTO_PALETTE, borderRadius: 6 }] },
    options: {
      responsive: true, maintainAspectRatio: false,
      scales: {
        x: { grid: { display: false }, border: { display: false } },
        y: { grid: gridOpts, ticks: tickOpts, border: { display: false } }
      }
    }
  });

  alertTimeChart = new Chart($('alertTimeChart'), {
    type: 'line',
    data: {
      labels: [],
      datasets: [
        { label: 'High',   data: [], borderColor: SEV_COLORS.high,   backgroundColor: 'rgba(244,63,94,0.08)',  borderWidth: 2, pointRadius: 3, fill: true, tension: 0.4 },
        { label: 'Medium', data: [], borderColor: SEV_COLORS.medium, backgroundColor: 'rgba(251,146,60,0.08)', borderWidth: 2, pointRadius: 3, fill: true, tension: 0.4 },
        { label: 'Low',    data: [], borderColor: SEV_COLORS.low,    backgroundColor: 'rgba(52,211,153,0.08)', borderWidth: 2, pointRadius: 3, fill: true, tension: 0.4 },
      ]
    },
    options: {
      responsive: true, maintainAspectRatio: false,
      plugins: { legend: { display: true, labels: { boxWidth: 10, padding: 14 } } },
      scales: {
        x: { grid: { display: false }, border: { display: false } },
        y: { grid: gridOpts, ticks: tickOpts, border: { display: false } }
      }
    }
  });
}

function initModelCharts() {
  const barBase = { backgroundColor: PROTO_PALETTE, borderRadius: 6 };
  accChart = new Chart($('accChart'), {
    type: 'bar',
    data: { labels: [], datasets: [{ ...barBase, data: [] }] },
    options: {
      responsive: true, maintainAspectRatio: false,
      scales: {
        x: { grid: { display: false }, border: { display: false } },
        y: { min: 0, max: 1, grid: gridOpts, ticks: { ...tickOpts, callback: v => fmtPct(v) }, border: { display: false } }
      }
    }
  });
  f1Chart = new Chart($('f1Chart'), {
    type: 'bar',
    data: { labels: [], datasets: [{ ...barBase, data: [] }] },
    options: {
      responsive: true, maintainAspectRatio: false,
      scales: {
        x: { grid: { display: false }, border: { display: false } },
        y: { min: 0, max: 1, grid: gridOpts, ticks: { ...tickOpts, callback: v => fmtPct(v) }, border: { display: false } }
      }
    }
  });
}

// ── Stats update ─────────────────────────────────────────────────
function updateStats(stats) {
  const uptime   = stats.uptime_s      ?? 0;
  const packets  = stats.packets_seen  ?? 0;
  const flows    = stats.flows_emitted ?? 0;
  const alerts   = stats.alerts_emitted ?? 0;
  const protos   = stats.proto_counts  ?? {};

  // KPIs
  updateKPI('valPackets', packets, fmtNum(packets));
  updateKPI('valFlows',   flows,   fmtNum(flows));
  updateKPI('valAlerts',  alerts,  fmtNum(alerts));
  updateKPI('valUptime',  Math.floor(uptime), fmtUptime(uptime));
  $('uptimeChip').textContent = `⏱ ${fmtUptime(uptime)}`;

  // Trend labels (delta vs last poll)
  if (prevStats) {
    const dp = packets - (prevStats.packets_seen  ?? 0);
    const df = flows   - (prevStats.flows_emitted ?? 0);
    const da = alerts  - (prevStats.alerts_emitted ?? 0);
    $('trendPackets').textContent = dp > 0 ? `+${fmtNum(dp)} this poll` : '';
    $('trendFlows').textContent   = df > 0 ? `+${fmtNum(df)} this poll` : '';
    $('trendAlerts').textContent  = da > 0 ? `+${fmtNum(da)} new` : '';
  }
  $('trendUptime').textContent = '';

  // Packet sparkline
  packetSpark.push(packets);
  if (packetSpark.length > SPARKLINE_MAX) packetSpark.shift();
  packetChart.data.labels   = packetSpark.map((_, i) => i);
  packetChart.data.datasets[0].data = packetSpark;
  packetChart.update('none');

  // Protocol doughnut
  const protoEntries = Object.entries(protos).sort((a,b) => b[1]-a[1]);
  protoChart.data.labels = protoEntries.map(([k]) => k);
  protoChart.data.datasets[0].data = protoEntries.map(([,v]) => v);
  protoChart.update();

  // Protocol legend
  const total = protoEntries.reduce((s,[,v]) => s+v, 0) || 1;
  $('protoLegend').innerHTML = protoEntries.map(([k,v], i) =>
    `<div class="proto-item">
      <div class="proto-dot" style="background:${PROTO_PALETTE[i % PROTO_PALETTE.length]}"></div>
      <div class="proto-name">${k}</div>
      <div class="proto-count mono">${fmtNum(v)} (${Math.round(v/total*100)}%)</div>
     </div>`
  ).join('');

  // Status dot
  const statusDot  = $('statusDot');
  const statusText = $('statusText');
  const isOnline   = uptime > 0 || packets > 0;
  statusDot.className  = 'status-dot ' + (isOnline ? 'online' : 'offline');
  statusText.textContent = isOnline ? 'Running' : 'Idle / No data';

  // Traffic section proto bar
  if (protoBarChart) {
    protoBarChart.data.labels = protoEntries.map(([k]) => k);
    protoBarChart.data.datasets[0].data = protoEntries.map(([,v]) => v);
    protoBarChart.update();
  }

  // Flow stats panel
  const fsEl = $('flowStats');
  if (fsEl) {
    fsEl.innerHTML = [
      ['Packets Seen',  fmtNum(packets)],
      ['Flows Emitted', fmtNum(flows)],
      ['Alerts',        fmtNum(alerts)],
      ['Uptime',        fmtUptime(uptime)],
      ...protoEntries.map(([k,v]) => [k + ' packets', fmtNum(v)]),
    ].map(([l,v]) =>
      `<div class="flow-stat"><div class="flow-stat-label">${l}</div><div class="flow-stat-value">${v}</div></div>`
    ).join('');
  }

  prevStats = stats;
}

// ── Alerts update ────────────────────────────────────────────────
function updateAlerts(items) {
  allAlerts = items;

  // Nav badge
  const badge = $('navBadge');
  badge.textContent = items.length;
  if (items.length !== alertCount) {
    alertCount = items.length;
    badge.classList.remove('bump');
    void badge.offsetWidth;
    badge.classList.add('bump');
  }

  // Latest alert card
  const latestEl = $('latestAlert');
  if (items.length > 0) {
    const a = items[0];
    const sevClass = a.severity || 'low';
    latestEl.className = 'latest-alert-body';
    latestEl.innerHTML = `
      <div class="alert-preview-type"><span class="pill ${sevClass}">${sevClass}</span> &nbsp;${a.alert_type || '–'}</div>
      <div class="alert-preview-msg">${a.message || ''}</div>
      <div class="alert-preview-route">${a.src_ip}:${a.src_port} → ${a.dst_ip}:${a.dst_port} (${a.proto})</div>
      <div class="alert-preview-route muted">${fmtTime(a.ts)} &nbsp;·&nbsp; Model: ${a.model_label || '–'} &nbsp;·&nbsp; Score: ${fmtScore(a.model_score)}</div>
    `;

    // Toast for brand-new alerts
    if (prevAlertTs === null) {
      prevAlertTs = a.ts;
    } else if (a.ts !== prevAlertTs) {
      prevAlertTs = a.ts;
      showToast(a.severity || 'low', a.alert_type || 'Alert', `${a.src_ip} → ${a.dst_ip}`);
    }
  } else {
    latestEl.className = 'latest-alert-body muted';
    latestEl.innerHTML = `<div class="no-data-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg></div><p>No alerts yet</p>`;
  }

  // Severity distribution
  const sevCounts = { high: 0, medium: 0, low: 0 };
  items.forEach(a => { if (sevCounts[a.severity] !== undefined) sevCounts[a.severity]++; });
  sevChart.data.datasets[0].data = [sevCounts.high, sevCounts.medium, sevCounts.low];
  sevChart.update();

  // Alert time series (bucket by minute, last 20 mins)
  buildAlertTimeSeries(items);

  // Render table with current filters
  renderAlertTable();
}

function buildAlertTimeSeries(items) {
  if (!alertTimeChart) return;
  const now = Date.now() / 1000;
  const buckets = 20;
  const bucketSz = 60; // 1 min each
  const labels = [];
  const high = new Array(buckets).fill(0);
  const med  = new Array(buckets).fill(0);
  const low  = new Array(buckets).fill(0);

  for (let i = buckets - 1; i >= 0; i--) {
    const d = new Date((now - i * bucketSz) * 1000);
    labels.push(d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }));
  }

  items.forEach(a => {
    const age = now - (a.ts || 0);
    const idx = Math.floor((buckets * bucketSz - age) / bucketSz);
    if (idx >= 0 && idx < buckets) {
      if (a.severity === 'high')   high[idx]++;
      else if (a.severity === 'medium') med[idx]++;
      else low[idx]++;
    }
  });

  alertTimeChart.data.labels = labels;
  alertTimeChart.data.datasets[0].data = high;
  alertTimeChart.data.datasets[1].data = med;
  alertTimeChart.data.datasets[2].data = low;
  alertTimeChart.update();
}

function renderAlertTable() {
  const sevF = $('filterSev').value;
  const ipF  = ($('filterIP').value || '').toLowerCase();
  const rows = allAlerts.filter(a => {
    if (sevF && a.severity !== sevF) return false;
    if (ipF && !((a.src_ip || '').includes(ipF) || (a.dst_ip || '').includes(ipF))) return false;
    return true;
  });

  $('alertCount').textContent = `${rows.length} alert${rows.length !== 1 ? 's' : ''}`;
  $('alertRows').innerHTML = rows.map(a => `
    <tr>
      <td class="mono">${fmtTime(a.ts)}</td>
      <td><span class="pill ${a.severity || 'low'}">${a.severity || 'low'}</span></td>
      <td>${a.alert_type || '–'}</td>
      <td class="mono">${a.src_ip || '–'}:${a.src_port ?? ''}</td>
      <td class="mono">${a.dst_ip || '–'}:${a.dst_port ?? ''}</td>
      <td class="mono">${a.proto || '–'}</td>
      <td class="mono">${a.model_label || '–'}</td>
      <td class="mono">${fmtScore(a.model_score)}</td>
    </tr>`
  ).join('');
}

// Filters
$('filterSev').addEventListener('change', renderAlertTable);
$('filterIP').addEventListener('input', renderAlertTable);
$('clearFilters').addEventListener('click', () => {
  $('filterSev').value = '';
  $('filterIP').value  = '';
  renderAlertTable();
});

// ── Model metrics ────────────────────────────────────────────────
async function loadMetrics() {
  if (accChart) return; // already loaded
  initModelCharts();

  let data;
  try {
    const res = await fetch('/api/metrics');
    data = await res.json();
  } catch {
    $('metricsBody').innerHTML = '<p class="muted text-sm">Failed to load metrics. Train a model first.</p>';
    return;
  }

  const sk = data.sklearn || {};
  if (!Object.keys(sk).length) {
    $('metricsBody').innerHTML = '<p class="muted text-sm">No training metrics found. Run <code>scripts/train.py</code> first.</p>';
    return;
  }

  const names   = Object.keys(sk);
  const metrics = ['accuracy', 'precision_macro', 'recall_macro', 'f1_macro'];
  const metricLabels = { accuracy: 'Accuracy', precision_macro: 'Precision', recall_macro: 'Recall', f1_macro: 'F1 Macro' };

  // Find best by f1_macro
  const bestName = names.reduce((b, n) => (sk[n].f1_macro || 0) > (sk[b]?.f1_macro || 0) ? n : b, names[0]);

  // Render rows
  $('metricsBody').innerHTML = names.map(name => {
    const m = sk[name];
    const isBest = name === bestName;
    const bars = metrics.map(k => `
      <div class="metric-row">
        <div class="metric-key">${metricLabels[k]}</div>
        <div class="metric-track"><div class="metric-fill" data-pct="${((m[k]||0)*100).toFixed(1)}"></div></div>
        <div class="metric-val">${fmtPct(m[k] || 0)}</div>
      </div>`).join('');
    return `<div class="model-row">
      <div>
        <div class="model-name">${name.replace('_',' ')}</div>
        ${isBest ? '<div class="model-badge" style="margin-top:4px;">Best</div>' : ''}
      </div>
      <div class="metric-bar-group">${bars}</div>
    </div>`;
  }).join('');

  // Animate bars
  requestAnimationFrame(() => {
    document.querySelectorAll('.metric-fill[data-pct]').forEach(el => {
      el.style.width = el.dataset.pct + '%';
    });
  });

  // Accuracy chart
  accChart.data.labels = names.map(n => n.replace('_',' '));
  accChart.data.datasets[0].data = names.map(n => sk[n].accuracy || 0);
  accChart.update();

  // F1 chart
  f1Chart.data.labels = names.map(n => n.replace('_',' '));
  f1Chart.data.datasets[0].data = names.map(n => sk[n].f1_macro || 0);
  f1Chart.update();
}

// ── Poll loop ────────────────────────────────────────────────────
async function refresh() {
  const ring = $('refreshRing');
  ring.classList.add('spinning');
  try {
    const [statsRes, alertsRes] = await Promise.all([
      fetch('/api/stats'),
      fetch('/api/alerts?limit=200'),
    ]);
    const stats  = await statsRes.json();
    const alerts = await alertsRes.json();
    updateStats(stats);
    updateAlerts(alerts.items || []);
  } catch (err) {
    $('statusDot').className  = 'status-dot offline';
    $('statusText').textContent = 'Connection error';
  } finally {
    ring.classList.remove('spinning');
  }
}

// ── Bootstrap ────────────────────────────────────────────────────
document.addEventListener('DOMContentLoaded', () => {
  initCharts();
  initTrafficCharts();
  // Models charts inited lazily on tab click
  refresh();
  setInterval(refresh, POLL_INTERVAL_MS);
});
