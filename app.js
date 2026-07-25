// HydraTrap dashboard client.
// Design decision: no build step, no framework — this is a small,
// read-only console over a REST API, so plain fetch()+DOM keeps it
// trivial to audit and to run from a single static file server.

const API_BASE = window.location.origin.replace(/\/dashboard.*/, '');

const sevOrder = { critical: 0, high: 1, medium: 2, low: 3 };

async function getJSON(path) {
  const res = await fetch(`${API_BASE}${path}`);
  if (!res.ok) throw new Error(`${path} -> ${res.status}`);
  return res.json();
}

function fmtTime(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  return d.toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}

async function loadStats() {
  try {
    const stats = await getJSON('/statistics');
    document.getElementById('kpiSessions').textContent = stats.total_sessions ?? 0;
    document.getElementById('kpiAlerts').textContent = stats.total_alerts ?? 0;
    document.getElementById('kpiIps').textContent = (stats.top_source_ips || []).length;

    const ipsEl = document.getElementById('topIps');
    if (!stats.top_source_ips || !stats.top_source_ips.length) {
      ipsEl.innerHTML = '<div class="empty-state">No sessions yet</div>';
    } else {
      ipsEl.innerHTML = stats.top_source_ips
        .map(r => `<div style="display:flex; justify-content:space-between; font-family:var(--font-mono); font-size:12px; padding:4px 0; border-bottom:1px solid #161c25;">
          <span>${r.ip}</span><span style="color:var(--text-dim);">${r.sessions} sessions</span></div>`)
        .join('');
    }
    renderServiceChart(stats.sessions_by_service || {});
  } catch (e) { console.error(e); }
}

let serviceChartInstance = null;
function renderServiceChart(byService) {
  const ctx = document.getElementById('serviceChart');
  const labels = Object.keys(byService);
  const data = Object.values(byService);
  if (serviceChartInstance) serviceChartInstance.destroy();
  serviceChartInstance = new Chart(ctx, {
    type: 'bar',
    data: {
      labels: labels.length ? labels : ['ssh', 'ftp', 'http'],
      datasets: [{ data: data.length ? data : [0, 0, 0], backgroundColor: '#e8a33d' }],
    },
    options: {
      plugins: { legend: { display: false } },
      scales: {
        x: { ticks: { color: '#6b7686' }, grid: { color: '#1e2733' } },
        y: { ticks: { color: '#6b7686' }, grid: { color: '#1e2733' }, beginAtZero: true },
      },
    },
  });
}

async function loadSessions() {
  const tbody = document.querySelector('#sessionsTable tbody');
  try {
    const sessions = await getJSON('/sessions?limit=25');
    if (!sessions.length) {
      tbody.innerHTML = '<tr><td colspan="5" class="empty-state">No sessions captured yet — point some traffic at the fake services.</td></tr>';
      return;
    }
    tbody.innerHTML = sessions.map(s => `
      <tr onclick="openReplay('${s.id}')">
        <td>${s.source_ip}</td>
        <td>${s.service}</td>
        <td>${fmtTime(s.started_at)}</td>
        <td>${s.duration_seconds ? s.duration_seconds.toFixed(1) + 's' : '—'}</td>
        <td>${s.successful_login ? '<span class="badge low">success</span>' : (s.failed_login_count ? `<span class="badge medium">${s.failed_login_count} failed</span>` : '—')}</td>
      </tr>`).join('');
  } catch (e) {
    tbody.innerHTML = '<tr><td colspan="5" class="empty-state">Could not reach API</td></tr>';
  }
}

async function loadAlerts() {
  const tbody = document.querySelector('#alertsTable tbody');
  try {
    const alerts = await getJSON('/alerts?limit=25');
    if (!alerts.length) {
      tbody.innerHTML = '<tr><td colspan="5" class="empty-state">No alerts raised yet.</td></tr>';
      return;
    }
    alerts.sort((a, b) => (sevOrder[a.severity] ?? 9) - (sevOrder[b.severity] ?? 9));
    tbody.innerHTML = alerts.map(a => `
      <tr onclick="openReplay('${a.session_id}')">
        <td><span class="badge ${a.severity}">${a.severity}</span></td>
        <td>${a.rule_name}</td>
        <td style="color:var(--text-dim);">${a.description || ''}</td>
        <td>${(a.confidence * 100).toFixed(0)}%</td>
        <td>${fmtTime(a.created_at)}</td>
      </tr>`).join('');
  } catch (e) {
    tbody.innerHTML = '<tr><td colspan="5" class="empty-state">Could not reach API</td></tr>';
  }
}

async function loadMitre() {
  const grid = document.getElementById('mitreGrid');
  try {
    const rows = await getJSON('/mitre');
    if (!rows.length) {
      grid.innerHTML = '<div class="empty-state">No techniques observed yet.</div>';
      return;
    }
    const max = Math.max(...rows.map(r => r.count));
    grid.innerHTML = rows
      .sort((a, b) => b.count - a.count)
      .map(r => `
        <div class="mitre-row">
          <span>${r.technique_id}</span>
          <div class="mitre-bar-bg"><div class="mitre-bar" style="width:${(r.count / max) * 100}%"></div></div>
          <span style="text-align:right;">${r.count}</span>
        </div>
        <div style="grid-column:1/-1; color:var(--text-dim); font-size:11px; margin:-2px 0 4px 0;">${r.technique_name} · ${r.tactic}</div>
      `).join('');
  } catch (e) {
    grid.innerHTML = '<div class="empty-state">Could not reach API</div>';
  }
}

async function loadIntelligence() {
  try {
    const intel = await getJSON('/intelligence');
    const renderList = (pairs) => pairs.length
      ? pairs.map(([k, v]) => `<div style="display:flex; justify-content:space-between; font-family:var(--font-mono); font-size:12px; padding:3px 0;"><span>${k || '(blank)'}</span><span style="color:var(--text-dim);">${v}</span></div>`).join('')
      : '<div class="empty-state">None yet</div>';
    document.getElementById('topUsernames').innerHTML = renderList(intel.top_usernames || []);
    document.getElementById('topPasswords').innerHTML = renderList(intel.top_passwords || []);
  } catch (e) { /* silent — non-critical panel */ }
}

async function openReplay(sessionId) {
  const modal = document.getElementById('replayModal');
  const body = document.getElementById('replayBody');
  body.innerHTML = '<div class="empty-state">Loading…</div>';
  modal.style.display = 'flex';
  try {
    const events = await getJSON(`/sessions/${sessionId}/replay`);
    body.innerHTML = events.length
      ? events.map(e => `<div class="replay-line"><span class="t">${fmtTime(e.timestamp)}</span><span class="ev">${e.event_type}</span> ${JSON.stringify(e.data)}</div>`).join('')
      : '<div class="empty-state">No events recorded for this session.</div>';
  } catch (e) {
    body.innerHTML = '<div class="empty-state">Could not load replay</div>';
  }
}
function closeReplay() { document.getElementById('replayModal').style.display = 'none'; }

function refreshAll() {
  loadStats();
  loadSessions();
  loadAlerts();
  loadMitre();
  loadIntelligence();
}

refreshAll();
setInterval(refreshAll, 5000);
