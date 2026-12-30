/** Embedded single-page security dashboard (zero build step, zero external assets, strict XSS escaping). */
export const DASHBOARD_HTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>AgentWall Dashboard</title>
<style>
  :root {
    color-scheme: dark light;
    --bg: #0f1117; --panel: #171a23; --border: #272c3a; --text: #e6e9f2;
    --muted: #8b93a7; --accent: #5b8cff; --ok: #2ecc71; --warn: #f59e0b;
    --bad: #ef4444; --chip: #222736;
  }
  @media (prefers-color-scheme: light) {
    :root {
      --bg: #f5f7fb; --panel: #ffffff; --border: #dfe4ef; --text: #141824;
      --muted: #5a6378; --accent: #2f5fe6; --ok: #15803d; --warn: #b45309;
      --bad: #b91c1c; --chip: #eef1f7;
    }
  }
  * { box-sizing: border-box; }
  body { margin: 0; font: 14px/1.45 system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); }
  header { display: flex; align-items: center; justify-content: space-between; padding: 14px 20px; border-bottom: 1px solid var(--border); background: var(--panel); }
  header h1 { margin: 0; font-size: 16px; letter-spacing: .2px; }
  header .meta { display: flex; gap: 10px; align-items: center; font-size: 12px; color: var(--muted); }
  main { max-width: 1200px; margin: 0 auto; padding: 18px 20px 40px; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 10px; margin-bottom: 18px; }
  .card { background: var(--panel); border: 1px solid var(--border); border-radius: 8px; padding: 12px 14px; }
  .card .label { font-size: 11px; text-transform: uppercase; letter-spacing: .5px; color: var(--muted); }
  .card .value { font-size: 24px; font-weight: 600; margin-top: 4px; }
  .tabs { display: flex; gap: 6px; margin-bottom: 12px; flex-wrap: wrap; }
  .tab { background: var(--panel); color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 6px 12px; cursor: pointer; font-size: 13px; }
  .tab.active { background: var(--accent); border-color: var(--accent); color: #fff; }
  section { background: var(--panel); border: 1px solid var(--border); border-radius: 8px; overflow: hidden; }
  .table-wrap { overflow-x: auto; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { text-align: left; padding: 8px 12px; border-bottom: 1px solid var(--border); vertical-align: top; }
  th { font-size: 11px; text-transform: uppercase; letter-spacing: .4px; color: var(--muted); background: var(--bg); }
  tr:last-child td { border-bottom: 0; }
  code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; background: var(--chip); padding: 1px 5px; border-radius: 4px; }
  .badge { display: inline-block; padding: 2px 7px; border-radius: 999px; font-size: 11px; font-weight: 600; background: var(--chip); }
  .ok { color: var(--ok); } .warn { color: var(--warn); } .bad { color: var(--bad); }
  button.btn { border: 1px solid var(--border); background: var(--chip); color: var(--text); border-radius: 5px; padding: 3px 8px; cursor: pointer; font-size: 12px; margin-right: 4px; }
  button.btn.ok { border-color: var(--ok); }
  button.btn.bad { border-color: var(--bad); }
  .empty { padding: 28px; text-align: center; color: var(--muted); }
  .err { margin-bottom: 12px; padding: 10px 12px; border: 1px solid var(--bad); border-radius: 6px; color: var(--bad); background: var(--panel); display: none; }
</style>
</head>
<body>
<header>
  <h1>AgentWall Firewall Dashboard</h1>
  <div class="meta">
    <span id="status">connecting…</span>
    <button class="btn" id="authBtn" style="display:none">Set Token</button>
    <button class="btn" id="refreshBtn">Refresh</button>
  </div>
</header>
<main>
  <div class="err" id="errBox"></div>
  <div class="grid" id="stats"></div>
  <div class="tabs" id="tabs">
    <button class="tab active" data-tab="calls">Calls</button>
    <button class="tab" data-tab="approvals">Approvals</button>
    <button class="tab" data-tab="tools">Tool Pins</button>
    <button class="tab" data-tab="tool-events">Tool Events</button>
    <button class="tab" data-tab="outputs">Outputs</button>
  </div>
  <section><div class="table-wrap" id="panel"><div class="empty">Loading…</div></div></section>
</main>
<script>
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const fmtTime = (ms) => ms ? new Date(Number(ms)).toISOString().replace('T',' ').slice(0,19) : '';
const statusCls = (s) => s === 'ok' || s === 'pinned' || s === 'approved' ? 'ok' : s === 'blocked' || s === 'changed' || s === 'denied' || s === 'error' || s === 'high' ? 'bad' : 'warn';
let tab = 'calls';
let token = sessionStorage.getItem('agentwall_token') || '';

async function api(path, opts = {}) {
  const headers = Object.assign({}, opts.headers || {});
  if (token) headers['authorization'] = 'Bearer ' + token;
  const res = await fetch(path, Object.assign({}, opts, { headers }));
  if (res.status === 401) {
    document.getElementById('authBtn').style.display = 'inline-block';
    throw new Error('Unauthorized — click "Set Token" to enter your AgentWall bearer token.');
  }
  if (!res.ok) throw new Error('HTTP ' + res.status + ': ' + (await res.text()));
  return res.json();
}

async function decideApproval(id, action) {
  await api('/api/approvals/' + encodeURIComponent(id) + '/' + action, { method: 'POST' });
  await refresh();
}

async function toolAction(server, tool, action) {
  await api('/api/tools/' + encodeURIComponent(server) + '/' + encodeURIComponent(tool) + '/' + action, { method: 'POST' });
  await refresh();
}

function renderStats(s) {
  const items = [
    ['Calls', s.calls, ''],
    ['Blocked', s.blocked, s.blocked ? 'bad' : 'ok'],
    ['Pending Approvals', s.pendingApprovals, s.pendingApprovals ? 'warn' : ''],
    ['Changed Tools', s.changedTools, s.changedTools ? 'bad' : 'ok'],
    ['Poisoned Alerts', s.poisonedAlerts, s.poisonedAlerts ? 'bad' : ''],
    ['Redactions', s.redactions, ''],
    ['Injections', s.injections, s.injections ? 'bad' : ''],
    ['Active Sessions', s.sessions, ''],
  ];
  document.getElementById('stats').innerHTML = items.map(([l, v, c]) =>
    '<div class="card"><div class="label">' + esc(l) + '</div><div class="value ' + esc(c) + '">' + esc(v) + '</div></div>'
  ).join('');
  document.getElementById('status').textContent = 'upstreams: ' + (s.upstreams || []).join(', ') + (s.postgres ? ' · postgres' : ' · sqlite');
}

function renderCalls(rows) {
  if (!rows.length) return '<div class="empty">No calls logged yet.</div>';
  return '<table><thead><tr><th>Time</th><th>Server</th><th>Call</th><th>Status</th><th>Decision</th><th>Rule</th><th>MS</th></tr></thead><tbody>' +
    rows.map((r) => '<tr><td>' + esc(fmtTime(r.started_at)) + '</td><td><code>' + esc(r.server) + '</code></td><td>' +
      esc(r.tool ? r.method + ' ' + r.tool : r.method) + '</td><td><span class="badge ' + statusCls(r.status) + '">' + esc(r.status) +
      '</span></td><td>' + esc(r.decision || '') + '</td><td>' + esc(r.rule || '') + '</td><td>' +
      (r.latency_ms == null ? '' : Number(r.latency_ms).toFixed(1)) + '</td></tr>').join('') + '</tbody></table>';
}

function renderApprovals(rows) {
  if (!rows.length) return '<div class="empty">No approvals logged yet.</div>';
  return '<table><thead><tr><th>#</th><th>Status</th><th>Server → Tool</th><th>Rule</th><th>Args</th><th>Actions</th></tr></thead><tbody>' +
    rows.map((a) => '<tr><td>' + esc(a.id) + '</td><td><span class="badge ' + statusCls(a.status) + '">' + esc(a.status) + '</span></td><td><code>' +
      esc(a.server) + '</code> → <code>' + esc(a.tool) + '</code></td><td>' + esc(a.rule || '') + '</td><td><code>' +
      esc((a.args || '{}').slice(0, 120)) + '</code></td><td>' +
      (a.status === 'pending'
        ? '<button class="btn ok" onclick="decideApproval(' + Number(a.id) + ',\\'approve\\')">Approve</button><button class="btn bad" onclick="decideApproval(' + Number(a.id) + ',\\'deny\\')">Deny</button>'
        : esc(a.decided_by || '')) + '</td></tr>').join('') + '</tbody></table>';
}

function renderTools(rows) {
  if (!rows.length) return '<div class="empty">No pinned tools yet.</div>';
  return '<table><thead><tr><th>Server</th><th>Tool</th><th>Status</th><th>Hash</th><th>Pending</th><th>Actions</th></tr></thead><tbody>' +
    rows.map((p) => '<tr><td><code>' + esc(p.server) + '</code></td><td><code>' + esc(p.tool) + '</code></td><td><span class="badge ' +
      statusCls(p.status) + '">' + esc(p.status) + '</span></td><td><code>' + esc((p.hash || '').slice(0, 12)) + '</code></td><td><code>' +
      esc((p.pending_hash || '').slice(0, 12)) + '</code></td><td>' +
      (p.status === 'changed' ? '<button class="btn ok" data-srv="' + esc(p.server) + '" data-tool="' + esc(p.tool) + '" data-act="approve">Approve</button>' : '') +
      '<button class="btn" data-srv="' + esc(p.server) + '" data-tool="' + esc(p.tool) + '" data-act="reset">Reset</button></td></tr>').join('') + '</tbody></table>';
}

function renderToolEvents(rows) {
  if (!rows.length) return '<div class="empty">No tool events yet.</div>';
  return '<table><thead><tr><th>Time</th><th>Server</th><th>Tool</th><th>Event</th><th>Severity</th><th>Action</th></tr></thead><tbody>' +
    rows.map((e) => '<tr><td>' + esc(fmtTime(e.created_at)) + '</td><td><code>' + esc(e.server) + '</code></td><td><code>' +
      esc(e.tool) + '</code></td><td>' + esc(e.kind) + '</td><td><span class="badge ' + statusCls(e.severity) + '">' +
      esc(e.severity || '') + '</span></td><td>' + esc(e.action) + '</td></tr>').join('') + '</tbody></table>';
}

function renderOutputs(rows) {
  if (!rows.length) return '<div class="empty">No output events yet.</div>';
  return '<table><thead><tr><th>Time</th><th>Server</th><th>Tool</th><th>Event</th><th>Score</th><th>Action</th><th>Findings</th></tr></thead><tbody>' +
    rows.map((e) => {
      let detail = '';
      try { detail = JSON.parse(e.findings || '[]').map((f) => f.count ? f.rule + 'x' + f.count : f.rule).join(', '); } catch {}
      return '<tr><td>' + esc(fmtTime(e.created_at)) + '</td><td><code>' + esc(e.server) + '</code></td><td><code>' +
        esc(e.tool || '') + '</code></td><td>' + esc(e.kind) + '</td><td>' + (e.score == null ? '' : Number(e.score).toFixed(2)) +
        '</td><td>' + esc(e.action) + '</td><td>' + esc(detail) + '</td></tr>';
    }).join('') + '</tbody></table>';
}

async function refresh() {
  const errBox = document.getElementById('errBox');
  try {
    const stats = await api('/api/stats');
    renderStats(stats);
    const panel = document.getElementById('panel');
    if (tab === 'calls') panel.innerHTML = renderCalls(await api('/api/calls?limit=50'));
    else if (tab === 'approvals') panel.innerHTML = renderApprovals(await api('/api/approvals?limit=50'));
    else if (tab === 'tools') panel.innerHTML = renderTools(await api('/api/tools'));
    else if (tab === 'tool-events') panel.innerHTML = renderToolEvents(await api('/api/tools/events?limit=50'));
    else if (tab === 'outputs') panel.innerHTML = renderOutputs(await api('/api/outputs?limit=50'));
    errBox.style.display = 'none';
  } catch (e) {
    errBox.textContent = e.message;
    errBox.style.display = 'block';
  }
}

document.getElementById('tabs').addEventListener('click', (e) => {
  const btn = e.target.closest('.tab');
  if (!btn) return;
  document.querySelectorAll('.tab').forEach((t) => t.classList.remove('active'));
  btn.classList.add('active');
  tab = btn.dataset.tab;
  refresh();
});
document.getElementById('panel').addEventListener('click', (e) => {
  const btn = e.target.closest('button[data-act]');
  if (!btn) return;
  toolAction(btn.dataset.srv, btn.dataset.tool, btn.dataset.act).catch((err) => {
    const box = document.getElementById('errBox'); box.textContent = err.message; box.style.display = 'block';
  });
});
document.getElementById('refreshBtn').addEventListener('click', refresh);
document.getElementById('authBtn').addEventListener('click', () => {
  const v = prompt('Enter AgentWall bearer token:') || '';
  token = v.trim();
  sessionStorage.setItem('agentwall_token', token);
  refresh();
});
refresh();
setInterval(refresh, 3000);
</script>
</body>
</html>`;
