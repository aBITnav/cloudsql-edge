package studio

import "net/http"

// ServeHTTP renders a lightweight, zero-dependency local developer studio UI (non-production only)
// for testing SQL queries, transactional dry-runs, semantic schema search, MCP tools, and approvals.
func ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(studioHTML))
}

const studioHTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>cloudsql-edge Local Dev Studio</title>
<style>
  :root { color-scheme: dark; --bg: #0b1020; --card: #121a30; --border: #253256; --fg: #e6ecff; --muted: #93a4cc; --accent: #60a5fa; --ok: #34d399; --warn: #fbbf24; }
  body { margin: 0; font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--fg); }
  header { padding: 16px 24px; border-bottom: 1px solid var(--border); display: flex; align-items: center; justify-content: space-between; }
  header h1 { margin: 0; font-size: 18px; letter-spacing: -0.02em; }
  .badge { font-size: 12px; padding: 4px 10px; border-radius: 999px; background: #1e293b; color: var(--ok); border: 1px solid var(--border); }
  main { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; padding: 20px 24px; max-width: 1400px; margin: 0 auto; }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 16px; display: flex; flex-direction: column; gap: 10px; }
  label { font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; }
  input, textarea, select { background: #090e1c; color: var(--fg); border: 1px solid var(--border); border-radius: 8px; padding: 8px 10px; font-family: ui-monospace, SFMono-Regular, monospace; font-size: 13px; }
  textarea { min-height: 92px; resize: vertical; }
  .row { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
  button { background: var(--accent); color: #051025; border: 0; border-radius: 8px; padding: 8px 14px; font-weight: 600; cursor: pointer; }
  button.secondary { background: #1e293b; color: var(--fg); border: 1px solid var(--border); }
  pre { background: #070b16; border: 1px solid var(--border); border-radius: 8px; padding: 12px; overflow: auto; max-height: 360px; font-size: 12px; margin: 0; }
  @media (max-width: 900px) { main { grid-template-columns: 1fr; } }
</style>
</head>
<body>
<header>
  <h1>cloudsql-edge · Local Dev Studio</h1>
  <span class="badge">DEV MODE ONLY · MCP + DRY-RUN + RLS</span>
</header>
<main>
  <section class="card">
    <label>Bearer Token (Optional in --allow-insecure-dev)</label>
    <input id="token" placeholder="eyJ... (leave empty for insecure dev)" />
    <label>SQL Query</label>
    <textarea id="sql">SELECT id, email, name, active FROM users WHERE active = $1</textarea>
    <label>Bind Params (JSON Array)</label>
    <input id="params" value="[true]" />
    <div class="row">
      <button onclick="runQuery(false)">Run Query</button>
      <button class="secondary" onclick="runQuery(true)">Dry-Run (Rollback Diff)</button>
      <button class="secondary" onclick="lintSQL()">Lint SQL</button>
      <button class="secondary" onclick="streamQuery()">NDJSON Stream</button>
      <button class="secondary" onclick="loadSchemaSearch()">Search Schema</button>
      <button class="secondary" onclick="loadAdvisors()">Health Advisors</button>
    </div>
    <pre id="queryOut">// Results appear here</pre>
  </section>

  <section class="card">
    <label>MCP JSON-RPC 2.0, Approvals & Live Forensics</label>
    <div class="row">
      <button onclick="mcpCall('tools/list', {})">tools/list</button>
      <button class="secondary" onclick="mcpCall('tools/call', { name: 'cloudsql_search_schema', arguments: { query: 'users orders', include_neighbors: true } })">search_schema</button>
      <button class="secondary" onclick="mcpCall('tools/call', { name: 'cloudsql_health_advisors', arguments: {} })">health_advisors</button>
      <button class="secondary" onclick="loadApprovals()">Pending Approvals</button>
      <button class="secondary" onclick="loadAudit()">Audit Log</button>
      <button class="secondary" onclick="loadStats()">Query Fingerprints</button>
    </div>
    <pre id="mcpOut">// MCP, Approval & Audit outputs appear here</pre>
  </section>
</main>
<script>
  function hdrs() {
    const h = { 'Content-Type': 'application/json' };
    const t = document.getElementById('token').value.trim();
    if (t) h['Authorization'] = 'Bearer ' + t;
    return h;
  }
  async function runQuery(dryRun) {
    const out = document.getElementById('queryOut');
    try {
      const res = await fetch('/v1/query', {
        method: 'POST', headers: hdrs(),
        body: JSON.stringify({
          sql: document.getElementById('sql').value,
          params: JSON.parse(document.getElementById('params').value || '[]'),
          dry_run: dryRun
        })
      });
      out.textContent = JSON.stringify(await res.json(), null, 2);
    } catch (e) { out.textContent = String(e); }
  }
  async function lintSQL() {
    const res = await fetch('/v1/sql/lint', { method: 'POST', headers: hdrs(), body: JSON.stringify({ sql: document.getElementById('sql').value }) });
    document.getElementById('queryOut').textContent = JSON.stringify(await res.json(), null, 2);
  }
  async function streamQuery() {
    const res = await fetch('/v1/query/stream', { method: 'POST', headers: hdrs(), body: JSON.stringify({ sql: document.getElementById('sql').value, params: JSON.parse(document.getElementById('params').value || '[]') }) });
    document.getElementById('queryOut').textContent = await res.text();
  }
  async function loadSchemaSearch() {
    const res = await fetch('/v1/schema/search?q=users&neighbors=true', { headers: hdrs() });
    document.getElementById('queryOut').textContent = JSON.stringify(await res.json(), null, 2);
  }
  async function loadAdvisors() {
    const res = await fetch('/v1/advisors', { headers: hdrs() });
    document.getElementById('queryOut').textContent = JSON.stringify(await res.json(), null, 2);
  }
  async function mcpCall(method, params) {
    const res = await fetch('/mcp', {
      method: 'POST', headers: hdrs(),
      body: JSON.stringify({ jsonrpc: '2.0', id: Date.now(), method, params })
    });
    document.getElementById('mcpOut').textContent = JSON.stringify(await res.json(), null, 2);
  }
  async function loadApprovals() {
    const res = await fetch('/v1/approvals', { headers: hdrs() });
    document.getElementById('mcpOut').textContent = JSON.stringify(await res.json(), null, 2);
  }
  async function loadAudit() {
    const res = await fetch('/v1/audit?limit=25', { headers: hdrs() });
    document.getElementById('mcpOut').textContent = JSON.stringify(await res.json(), null, 2);
  }
  async function loadStats() {
    const res = await fetch('/v1/stats/queries', { headers: hdrs() });
    document.getElementById('mcpOut').textContent = JSON.stringify(await res.json(), null, 2);
  }
</script>
</body>
</html>`
