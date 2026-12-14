package studio

import "net/http"

// ServeHTTP renders a lightweight, zero-dependency local developer studio UI (non-production only)
// for testing SQL queries, transactional dry-runs, semantic schema search, MCP tools, approvals,
// semantic metrics, PITR sandboxes, Auto-REST CRUD, and realtime SSE.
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
  main { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; padding: 20px 24px; max-width: 1440px; margin: 0 auto; }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 16px; display: flex; flex-direction: column; gap: 10px; }
  label { font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; }
  input, textarea, select { background: #090e1c; color: var(--fg); border: 1px solid var(--border); border-radius: 8px; padding: 8px 10px; font-family: ui-monospace, SFMono-Regular, monospace; font-size: 13px; }
  textarea { min-height: 88px; resize: vertical; }
  .row { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
  button { background: var(--accent); color: #051025; border: 0; border-radius: 8px; padding: 8px 12px; font-weight: 600; cursor: pointer; font-size: 12px; }
  button.secondary { background: #1e293b; color: var(--fg); border: 1px solid var(--border); }
  pre { background: #070b16; border: 1px solid var(--border); border-radius: 8px; padding: 12px; overflow: auto; max-height: 360px; font-size: 12px; margin: 0; }
  @media (max-width: 900px) { main { grid-template-columns: 1fr; } }
</style>
</head>
<body>
<header>
  <h1>cloudsql-edge v1.0 · Local Dev Studio</h1>
  <span class="badge">DEV MODE ONLY · MCP · RLS · PITR · SSE · REST</span>
</header>
<main>
  <section class="card">
    <label>Bearer Token (Optional in --allow-insecure-dev) &amp; Database Profile</label>
    <div class="row">
      <input id="token" style="flex:2" placeholder="eyJ... (leave empty for insecure dev)" />
      <input id="database" style="flex:1" value="default" placeholder="database profile" />
    </div>
    <label>SQL Query</label>
    <textarea id="sql">SELECT id, email, name, active FROM users WHERE active = $1</textarea>
    <label>Bind Params (JSON Array)</label>
    <input id="params" value="[true]" />
    <div class="row">
      <button onclick="runQuery(false)">Run Query</button>
      <button class="secondary" onclick="runQuery(true)">Dry-Run</button>
      <button class="secondary" onclick="lintSQL()">Lint SQL</button>
      <button class="secondary" onclick="streamQuery()">NDJSON Stream</button>
      <button class="secondary" onclick="loadSchemaSearch()">Search Schema</button>
      <button class="secondary" onclick="loadAdvisors()">Advisors</button>
      <button class="secondary" onclick="loadCapabilities()">Capabilities</button>
    </div>
    <pre id="queryOut">// Results appear here</pre>
  </section>

  <section class="card">
    <label>MCP JSON-RPC 2.0, Approvals, Metrics, Sandboxes &amp; Forensics</label>
    <div class="row">
      <button onclick="mcpCall('tools/list', {})">MCP tools/list</button>
      <button class="secondary" onclick="mcpCall('tools/call', { name: 'cloudsql_search_schema', arguments: { query: 'users orders', include_neighbors: true } })">search_schema</button>
      <button class="secondary" onclick="loadMetricsCatalog()">Semantic KPIs</button>
      <button class="secondary" onclick="loadSandboxes()">PITR Sandboxes</button>
      <button class="secondary" onclick="loadApprovals()">Approvals</button>
      <button class="secondary" onclick="loadAudit()">Audit Log</button>
      <button class="secondary" onclick="loadStats()">Fingerprints</button>
    </div>
    <label>Auto-REST &amp; Realtime SSE Quick Test</label>
    <div class="row">
      <input id="restEntity" value="users" placeholder="REST entity" style="width:120px" />
      <button class="secondary" onclick="loadREST()">GET /v1/rest</button>
      <button class="secondary" onclick="runGraphQL()">GraphQL Query</button>
      <button class="secondary" onclick="loadPlanRegressions()">Plan Regressions</button>
      <button class="secondary" onclick="loadOAuthMeta()">OAuth 2.1 Meta</button>
      <button class="secondary" onclick="loadAgentCard()">A2A Agent Card</button>
      <button class="secondary" onclick="loadFinOps()">FinOps</button>
      <button class="secondary" onclick="loadIndexAdvisor()">Index Advisor</button>
      <button class="secondary" onclick="loadKVScan()">KV/Redis Scan</button>
      <button class="secondary" onclick="loadDocFind()">DocStore Find</button>
      <button class="secondary" onclick="loadOLAP()">ClickHouse OLAP</button>
      <button class="secondary" onclick="loadRLSAudit()">RLS Audit</button>
      <button class="secondary" onclick="loadDrift()">Schema Drift</button>
      <button class="secondary" onclick="loadTripwire()">Tripwire Firewall</button>
      <button class="secondary" onclick="runPolyglotJoin()">Polyglot Join</button>
      <input id="sseChannel" value="orders_changed" placeholder="SSE channel" style="width:140px" />
      <button class="secondary" onclick="publishSSE()">Publish SSE Event</button>
    </div>
    <pre id="mcpOut">// MCP, Metrics, Sandbox, REST, SSE &amp; Audit outputs appear here</pre>
  </section>
</main>
<script>
  function hdrs() {
    const h = { 'Content-Type': 'application/json' };
    const t = document.getElementById('token').value.trim();
    const db = document.getElementById('database').value.trim();
    if (t) h['Authorization'] = 'Bearer ' + t;
    if (db && db !== 'default') h['X-CloudSQL-Database'] = db;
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
          database: document.getElementById('database').value.trim() || 'default',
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
  async function loadCapabilities() {
    const res = await fetch('/v1/capabilities', { headers: hdrs() });
    document.getElementById('queryOut').textContent = JSON.stringify(await res.json(), null, 2);
  }
  async function mcpCall(method, params) {
    const res = await fetch('/mcp', {
      method: 'POST', headers: hdrs(),
      body: JSON.stringify({ jsonrpc: '2.0', id: Date.now(), method, params })
    });
    document.getElementById('mcpOut').textContent = JSON.stringify(await res.json(), null, 2);
  }
  async function loadMetricsCatalog() {
    const res = await fetch('/v1/metrics-catalog', { headers: hdrs() });
    document.getElementById('mcpOut').textContent = JSON.stringify(await res.json(), null, 2);
  }
  async function loadSandboxes() {
    const res = await fetch('/v1/sandboxes', { headers: hdrs() });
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
    const res = await fetch('/v1/stats/queries?limit=25', { headers: hdrs() });
    document.getElementById('mcpOut').textContent = JSON.stringify(await res.json(), null, 2);
  }
  async function loadREST() {
    const entity = encodeURIComponent(document.getElementById('restEntity').value.trim() || 'users');
    const res = await fetch('/v1/rest/' + entity, { headers: hdrs() });
    document.getElementById('mcpOut').textContent = JSON.stringify(await res.json(), null, 2);
  }
  async function runGraphQL() {
    const res = await fetch('/v1/graphql', {
      method: 'POST', headers: hdrs(),
      body: JSON.stringify({ query: '{ users(limit: 5) { id email name active } }' })
    });
    document.getElementById('mcpOut').textContent = JSON.stringify(await res.json(), null, 2);
  }
  async function loadPlanRegressions() {
    const res = await fetch('/v1/plans/regressions', { headers: hdrs() });
    document.getElementById('mcpOut').textContent = JSON.stringify(await res.json(), null, 2);
  }
  async function loadOAuthMeta() {
    const res = await fetch('/.well-known/oauth-protected-resource');
    document.getElementById('mcpOut').textContent = JSON.stringify(await res.json(), null, 2);
  }
  async function loadAgentCard() {
    const res = await fetch('/.well-known/agent.json');
    document.getElementById('mcpOut').textContent = JSON.stringify(await res.json(), null, 2);
  }
  async function loadFinOps() {
    const res = await fetch('/v1/finops/attribution?group_by=tenant', { headers: hdrs() });
    document.getElementById('mcpOut').textContent = JSON.stringify(await res.json(), null, 2);
  }
  async function loadIndexAdvisor() {
    const res = await fetch('/v1/advisors/indexes', { headers: hdrs() });
    document.getElementById('mcpOut').textContent = JSON.stringify(await res.json(), null, 2);
  }
  async function loadKVScan() {
    const res = await fetch('/v1/kv/keys?pattern=*', { headers: hdrs() });
    document.getElementById('mcpOut').textContent = JSON.stringify(await res.json(), null, 2);
  }
  async function loadDocFind() {
    const res = await fetch('/v1/docs/find', { method: 'POST', headers: hdrs(), body: JSON.stringify({ collection: 'customers', limit: 10 }) });
    document.getElementById('mcpOut').textContent = JSON.stringify(await res.json(), null, 2);
  }
  async function loadOLAP() {
    const res = await fetch('/v1/olap/query', { method: 'POST', headers: hdrs(), body: JSON.stringify({ sql: 'SELECT count() FROM events' }) });
    document.getElementById('mcpOut').textContent = JSON.stringify(await res.json(), null, 2);
  }
  async function loadRLSAudit() {
    const res = await fetch('/v1/schema/rls-audit', { headers: hdrs() });
    document.getElementById('mcpOut').textContent = JSON.stringify(await res.json(), null, 2);
  }
  async function loadDrift() {
    const res = await fetch('/v1/schema/drift', { headers: hdrs() });
    document.getElementById('mcpOut').textContent = JSON.stringify(await res.json(), null, 2);
  }
  async function loadTripwire() {
    const res = await fetch('/v1/security/tripwire', { headers: hdrs() });
    document.getElementById('mcpOut').textContent = JSON.stringify(await res.json(), null, 2);
  }
  async function runPolyglotJoin() {
    const res = await fetch('/v1/polyglot/join', {
      method: 'POST', headers: hdrs(),
      body: JSON.stringify({
        sql: 'SELECT id, name, email FROM users WHERE active = true',
        kv_joins: [{ key_template: 'session:u{id}', target_field: 'redis_session', parse_json: true }],
        doc_joins: [{ collection: 'tickets', target_field: 'tickets', limit_per_row: 3 }]
      })
    });
    document.getElementById('mcpOut').textContent = JSON.stringify(await res.json(), null, 2);
  }
  async function publishSSE() {
    const channel = document.getElementById('sseChannel').value.trim() || 'orders_changed';
    const res = await fetch('/v1/events/publish', {
      method: 'POST', headers: hdrs(),
      body: JSON.stringify({ channel, payload: { source: 'studio', ts: new Date().toISOString() } })
    });
    document.getElementById('mcpOut').textContent = JSON.stringify(await res.json(), null, 2);
  }
</script>
</body>
</html>
`
