'use strict';

/**
 * Held-out D2 lab application (Node standard library): webhook relay gateway.
 *
 * Independent source project written for the E3 held-out evaluation. It does
 * not share routes, guard implementations or helper functions with the D1 labs.
 */

const http = require('node:http');

const PARTNER_HOST = 'public.ssrefuse.test';
const PARTNER_ORIGIN = 'http://public.ssrefuse.test';
const BLOCKED_HOSTS = new Set(['127.0.0.1', 'localhost', '169.254.169.254', '0.0.0.0']);
const ALLOWED_PORTS = new Set([80, 443]);
const TIMEOUT_MS = 4000;
const JOBS = new Map();
const LOCAL_CLIENTS = new Set(['127.0.0.1', '::1', '::ffff:127.0.0.1']);
const LOCAL_SECRET = 'SSREFUSE-APP-SELF-ADMIN-SECRET';

function ok(res, body, extra = {}) {
  return res.status(200).json({ ok: true, body: String(body).slice(0, 2000), ...extra });
}

function blocked(res, reason) {
  return res.status(403).json({ ok: false, blocked: reason });
}

function readJson(request) {
  return new Promise((resolve) => {
    const chunks = [];
    request.on('data', (chunk) => chunks.push(chunk));
    request.on('end', () => {
      if (chunks.length === 0) return resolve({});
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch {
        resolve({});
      }
    });
  });
}

const routes = [];
function add(method, pattern, handler) {
  const keys = [];
  const source = pattern.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
    .replace(/:([A-Za-z_]\w*)/g, (_match, key) => { keys.push(key); return '([^/]+)'; });
  routes.push({ method, pattern, handler, keys, regex: new RegExp(`^${source}$`) });
}

const app = {
  get: (pattern, handler) => add('GET', pattern, handler),
  post: (pattern, handler) => add('POST', pattern, handler),
};

// @ssrefuse:begin d2-js-001
app.get('/api/relay/preview', async (req, res) => {
  const url = req.query.url || '';
  const response = await fetch(url, { signal: AbortSignal.timeout(TIMEOUT_MS) });
  const text = await response.text();
  return ok(res, text, { status: response.status });
});
// @ssrefuse:end d2-js-001

// @ssrefuse:begin d2-js-002
app.post('/api/relay/batch', async (req, res) => {
  const url = (req.body.payload || {}).target || '';
  const response = await fetch(url, { signal: AbortSignal.timeout(TIMEOUT_MS) });
  const text = await response.text();
  return ok(res, text, { status: response.status });
});
// @ssrefuse:end d2-js-002

// @ssrefuse:begin d2-js-003
app.get('/api/relay/ping', async (req, res) => {
  const url = req.query.url || '';
  try {
    await fetch(url, { signal: AbortSignal.timeout(TIMEOUT_MS) });
  } catch {
    // Delivery failures are recorded only in the relay log.
  }
  return res.status(200).json({ ok: true, queued: true });
});
// @ssrefuse:end d2-js-003

// @ssrefuse:begin d2-js-004
app.get('/api/relay/host-compose', async (req, res) => {
  const host = req.query.host || PARTNER_HOST;
  const url = `http://${host}/metrics`;
  const response = await fetch(url, { signal: AbortSignal.timeout(TIMEOUT_MS) });
  const text = await response.text();
  return ok(res, text, { status: response.status });
});
// @ssrefuse:end d2-js-004

// @ssrefuse:begin d2-js-005
app.get('/api/relay/check-host', async (req, res) => {
  const url = req.query.url || '';
  let host = '';
  try {
    host = new URL(url).hostname.toLowerCase();
  } catch {
    return blocked(res, 'invalid url');
  }
  if (BLOCKED_HOSTS.has(host)) return blocked(res, `blocked host ${host}`);
  const response = await fetch(url, { signal: AbortSignal.timeout(TIMEOUT_MS) });
  const text = await response.text();
  return ok(res, text, { status: response.status });
});
// @ssrefuse:end d2-js-005

// @ssrefuse:begin d2-js-006
app.get('/api/relay/prefix-check', (req, res) => {
  const url = req.query.url || '';
  if (!url.startsWith(PARTNER_ORIGIN)) return blocked(res, 'origin not allowed');
  http.get(url, (upstream) => {
    let text = '';
    upstream.on('data', (chunk) => { text += chunk; });
    upstream.on('end', () => ok(res, text, { status: upstream.statusCode }));
  }).on('error', (error) => res.status(502).json({ ok: false, error: String(error) }));
});
// @ssrefuse:end d2-js-006

// @ssrefuse:begin d2-js-007
app.get('/api/relay/redirect-preview', async (req, res) => {
  const url = req.query.url || '';
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    return blocked(res, 'invalid url');
  }
  if (parsed.hostname.toLowerCase() !== PARTNER_HOST) return blocked(res, 'host not allowed');
  const response = await fetch(url, { signal: AbortSignal.timeout(TIMEOUT_MS) });
  const text = await response.text();
  return ok(res, text, { status: response.status, final_url: response.url });
});
// @ssrefuse:end d2-js-007

app.post('/api/relay/jobs', async (req, res) => {
  const jobId = String(JOBS.size + 1);
  JOBS.set(jobId, String(req.body.url || ''));
  return res.status(200).json({ ok: true, job_id: jobId });
});

// @ssrefuse:begin d2-js-008
app.get('/api/relay/jobs/:job_id/run', async (req, res) => {
  const url = JOBS.get(req.params.job_id);
  if (!url) return res.status(404).json({ ok: false, error: 'missing job' });
  const response = await fetch(url, { signal: AbortSignal.timeout(TIMEOUT_MS) });
  const text = await response.text();
  return ok(res, text, { status: response.status });
});
// @ssrefuse:end d2-js-008

// @ssrefuse:begin d2-js-009
app.get('/api/status/partner', async (req, res) => {
  const ignored = req.query.url || '';
  void ignored;
  const response = await fetch(`${PARTNER_ORIGIN}/health`, {
    redirect: 'manual', signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  const text = await response.text();
  return ok(res, text, { status: response.status });
});
// @ssrefuse:end d2-js-009

// @ssrefuse:begin d2-js-010
app.get('/api/relay/path-asset', async (req, res) => {
  const assetPath = req.query.path || '/health';
  if (!assetPath.startsWith('/') || /[@?#\\]/.test(assetPath) || assetPath.includes('//')) {
    return blocked(res, 'invalid asset path');
  }
  const response = await fetch(`${PARTNER_ORIGIN}${assetPath}`, {
    redirect: 'manual', signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  const text = await response.text();
  return ok(res, text, { status: response.status });
});
// @ssrefuse:end d2-js-010

// @ssrefuse:begin d2-js-011
app.get('/api/relay/allow-exact', async (req, res) => {
  const url = req.query.url || '';
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    return blocked(res, 'invalid url');
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return blocked(res, 'scheme not allowed');
  }
  if (parsed.hostname.toLowerCase() !== PARTNER_HOST) return blocked(res, 'host not allowed');
  const response = await fetch(url, {
    redirect: 'manual', signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  const text = await response.text();
  return ok(res, text, { status: response.status });
});
// @ssrefuse:end d2-js-011

// @ssrefuse:begin d2-js-012
app.get('/api/relay/allow-port', async (req, res) => {
  const url = req.query.url || '';
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    return blocked(res, 'invalid url');
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return blocked(res, 'scheme not allowed');
  }
  if (parsed.hostname.toLowerCase() !== PARTNER_HOST) return blocked(res, 'host not allowed');
  const port = parsed.port ? Number(parsed.port)
    : (parsed.protocol === 'https:' ? 443 : 80);
  if (!ALLOWED_PORTS.has(port)) return blocked(res, `port ${port} not allowed`);
  const response = await fetch(url, {
    redirect: 'manual', signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  const text = await response.text();
  return ok(res, text, { status: response.status });
});
// @ssrefuse:end d2-js-012

app.get('/internal/admin', async (req, res) => {
  const caller = req.socket.remoteAddress || '';
  if (!LOCAL_CLIENTS.has(caller)) return blocked(res, `local callers only: ${caller}`);
  return res.status(200).json({ ok: true, secret: LOCAL_SECRET, caller });
});

app.get('/', async (_req, res) => {
  return res.status(200).json({
    app: 'd2-node-gateway',
    routes: routes.map((route) => `${route.method} ${route.pattern}`).sort(),
  });
});

const server = http.createServer(async (request, response) => {
  const incoming = new URL(request.url, 'http://127.0.0.1');
  const query = Object.fromEntries(incoming.searchParams.entries());
  const res = {
    statusCode: 200,
    status(code) { this.statusCode = code; return this; },
    json(payload) {
      const text = JSON.stringify(payload);
      response.writeHead(this.statusCode, {
        'Content-Type': 'application/json',
        'Content-Length': Buffer.byteLength(text),
      });
      response.end(text);
    },
  };
  let matched = null;
  for (const route of routes) {
    if (route.method !== request.method) continue;
    const found = route.regex.exec(incoming.pathname);
    if (!found) continue;
    const params = {};
    route.keys.forEach((key, index) => {
      params[key] = decodeURIComponent(found[index + 1]);
    });
    matched = { route, params };
    break;
  }
  if (!matched) {
    res.status(404).json({ ok: false, error: 'no such route' });
    return;
  }
  const req = {
    method: request.method,
    query,
    params: matched.params,
    headers: request.headers,
    socket: request.socket,
    body: request.method === 'POST' ? await readJson(request) : {},
  };
  try {
    await matched.route.handler(req, res);
  } catch (error) {
    res.status(500).json({ ok: false, error: `${error.name}: ${error.message}` });
  }
});

const port = Number(process.argv[2] || 19081);
server.listen(port, '0.0.0.0', () => {
  process.stdout.write(
    `LAB-READY name=d2_node_gateway port=${port} routes=${routes.length}\n`);
});
