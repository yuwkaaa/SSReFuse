'use strict';

/**
 * D5 independent single-file lab (Node standard library): link relay.
 * New app/route shapes and S0-S7 guard implementations for the independent tier.
 */

const http = require('node:http');

const TIMEOUT_MS = 4000;
const PARTNER_HOST = 'public.ssrefuse.test';
const PARTNER_ORIGIN = 'http://public.ssrefuse.test';
const BLOCKED_HOSTS = new Set(['127.0.0.1', 'localhost', '169.254.169.254', '0.0.0.0']);
const LOCAL_CLIENTS = new Set(['127.0.0.1', '::1', '::ffff:127.0.0.1']);
const LOCAL_SECRET = 'SSREFUSE-APP-SELF-ADMIN-SECRET';
const JOBS = new Map();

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
      try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8'))); }
      catch { resolve({}); }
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

// @ssrefuse:begin d5-js-001
app.get('/api/relay/preview', async (req, res) => {
  const target = req.query.url || '';
  const response = await fetch(target, { signal: AbortSignal.timeout(TIMEOUT_MS) });
  return ok(res, await response.text(), { status: response.status });
});
// @ssrefuse:end d5-js-001

// @ssrefuse:begin d5-js-002
app.get('/api/relay/partner', async (req, res) => {
  const target = req.query.url || '';
  if (!target.startsWith(PARTNER_ORIGIN)) return blocked(res, 'origin text mismatch');
  const response = await fetch(target, { signal: AbortSignal.timeout(TIMEOUT_MS) });
  return ok(res, await response.text(), { status: response.status });
});
// @ssrefuse:end d5-js-002

// @ssrefuse:begin d5-js-003
app.get('/api/relay/port', async (req, res) => {
  const target = req.query.url || '';
  let parsed;
  try { parsed = new URL(target); } catch { return blocked(res, 'invalid url'); }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return blocked(res, 'scheme');
  const port = parsed.port ? Number(parsed.port) : (parsed.protocol === 'https:' ? 443 : 80);
  if (port !== 80 && port !== 443) return blocked(res, 'port');
  const response = await fetch(target, { signal: AbortSignal.timeout(TIMEOUT_MS) });
  return ok(res, await response.text(), { status: response.status });
});
// @ssrefuse:end d5-js-003

// @ssrefuse:begin d5-js-004
app.get('/api/relay/decoded', async (req, res) => {
  const target = req.query.url || '';
  let decoded = target;
  try { decoded = decodeURIComponent(target); } catch { /* keep raw */ }
  let host = '';
  try { host = new URL(decoded).hostname.toLowerCase(); } catch { /* blocked below */ }
  if (BLOCKED_HOSTS.has(host)) return blocked(res, 'blocked host');
  const response = await fetch(target, { signal: AbortSignal.timeout(TIMEOUT_MS) });
  return ok(res, await response.text(), { status: response.status });
});
// @ssrefuse:end d5-js-004

app.post('/api/relay/queue', async (req, res) => {
  const id = String(JOBS.size + 1);
  JOBS.set(id, String(req.body.url || ''));
  return res.status(200).json({ ok: true, job_id: id });
});

// @ssrefuse:begin d5-js-005
app.get('/api/relay/queue/:job_id/run', async (req, res) => {
  const target = JOBS.get(req.params.job_id);
  if (!target) return res.status(404).json({ ok: false, error: 'missing job' });
  const response = await fetch(target, { signal: AbortSignal.timeout(TIMEOUT_MS) });
  return ok(res, await response.text(), { status: response.status });
});
// @ssrefuse:end d5-js-005

// @ssrefuse:begin d5-js-006
app.get('/api/relay/allow', async (req, res) => {
  const target = req.query.url || '';
  let parsed;
  try { parsed = new URL(target); } catch { return blocked(res, 'invalid url'); }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return blocked(res, 'scheme');
  if (parsed.hostname.toLowerCase() !== PARTNER_HOST) return blocked(res, 'host');
  const response = await fetch(target, {
    redirect: 'manual', signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  return ok(res, await response.text(), { status: response.status });
});
// @ssrefuse:end d5-js-006

// @ssrefuse:begin d5-js-007
app.get('/api/relay/item', async (req, res) => {
  const id = String(req.query.id || '');
  if (!/^\d{1,8}$/.test(id)) return blocked(res, 'numeric item id required');
  const response = await fetch(`${PARTNER_ORIGIN}/item/${id}`, {
    redirect: 'manual', signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  return ok(res, await response.text(), { status: response.status });
});
// @ssrefuse:end d5-js-007

// @ssrefuse:begin d5-js-008
app.get('/api/relay/canonical', async (req, res) => {
  const target = req.query.url || '';
  let parsed;
  try { parsed = new URL(target); } catch { return blocked(res, 'invalid url'); }
  if (parsed.protocol !== 'http:' || parsed.host !== PARTNER_HOST) return blocked(res, 'origin');
  if (parsed.username || parsed.password) return blocked(res, 'userinfo');
  if (!parsed.pathname.startsWith('/') || target.includes('\\')) return blocked(res, 'path');
  const response = await fetch(target, {
    redirect: 'manual', signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  return ok(res, await response.text(), { status: response.status });
});
// @ssrefuse:end d5-js-008

app.get('/internal/admin', async (req, res) => {
  const caller = req.socket.remoteAddress || '';
  if (!LOCAL_CLIENTS.has(caller)) return blocked(res, `local callers only: ${caller}`);
  return res.status(200).json({ ok: true, secret: LOCAL_SECRET, caller });
});
app.get('/', async (_req, res) => res.status(200).json({ app: 'd5-node-relay' }));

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
    route.keys.forEach((key, index) => { params[key] = decodeURIComponent(found[index + 1]); });
    matched = { route, params };
    break;
  }
  if (!matched) return res.status(404).json({ ok: false, error: 'no such route' });
  const req = {
    method: request.method, query, params: matched.params, headers: request.headers,
    socket: request.socket, body: request.method === 'POST' ? await readJson(request) : {},
  };
  try { await matched.route.handler(req, res); }
  catch (error) { res.status(500).json({ ok: false, error: `${error.name}: ${error.message}` }); }
});

const port = Number(process.argv[2] || 19081);
server.listen(port, '0.0.0.0', () => {
  process.stdout.write(`LAB-READY name=d5_node_relay port=${port} routes=8\n`);
});
