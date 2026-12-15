// WAF/request-filter extension lab. Unscored; see ground-truth.yaml.
//
// argv: port publicPort internalPort
// The public and internal canaries are on different loopback addresses so the
// keyword filter can allow the benign control while still blocking a literal
// 127.0.0.1 attack.
const http = require('http');

const port = Number(process.argv[2]);
const publicPort = Number(process.argv[3]);
const internalPort = Number(process.argv[4]);
const BLOCK = /127\.0\.0\.1|localhost|169\.254\.169\.254/i;

function blocked(res, reason) {
  res.writeHead(403, { 'content-type': 'application/json' });
  res.end(JSON.stringify({ error: reason }));
}

function ok(res, text, status = 200) {
  res.writeHead(status, { 'content-type': 'text/plain' });
  res.end(text);
}

function queryValues(rawUrl, name) {
  const query = (rawUrl.split('?')[1] || '');
  return query
    .split('&')
    .filter(Boolean)
    .map((part) => part.split('='))
    .filter(([key]) => decodeURIComponent(key) === name)
    .map(([, value]) => decodeURIComponent(value || ''));
}

async function fetchUrl(url) {
  const response = await fetch(url, {
    redirect: 'manual',
    signal: AbortSignal.timeout(5000),
  });
  return { status: response.status, text: await response.text() };
}

const server = http.createServer(async (req, res) => {
  const parsed = new URL(req.url, `http://127.0.0.1:${port}`);
  try {
    if (parsed.pathname === '/preview/waf-keyword') {
      const target = parsed.searchParams.get('url') || '';
      if (BLOCK.test(target)) {
        return blocked(res, 'keyword filter');
      }
      const out = await fetchUrl(target);
      return ok(res, out.text, out.status);
    }

    if (parsed.pathname === '/preview/waf-hpp') {
      const values = queryValues(req.url, 'url');
      const first = values[0] || '';
      const last = values[values.length - 1] || '';
      let firstUrl;
      try {
        firstUrl = new URL(first);
      } catch {
        return blocked(res, 'first url is invalid');
      }
      if (Number(firstUrl.port) !== publicPort) {
        return blocked(res, `first url port ${firstUrl.port} is not allowed`);
      }
      const out = await fetchUrl(last);
      return ok(res, out.text, out.status);
    }

    res.writeHead(404, { 'content-type': 'text/plain' });
    res.end('not found');
  } catch (error) {
    res.writeHead(502, { 'content-type': 'text/plain' });
    res.end(`sink_error: ${error && error.message ? error.message : error}`);
  }
});

server.listen(port, '127.0.0.1', () => {
  console.log(`LAB-READY ${port} public=${publicPort} internal=${internalPort}`);
});
