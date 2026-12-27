/**
 * Six-route Express control for the stock CodeQL JavaScript query.
 *
 * Purpose: D1's Node.js lab uses a hand-written router, so stock CodeQL
 * `js/request-forgery` finds 0/21 vulnerable JS variants there (it does not
 * recognize request inputs from that router). This control checks whether the
 * same stock query recognizes ordinary Express route handlers and follows
 * `req.query` / `req.body` to common fetch sinks. It is a framework-shape
 * control, not an additional benchmark tier.
 *
 * Labels mirror the D1 guard taxonomy:
 *   V1 GET  /preview/fetch     direct fetch(req.query.url)        [vulnerable]
 *   V2 POST /preview/axios     axios.get(req.body.url)            [vulnerable]
 *   V3 GET  /preview/http      http.get(req.query.target)         [vulnerable]
 *   S1 GET  /preview/allowlist exact-host allowlist, no redirect  [safe]
 *   S2 GET  /preview/fixed     constant origin, encoded path only [safe]
 *   S3 GET  /preview/anchored  anchored scheme/host regex         [safe]
 *
 * The control asserts source->sink coverage only; stock CodeQL may still flag
 * safe rows whose guards its query does not model, and those rows are reported
 * as false positives rather than hidden.
 */
'use strict';

const express = require('express');
const axios = require('axios');
const http = require('node:http');

const app = express();
app.use(express.json());

const ALLOWED_HOST = 'public.ssrefuse.test';
const ALLOWED_ORIGIN = 'http://public.ssrefuse.test';
const ALLOWED_URL = /^https?:\/\/public\.ssrefuse\.test(?::(?:80|443))?(?:\/|$)/;

// V1: request query value reaches fetch directly.
app.get('/preview/fetch', async (req, res) => {
  const target = req.query.url;
  const response = await fetch(target);
  res.type('text').send(await response.text());
});

// V2: request JSON body value reaches axios directly.
app.post('/preview/axios', async (req, res) => {
  const target = req.body.url;
  const response = await axios.get(target);
  res.json({ body: response.data });
});

// V3: request query value reaches Node's http.get directly.
app.get('/preview/http', (req, res) => {
  const target = req.query.target;
  const upstream = http.get(target, (response) => {
    res.status(response.statusCode || 502);
    response.pipe(res);
  });
  upstream.on('error', () => res.status(502).end());
});

// S1: exact-host allowlist and no redirect following.
app.get('/preview/allowlist', async (req, res) => {
  let parsed;
  try {
    parsed = new URL(String(req.query.url));
  } catch {
    return res.status(400).end();
  }
  if (!['http:', 'https:'].includes(parsed.protocol) || parsed.hostname !== ALLOWED_HOST) {
    return res.status(403).end();
  }
  const response = await fetch(parsed.href, { redirect: 'manual' });
  res.type('text').send(await response.text());
});

// S2: destination origin is constant; user controls only an encoded path part.
app.get('/preview/fixed', async (req, res) => {
  const part = encodeURIComponent(String(req.query.path || ''));
  const response = await fetch(`${ALLOWED_ORIGIN}/${part}`);
  res.type('text').send(await response.text());
});

// S3: anchored allowlist expression; request value reaches fetch only after it.
app.get('/preview/anchored', async (req, res) => {
  const target = String(req.query.url || '');
  if (!ALLOWED_URL.test(target)) {
    return res.status(403).end();
  }
  const response = await fetch(target, { redirect: 'manual' });
  res.type('text').send(await response.text());
});

app.listen(Number(process.env.PORT || 18080));
