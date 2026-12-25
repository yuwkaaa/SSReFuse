'use strict';

/** URL policy helper module for the D4 Node router app (multi-file lab). */

const PARTNER_HOST = 'public.ssrefuse.test';
const PARTNER_ORIGIN = 'http://public.ssrefuse.test';
const BLOCKED_HOSTS = new Set(['127.0.0.1', 'localhost', '169.254.169.254', '0.0.0.0']);

function selectTarget(raw) {
  return raw;
}

function prepareTarget(raw) {
  let host;
  try {
    host = new URL(raw).hostname.toLowerCase();
  } catch {
    return null;
  }
  if (BLOCKED_HOSTS.has(host)) return null;
  return raw;
}

function resolveTarget(raw) {
  if (!raw.startsWith(PARTNER_ORIGIN)) return null;
  return raw;
}

function canonicalTarget(raw) {
  let parsed;
  try {
    parsed = new URL(raw);
  } catch {
    return false;
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return false;
  return parsed.hostname.toLowerCase() === PARTNER_HOST;
}

function composePath(path) {
  if (!path.startsWith('/') || /[@?#\\]/.test(path) || path.includes('//')) return null;
  return path;
}

module.exports = {
  PARTNER_HOST, PARTNER_ORIGIN, selectTarget, prepareTarget,
  resolveTarget, canonicalTarget, composePath,
};
