'use strict';

/**
 * Reduced dynamic proof for the smallcode 1.1.0 bracket-IPv6 residual.
 * Executes the shipped ssrf_guard module and the shipped _assertUrlSafe
 * function body extracted from web_browse.js. It does not start Playwright.
 */
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const root = process.env.SRC_ROOT || '/src';
const guardPath = path.join(root, 'smallcode-v1.1.0/src/compiled/providers/ssrf_guard.js');
const browsePath = path.join(root, 'smallcode-v1.1.0/src/tools/builtin/web_browse.js');
const guard = require(guardPath);
const source = fs.readFileSync(browsePath, 'utf8');
const match = source.match(/function _assertUrlSafe\(url\) \{[\s\S]*?\n\}/);
if (!match) throw new Error('could not extract _assertUrlSafe from shipped source');

const sandbox = {
  require(request) {
    if (request.includes('ssrf_guard')) return guard;
    throw new Error(`unexpected require: ${request}`);
  },
  process,
  URL,
  _ssrfGuard: guard,
};
vm.createContext(sandbox);
vm.runInContext(match[0] + '\nthis.__assertUrlSafe = _assertUrlSafe;', sandbox);

const testUrl = 'http://[::1]:19001/';
const hostname = new URL(testUrl).hostname;
let guardEndpointAllowed = true;
let guardError = '';
try {
  guard.assertEndpointAllowed(testUrl);
} catch (error) {
  guardEndpointAllowed = false;
  guardError = error.message;
}
let fixedAssertPassed = true;
let fixedError = '';
try {
  sandbox.__assertUrlSafe(testUrl);
} catch (error) {
  fixedAssertPassed = false;
  fixedError = error.message;
}
let controlLoopbackRejected = false;
try {
  sandbox.__assertUrlSafe('http://127.0.0.1:19001/');
} catch {
  controlLoopbackRejected = true;
}
let controlMetadataRejected = false;
try {
  sandbox.__assertUrlSafe('http://169.254.169.254/latest/meta-data/');
} catch {
  controlMetadataRejected = true;
}
const proof = {
  proof: 'smallcode 1.1.0 fixed-side bracket-IPv6 residual (reduced guard-level)',
  source_root: 'smallcode-v1.1.0',
  url: testUrl,
  node_url_hostname: hostname,
  guard_assertEndpointAllowed_allows_loopback: guardEndpointAllowed,
  guard_error: guardError,
  fixed_assertUrlSafe_accepts_bracket_ipv6: fixedAssertPassed,
  fixed_error: fixedError,
  control_loopback_127_rejected: controlLoopbackRejected,
  control_metadata_rejected: controlMetadataRejected,
};
console.log(JSON.stringify(proof, null, 2));
if (!(hostname === '[::1]' && guardEndpointAllowed && fixedAssertPassed &&
      controlLoopbackRejected && controlMetadataRejected)) {
  process.exit(1);
}
