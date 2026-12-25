<?php
/**
 * D4 multi-file held-out lab (PHP built-in server): fetch dispatcher.
 *
 * Route handlers live here; URL policy and job storage live in sibling
 * modules url_policy.php and job_store.php.
 */
declare(strict_types=1);

require_once __DIR__ . '/url_policy.php';
require_once __DIR__ . '/job_store.php';

const TIMEOUT = 4;
const LOCAL_CLIENTS = ['127.0.0.1', '::1', '::ffff:127.0.0.1'];
const LOCAL_SECRET = 'SSREFUSE-APP-SELF-ADMIN-SECRET';

function out_json(int $status, array $body): void
{
    http_response_code($status);
    header('Content-Type: application/json');
    echo json_encode($body, JSON_UNESCAPED_SLASHES), "\n";
}

function ok_body(string $text, array $extra = []): void
{
    out_json(200, ['ok' => true, 'body' => substr($text, 0, 2000)] + $extra);
}

function blocked_body(string $reason): void
{
    out_json(403, ['ok' => false, 'blocked' => $reason]);
}

function http_context(bool $follow): array
{
    return ['http' => [
        'timeout' => TIMEOUT,
        'ignore_errors' => true,
        'follow_location' => $follow ? 1 : 0,
    ]];
}

// @ssrefuse:begin d4-php-001
function scan_inspect(): void
{
    $raw = (string) ($_GET['url'] ?? '');
    $target = d4_select_target($raw);
    $body = @file_get_contents($target, false, stream_context_create(http_context(true)));
    if ($body === false) {
        out_json(502, ['ok' => false, 'error' => 'fetch failed']);
        return;
    }
    ok_body($body);
}
// @ssrefuse:end d4-php-001

// @ssrefuse:begin d4-php-002
function scan_link(): void
{
    $raw = (string) ($_GET['url'] ?? '');
    $target = d4_prepare_target($raw);
    if ($target === null) {
        blocked_body('blocked host');
        return;
    }
    $body = @file_get_contents($target, false, stream_context_create(http_context(true)));
    if ($body === false) {
        out_json(502, ['ok' => false, 'error' => 'fetch failed']);
        return;
    }
    ok_body($body);
}
// @ssrefuse:end d4-php-002

// @ssrefuse:begin d4-php-003
function scan_mirror(): void
{
    $raw = (string) ($_GET['url'] ?? '');
    $target = d4_resolve_target($raw);
    if ($target === null) {
        blocked_body('origin not allowed');
        return;
    }
    $body = @file_get_contents($target, false, stream_context_create(http_context(true)));
    if ($body === false) {
        out_json(502, ['ok' => false, 'error' => 'fetch failed']);
        return;
    }
    ok_body($body);
}
// @ssrefuse:end d4-php-003

function scan_job_enqueue(): void
{
    $body = $GLOBALS['BODY'] ?? [];
    $id = d4_jobs_put((string) ($body['url'] ?? ''));
    out_json(200, ['ok' => true, 'job_id' => $id]);
}

// @ssrefuse:begin d4-php-004
function scan_job_run(string $job_id): void
{
    $target = d4_jobs_get($job_id);
    if ($target === '') {
        out_json(404, ['ok' => false, 'error' => 'missing job']);
        return;
    }
    $body = @file_get_contents($target, false, stream_context_create(http_context(true)));
    if ($body === false) {
        out_json(502, ['ok' => false, 'error' => 'fetch failed']);
        return;
    }
    ok_body($body);
}
// @ssrefuse:end d4-php-004

// @ssrefuse:begin d4-php-005
function scan_feed(): void
{
    $raw = (string) ($_GET['url'] ?? '');
    if (!d4_canonical_target($raw)) {
        blocked_body('host not allowed');
        return;
    }
    $body = @file_get_contents($raw, false, stream_context_create(http_context(false)));
    if ($body === false) {
        out_json(502, ['ok' => false, 'error' => 'fetch failed']);
        return;
    }
    ok_body($body);
}
// @ssrefuse:end d4-php-005

// @ssrefuse:begin d4-php-006
function scan_asset(): void
{
    $raw = (string) ($_GET['path'] ?? '/health');
    $safe = d4_compose_path($raw);
    if ($safe === null) {
        blocked_body('invalid asset path');
        return;
    }
    $body = @file_get_contents(D4_PARTNER_ORIGIN . $safe, false,
        stream_context_create(http_context(false)));
    if ($body === false) {
        out_json(502, ['ok' => false, 'error' => 'fetch failed']);
        return;
    }
    ok_body($body);
}
// @ssrefuse:end d4-php-006

$path = (string) parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH);
$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';

if ($path === '/internal/admin') {
    $caller = (string) ($_SERVER['REMOTE_ADDR'] ?? '');
    if (!in_array($caller, LOCAL_CLIENTS, true)) {
        blocked_body('local callers only: ' . $caller);
        return;
    }
    out_json(200, ['ok' => true, 'secret' => LOCAL_SECRET, 'caller' => $caller]);
    return;
}
if ($path === '/' || $path === '/healthz') {
    out_json(200, ['ok' => true, 'app' => 'd4-php-dispatcher', 'php' => PHP_VERSION]);
    return;
}

$content_type = (string) ($_SERVER['CONTENT_TYPE'] ?? '');
if ($method === 'POST' && str_contains($content_type, 'application/json')) {
    $decoded = json_decode((string) file_get_contents('php://input'), true);
    $GLOBALS['BODY'] = is_array($decoded) ? $decoded : [];
}

$GET_ROUTES = [
    '/api/fetch/inspect' => 'scan_inspect',
    '/api/fetch/link' => 'scan_link',
    '/api/fetch/mirror' => 'scan_mirror',
    '/api/fetch/feed' => 'scan_feed',
    '/api/fetch/asset' => 'scan_asset',
];
if ($method === 'GET' && isset($GET_ROUTES[$path])) {
    ($GET_ROUTES[$path])();
    return;
}
if ($method === 'POST' && $path === '/api/fetch/jobs') {
    scan_job_enqueue();
    return;
}
if ($method === 'GET' && preg_match('#^/api/fetch/jobs/([^/]+)/run$#', $path, $matches)) {
    scan_job_run(rawurldecode($matches[1]));
    return;
}
out_json(404, ['ok' => false, 'error' => 'no such route']);
