<?php
/**
 * D5 independent single-file lab (PHP built-in server): gatherer.
 * New app/route shapes and S0-S7 guard implementations for the independent tier.
 */
declare(strict_types=1);

const TIMEOUT = 4;
const PARTNER_HOST = 'public.ssrefuse.test';
const PARTNER_ORIGIN = 'http://public.ssrefuse.test';
const BLOCKED_HOSTS = ['127.0.0.1', 'localhost', '169.254.169.254', '0.0.0.0'];
const LOCAL_CLIENTS = ['127.0.0.1', '::1', '::ffff:127.0.0.1'];
const LOCAL_SECRET = 'SSREFUSE-APP-SELF-ADMIN-SECRET';

function out_json(int $status, array $body): void {
    http_response_code($status);
    header('Content-Type: application/json');
    echo json_encode($body, JSON_UNESCAPED_SLASHES), "\n";
}
function ok_body(string $text, array $extra = []): void {
    out_json(200, ['ok' => true, 'body' => substr($text, 0, 2000)] + $extra);
}
function blocked_body(string $reason): void {
    out_json(403, ['ok' => false, 'blocked' => $reason]);
}
function http_context(bool $follow): array {
    return ['http' => [
        'timeout' => TIMEOUT,
        'ignore_errors' => true,
        'follow_location' => $follow ? 1 : 0,
    ]];
}
function emit_body(string|false $body): void {
    if ($body === false) {
        out_json(502, ['ok' => false, 'error' => 'fetch failed']);
        return;
    }
    ok_body($body);
}
function d5_jobs_file(): string {
    return sys_get_temp_dir() . '/d5-php-jobs.json';
}
function d5_jobs_read(): array {
    $path = d5_jobs_file();
    if (!is_file($path)) return [];
    $raw = file_get_contents($path);
    $data = json_decode($raw ?: '{}', true);
    return is_array($data) ? $data : [];
}

// @ssrefuse:begin d5-php-001
function gather_preview(): void {
    $target = (string) ($_GET['url'] ?? '');
    $body = @file_get_contents($target, false, stream_context_create(http_context(true)));
    emit_body($body);
}
// @ssrefuse:end d5-php-001

// @ssrefuse:begin d5-php-002
function gather_partner(): void {
    $url = (string) ($_GET['url'] ?? '');
    if (!str_starts_with($url, PARTNER_ORIGIN)) {
        blocked_body('origin text mismatch');
        return;
    }
    $body = @file_get_contents($url, false, stream_context_create(http_context(true)));
    emit_body($body);
}
// @ssrefuse:end d5-php-002

// @ssrefuse:begin d5-php-003
function gather_port(): void {
    $url = (string) ($_GET['url'] ?? '');
    $p = parse_url($url);
    if (!is_array($p) || !in_array($p['scheme'] ?? '', ['http', 'https'], true)) {
        blocked_body('scheme not allowed');
        return;
    }
    $port = $p['port'] ?? (($p['scheme'] ?? '') === 'https' ? 443 : 80);
    if (!in_array($port, [80, 443], true)) {
        blocked_body('port not allowed');
        return;
    }
    $body = @file_get_contents($url, false, stream_context_create(http_context(true)));
    emit_body($body);
}
// @ssrefuse:end d5-php-003

// @ssrefuse:begin d5-php-004
function gather_decoded(): void {
    $url = (string) ($_GET['url'] ?? '');
    $decoded = rawurldecode($url);
    $p = parse_url($decoded);
    $host = strtolower((string) ($p['host'] ?? ''));
    if (in_array($host, BLOCKED_HOSTS, true)) {
        blocked_body('blocked host');
        return;
    }
    $body = @file_get_contents($url, false, stream_context_create(http_context(true)));
    emit_body($body);
}
// @ssrefuse:end d5-php-004

function gather_queue(): void {
    $body = $GLOBALS['BODY'] ?? [];
    $jobs = d5_jobs_read();
    $id = (string) (count($jobs) + 1);
    $jobs[$id] = (string) ($body['url'] ?? '');
    file_put_contents(d5_jobs_file(), json_encode($jobs));
    out_json(200, ['ok' => true, 'job_id' => $id]);
}

// @ssrefuse:begin d5-php-005
function gather_queue_run(string $job_id): void {
    $jobs = d5_jobs_read();
    $target = (string) ($jobs[$job_id] ?? '');
    if ($target === '') {
        out_json(404, ['ok' => false, 'error' => 'missing job']);
        return;
    }
    $body = @file_get_contents($target, false, stream_context_create(http_context(true)));
    emit_body($body);
}
// @ssrefuse:end d5-php-005

// @ssrefuse:begin d5-php-006
function gather_allow(): void {
    $url = (string) ($_GET['url'] ?? '');
    $p = parse_url($url);
    if (!is_array($p) || !in_array($p['scheme'] ?? '', ['http', 'https'], true)) {
        blocked_body('scheme not allowed');
        return;
    }
    if (strtolower((string) ($p['host'] ?? '')) !== PARTNER_HOST) {
        blocked_body('host not allowed');
        return;
    }
    $body = @file_get_contents($url, false, stream_context_create(http_context(false)));
    emit_body($body);
}
// @ssrefuse:end d5-php-006

// @ssrefuse:begin d5-php-007
function gather_item(): void {
    $id = (string) ($_GET['id'] ?? '');
    if (!preg_match('/^\d{1,8}$/', $id)) {
        blocked_body('numeric item id required');
        return;
    }
    $target = PARTNER_ORIGIN . '/item/' . $id;
    $body = @file_get_contents($target, false, stream_context_create(http_context(false)));
    emit_body($body);
}
// @ssrefuse:end d5-php-007

// @ssrefuse:begin d5-php-008
function gather_canonical(): void {
    $url = (string) ($_GET['url'] ?? '');
    $p = parse_url($url);
    if (!is_array($p) || ($p['scheme'] ?? '') !== 'http' || ($p['host'] ?? '') !== PARTNER_HOST) {
        blocked_body('canonical origin mismatch');
        return;
    }
    if (isset($p['user']) || isset($p['pass']) || isset($p['port'])) {
        blocked_body('userinfo or port not allowed');
        return;
    }
    $path = (string) ($p['path'] ?? '');
    if (!str_starts_with($path, '/') || str_contains($url, '\\')) {
        blocked_body('invalid path');
        return;
    }
    $body = @file_get_contents($url, false, stream_context_create(http_context(false)));
    emit_body($body);
}
// @ssrefuse:end d5-php-008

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
    out_json(200, ['ok' => true, 'app' => 'd5-php-gatherer', 'php' => PHP_VERSION]);
    return;
}

$content_type = (string) ($_SERVER['CONTENT_TYPE'] ?? '');
if ($method === 'POST' && str_contains($content_type, 'application/json')) {
    $decoded = json_decode((string) file_get_contents('php://input'), true);
    $GLOBALS['BODY'] = is_array($decoded) ? $decoded : [];
}

$GET_ROUTES = [
    '/api/gather/preview' => 'gather_preview',
    '/api/gather/partner' => 'gather_partner',
    '/api/gather/port' => 'gather_port',
    '/api/gather/decoded' => 'gather_decoded',
    '/api/gather/allow' => 'gather_allow',
    '/api/gather/item' => 'gather_item',
    '/api/gather/canonical' => 'gather_canonical',
];
if ($method === 'GET' && isset($GET_ROUTES[$path])) {
    ($GET_ROUTES[$path])();
    return;
}
if ($method === 'POST' && $path === '/api/gather/queue') {
    gather_queue();
    return;
}
if ($method === 'GET' && preg_match('#^/api/gather/queue/([^/]+)/run$#', $path, $matches)) {
    gather_queue_run(rawurldecode($matches[1]));
    return;
}
out_json(404, ['ok' => false, 'error' => 'no such route']);
