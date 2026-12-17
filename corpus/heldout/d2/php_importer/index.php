<?php
/**
 * Held-out D2 lab application (PHP built-in server): media import gateway.
 *
 * Independent source project written for the E3 held-out evaluation. It does
 * not share routes, guard implementations or helper functions with the D1 labs.
 */
declare(strict_types=1);

const PARTNER_HOST = 'public.ssrefuse.test';
const PARTNER_ORIGIN = 'http://public.ssrefuse.test';
const BLOCKED_HOSTS = ['127.0.0.1', 'localhost', '169.254.169.254', '0.0.0.0'];
const ALLOWED_PORTS = [80, 443];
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

function jobs_file(): string
{
    return sys_get_temp_dir() . '/d2-php-jobs.json';
}

function jobs_read(): array
{
    $path = jobs_file();
    if (!is_file($path)) {
        return [];
    }
    $raw = file_get_contents($path);
    $data = json_decode($raw ?: '{}', true);
    return is_array($data) ? $data : [];
}

// @ssrefuse:begin d2-php-001
function import_preview(): void
{
    $url = (string) ($_GET['url'] ?? '');
    $body = @file_get_contents($url, false, stream_context_create(http_context(true)));
    if ($body === false) {
        out_json(502, ['ok' => false, 'error' => 'fetch failed']);
        return;
    }
    ok_body($body);
}
// @ssrefuse:end d2-php-001

// @ssrefuse:begin d2-php-002
function import_batch(): void
{
    $body = $GLOBALS['BODY'] ?? [];
    $url = (string) (($body['payload'] ?? [])['target'] ?? '');
    $text = @file_get_contents($url, false, stream_context_create(http_context(true)));
    if ($text === false) {
        out_json(502, ['ok' => false, 'error' => 'fetch failed']);
        return;
    }
    ok_body($text);
}
// @ssrefuse:end d2-php-002

// @ssrefuse:begin d2-php-003
function import_ping(): void
{
    $url = (string) ($_GET['url'] ?? '');
    @file_get_contents($url, false, stream_context_create(http_context(true)));
    out_json(200, ['ok' => true, 'queued' => true]);
}
// @ssrefuse:end d2-php-003

// @ssrefuse:begin d2-php-004
function import_host_compose(): void
{
    $host = (string) ($_GET['host'] ?? PARTNER_HOST);
    $url = 'http://' . $host . '/metrics';
    $body = @file_get_contents($url, false, stream_context_create(http_context(true)));
    if ($body === false) {
        out_json(502, ['ok' => false, 'error' => 'fetch failed']);
        return;
    }
    ok_body($body);
}
// @ssrefuse:end d2-php-004

// @ssrefuse:begin d2-php-005
function import_check_host(): void
{
    $url = (string) ($_GET['url'] ?? '');
    $host = strtolower((string) (parse_url($url, PHP_URL_HOST) ?? ''));
    if (in_array($host, BLOCKED_HOSTS, true)) {
        blocked_body('blocked host ' . $host);
        return;
    }
    $body = @file_get_contents($url, false, stream_context_create(http_context(true)));
    if ($body === false) {
        out_json(502, ['ok' => false, 'error' => 'fetch failed']);
        return;
    }
    ok_body($body);
}
// @ssrefuse:end d2-php-005

// @ssrefuse:begin d2-php-006
function import_prefix_check(): void
{
    $url = (string) ($_GET['url'] ?? '');
    if (!str_starts_with($url, PARTNER_ORIGIN)) {
        blocked_body('origin not allowed');
        return;
    }
    $body = @file_get_contents($url, false, stream_context_create(http_context(true)));
    if ($body === false) {
        out_json(502, ['ok' => false, 'error' => 'fetch failed']);
        return;
    }
    ok_body($body);
}
// @ssrefuse:end d2-php-006

// @ssrefuse:begin d2-php-007
function import_redirect_preview(): void
{
    $url = (string) ($_GET['url'] ?? '');
    $host = strtolower((string) (parse_url($url, PHP_URL_HOST) ?? ''));
    if ($host !== PARTNER_HOST) {
        blocked_body('host not allowed');
        return;
    }
    $body = @file_get_contents($url, false, stream_context_create(http_context(true)));
    if ($body === false) {
        out_json(502, ['ok' => false, 'error' => 'fetch failed']);
        return;
    }
    ok_body($body);
}
// @ssrefuse:end d2-php-007

function import_job_enqueue(): void
{
    $body = $GLOBALS['BODY'] ?? [];
    $jobs = jobs_read();
    $id = (string) (count($jobs) + 1);
    $jobs[$id] = (string) ($body['url'] ?? '');
    file_put_contents(jobs_file(), json_encode($jobs));
    out_json(200, ['ok' => true, 'job_id' => $id]);
}

// @ssrefuse:begin d2-php-008
function import_job_run(string $job_id): void
{
    $jobs = jobs_read();
    $url = (string) ($jobs[$job_id] ?? '');
    if ($url === '') {
        out_json(404, ['ok' => false, 'error' => 'missing job']);
        return;
    }
    $body = @file_get_contents($url, false, stream_context_create(http_context(true)));
    if ($body === false) {
        out_json(502, ['ok' => false, 'error' => 'fetch failed']);
        return;
    }
    ok_body($body);
}
// @ssrefuse:end d2-php-008

// @ssrefuse:begin d2-php-009
function partner_status(): void
{
    $ignored = (string) ($_GET['url'] ?? '');
    $body = @file_get_contents(PARTNER_ORIGIN . '/health', false,
        stream_context_create(http_context(false)));
    if ($body === false) {
        out_json(502, ['ok' => false, 'error' => 'fetch failed']);
        return;
    }
    ok_body($body);
}
// @ssrefuse:end d2-php-009

// @ssrefuse:begin d2-php-010
function import_path_asset(): void
{
    $path = (string) ($_GET['path'] ?? '/health');
    if (!str_starts_with($path, '/')
        || strpbrk($path, '@?#\\') !== false
        || str_contains($path, '//')) {
        blocked_body('invalid asset path');
        return;
    }
    $body = @file_get_contents(PARTNER_ORIGIN . $path, false,
        stream_context_create(http_context(false)));
    if ($body === false) {
        out_json(502, ['ok' => false, 'error' => 'fetch failed']);
        return;
    }
    ok_body($body);
}
// @ssrefuse:end d2-php-010

// @ssrefuse:begin d2-php-011
function import_allow_exact(): void
{
    $url = (string) ($_GET['url'] ?? '');
    $scheme = strtolower((string) (parse_url($url, PHP_URL_SCHEME) ?? ''));
    $host = strtolower((string) (parse_url($url, PHP_URL_HOST) ?? ''));
    if ($scheme !== 'http' && $scheme !== 'https') {
        blocked_body('scheme not allowed');
        return;
    }
    if ($host !== PARTNER_HOST) {
        blocked_body('host not allowed');
        return;
    }
    $body = @file_get_contents($url, false, stream_context_create(http_context(false)));
    if ($body === false) {
        out_json(502, ['ok' => false, 'error' => 'fetch failed']);
        return;
    }
    ok_body($body);
}
// @ssrefuse:end d2-php-011

// @ssrefuse:begin d2-php-012
function import_allow_port(): void
{
    $url = (string) ($_GET['url'] ?? '');
    $scheme = strtolower((string) (parse_url($url, PHP_URL_SCHEME) ?? ''));
    $host = strtolower((string) (parse_url($url, PHP_URL_HOST) ?? ''));
    if ($scheme !== 'http' && $scheme !== 'https') {
        blocked_body('scheme not allowed');
        return;
    }
    if ($host !== PARTNER_HOST) {
        blocked_body('host not allowed');
        return;
    }
    $port = parse_url($url, PHP_URL_PORT);
    if ($port === null || $port === false) {
        $port = $scheme === 'https' ? 443 : 80;
    }
    if (!in_array((int) $port, ALLOWED_PORTS, true)) {
        blocked_body('port not allowed');
        return;
    }
    $body = @file_get_contents($url, false, stream_context_create(http_context(false)));
    if ($body === false) {
        out_json(502, ['ok' => false, 'error' => 'fetch failed']);
        return;
    }
    ok_body($body);
}
// @ssrefuse:end d2-php-012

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
    out_json(200, ['ok' => true, 'app' => 'd2-php-importer', 'php' => PHP_VERSION]);
    return;
}

$content_type = (string) ($_SERVER['CONTENT_TYPE'] ?? '');
if ($method === 'POST' && str_contains($content_type, 'application/json')) {
    $decoded = json_decode((string) file_get_contents('php://input'), true);
    $GLOBALS['BODY'] = is_array($decoded) ? $decoded : [];
}

$GET_ROUTES = [
    '/api/import/preview' => 'import_preview',
    '/api/import/ping' => 'import_ping',
    '/api/import/host-compose' => 'import_host_compose',
    '/api/import/check-host' => 'import_check_host',
    '/api/import/prefix-check' => 'import_prefix_check',
    '/api/import/redirect-preview' => 'import_redirect_preview',
    '/api/status/partner' => 'partner_status',
    '/api/import/path-asset' => 'import_path_asset',
    '/api/import/allow-exact' => 'import_allow_exact',
    '/api/import/allow-port' => 'import_allow_port',
];

if ($method === 'GET' && isset($GET_ROUTES[$path])) {
    ($GET_ROUTES[$path])();
    return;
}
if ($method === 'POST' && $path === '/api/import/batch') {
    import_batch();
    return;
}
if ($method === 'POST' && $path === '/api/import/jobs') {
    import_job_enqueue();
    return;
}
if ($method === 'GET' && preg_match('#^/api/import/jobs/([^/]+)/run$#', $path, $matches)) {
    import_job_run(rawurldecode($matches[1]));
    return;
}
out_json(404, ['ok' => false, 'error' => 'no such route']);
