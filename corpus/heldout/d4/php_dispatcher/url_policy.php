<?php
declare(strict_types=1);

/** URL policy helper module for the D4 PHP dispatcher app (multi-file lab). */

const D4_PARTNER_HOST = 'public.ssrefuse.test';
const D4_PARTNER_ORIGIN = 'http://public.ssrefuse.test';
const D4_BLOCKED_HOSTS = ['127.0.0.1', 'localhost', '169.254.169.254', '0.0.0.0'];

function d4_select_target(string $url): string
{
    return $url;
}

function d4_prepare_target(string $url): ?string
{
    $host = strtolower((string) parse_url($url, PHP_URL_HOST));
    if (in_array($host, D4_BLOCKED_HOSTS, true)) {
        return null;
    }
    return $url;
}

function d4_resolve_target(string $url): ?string
{
    if (!str_starts_with($url, D4_PARTNER_ORIGIN)) {
        return null;
    }
    return $url;
}

function d4_canonical_target(string $url): bool
{
    $parts = parse_url($url);
    if (!is_array($parts)) {
        return false;
    }
    $scheme = strtolower((string) ($parts['scheme'] ?? ''));
    if ($scheme !== 'http' && $scheme !== 'https') {
        return false;
    }
    return strtolower((string) ($parts['host'] ?? '')) === D4_PARTNER_HOST;
}

function d4_compose_path(string $path): ?string
{
    if (!str_starts_with($path, '/') || preg_match('/[@?#\\\\]/', $path)
        || str_contains($path, '//')) {
        return null;
    }
    return $path;
}
