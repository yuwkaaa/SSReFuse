<?php
declare(strict_types=1);

/** File-backed job storage helper for the D4 PHP dispatcher app. */

function d4_jobs_file(): string
{
    return sys_get_temp_dir() . '/d4-php-jobs.json';
}

function d4_jobs_read(): array
{
    $path = d4_jobs_file();
    if (!is_file($path)) {
        return [];
    }
    $raw = file_get_contents($path);
    $data = json_decode($raw ?: '{}', true);
    return is_array($data) ? $data : [];
}

function d4_jobs_put(string $url): string
{
    $jobs = d4_jobs_read();
    $id = (string) (count($jobs) + 1);
    $jobs[$id] = $url;
    file_put_contents(d4_jobs_file(), json_encode($jobs));
    return $id;
}

function d4_jobs_get(string $id): string
{
    $jobs = d4_jobs_read();
    return (string) ($jobs[$id] ?? '');
}
