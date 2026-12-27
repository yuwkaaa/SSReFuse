<?php
/**
 * Reduced dynamic proof for the Vvveb 1.0.8.6 fixed-side residuals.
 * Extracts and executes the shipped validateUrl() body from system/functions.php.
 * Demonstrates: (1) validateUrl succeeds for a public first answer, but builds
 * CURLOPT_RESOLVE entries for port 443 only; (2) a URL on another port is not
 * pinned by those entries, so curl resolves the hostname again after validation.
 */
declare(strict_types=1);

$root = getenv('SRC_ROOT') ?: '/src';
$path = $root . '/vvveb-1.0.8.6/system/functions.php';
$source = file_get_contents($path);
if ($source === false) {
    fwrite(STDERR, "cannot read $path\n");
    exit(2);
}
if (!preg_match('/function validateUrl\(\$url\) \{[\s\S]*?\n\}/', $source, $match)) {
    fwrite(STDERR, "cannot extract validateUrl\n");
    exit(2);
}

$host = getenv('PROOF_HOST') ?: 'rebind.ssrefuse.test';
// The container is started with --add-host=rebind.ssrefuse.test:93.184.216.34.
eval($match[0]);
$firstUrl = "http://$host:19001/rebind-proof";
$ips = validateUrl($firstUrl);

// Second answer: the hostname now points to loopback (simulating DNS rebinding
// between the validation lookup and the connection-time lookup).
$hosts = file_get_contents('/etc/hosts');
$hosts = preg_replace('/^.*[ \t]' . preg_quote($host, '/') . '$/m', "127.0.0.1 $host", $hosts);
file_put_contents('/etc/hosts', $hosts);

$port = (int) getenv('CANARY_PORT') ?: 19001;
$result = '';
if (function_exists('curl_init')) {
    $ch = curl_init($firstUrl);
    curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
    curl_setopt($ch, CURLOPT_RESOLVE, $ips);
    curl_setopt($ch, CURLOPT_CONNECTTIMEOUT, 2);
    curl_setopt($ch, CURLOPT_TIMEOUT, 4);
    curl_setopt($ch, CURLOPT_FOLLOWLOCATION, false);
    $result = curl_exec($ch);
    $curlError = curl_error($ch);
    $httpCode = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
} else {
    $curlError = 'curl extension missing';
    $httpCode = 0;
}

$out = [
    'proof' => 'Vvveb 1.0.8.6 fixed-side residual (reduced validate+curl)',
    'source_root' => 'vvveb-1.0.8.6',
    'url' => $firstUrl,
    'validateUrl_entries' => $ips,
    'pinned_ports' => array_map(static fn($s) => explode(':', $s)[1] ?? '', $ips),
    'url_port' => 19001,
    'curl_followed_to_second_answer' => $result !== false && str_contains((string) $result, 'CANARY-REBIND'),
    'curl_http_code' => $httpCode,
    'curl_error' => $curlError,
    'body_prefix' => substr((string) $result, 0, 120),
];
echo json_encode($out, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES), "\n";
if (!(in_array('443', $out['pinned_ports'], true) &&
      !in_array('19001', $out['pinned_ports'], true) &&
      $out['curl_followed_to_second_answer'])) {
    exit(1);
}
