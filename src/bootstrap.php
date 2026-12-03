<?php
declare(strict_types=1);

/*
 * Bootstrap: autoloader and config loading. Everything in src/ lives outside
 * the web root; only public/index.php is served.
 */

define('S3S_ROOT', dirname(__DIR__));
define('S3S_VERSION', '2.2.0');

spl_autoload_register(static function (string $class): void {
    $prefix = 'S3Store\\';
    if (strncmp($class, $prefix, strlen($prefix)) !== 0) {
        return;
    }
    $file = __DIR__ . '/' . str_replace('\\', '/', substr($class, strlen($prefix))) . '.php';
    if (is_file($file)) {
        require $file;
    }
});

function s3s_config(): array
{
    static $config = null;
    if ($config !== null) {
        return $config;
    }
    $file = getenv('S3S_CONFIG') ?: S3S_ROOT . '/config.php';
    if (!is_file($file)) {
        throw new RuntimeException('config.php not found. Run: php bin/s3store.php install');
    }
    $defaults = [
        'data_dir' => S3S_ROOT . '/storage',
        'region' => 'us-east-1',
        'max_object_size' => 5 * 1024 ** 3,
        'min_part_size' => 5 * 1024 ** 2,
        'clock_skew' => 900,
        'virtual_host_domain' => null,
        'cors_origins' => [],
        'console' => true,
        'trust_forwarded_proto' => false,
        'login_max_attempts' => 10,
        'login_window' => 900,
        'debug_signatures' => false,
        'base_path' => null,
        'db' => ['driver' => 'sqlite'],
        // Server-side encryption master key. Keep it outside data_dir, so a copy of the
        // data alone cannot be decrypted, and back it up separately.
        'master_key_file' => dirname($file) . '/s3store.key',
        // Send queued replication right after write requests (PHP-FPM only), in
        // addition to the cron job. Off by default: it holds a PHP worker for a while.
        'replicate_after_request' => false,
        // Length of a lifecycle "day" in seconds. Only tests change this.
        'lifecycle_day' => 86400,
        // Post queued event notifications right after each request (PHP-FPM only), in
        // addition to the cron job (php bin/s3store.php notify).
        'notify_after_request' => true,
        // JSON audit log of every S3 request (null = off), rotated by size.
        'audit_log' => null,
        'audit_log_max_bytes' => 50 * 1024 * 1024,
        'audit_log_keep' => 5,
        // Bearer token for GET /minio/v2/metrics/cluster (Prometheus). null = metrics off.
        'metrics_token' => null,
        // SSE-C keys travel in request headers, so S3 refuses them over plain HTTP.
        // Only set this for local testing.
        'ssec_allow_http' => false,
        // Longest object-lock retention a request may set, in days (0 = no limit). Data
        // under compliance-mode retention cannot be deleted by anyone until it expires.
        'object_lock_max_days' => 3650,
        // When assembling a multipart upload takes longer than this (in seconds), answer
        // 200 at once and send whitespace this often until it is done, so proxies such as
        // Cloudflare (100 s) do not time the request out. 0 = never.
        'complete_keepalive_seconds' => 10,
        // Most event notifications kept waiting; beyond this new events are dropped and
        // logged (0 = no limit). Protects the database when a webhook is down for long.
        'notify_queue_max' => 100000,
        // Seconds to reuse the database figures in /minio/v2/metrics/cluster.
        'metrics_cache_seconds' => 30,
        // Reverse proxies (IPs or CIDRs) whose X-Forwarded-For names the real client and
        // whose X-Forwarded-Proto is believed, e.g. ['127.0.0.1'] for a local nginx, or
        // Cloudflare's published ranges. The client IP feeds aws:SourceIp, the console's
        // sign-in limit and the audit log.
        'trusted_proxies' => [],
    ];
    $config = array_merge($defaults, (array) require $file);
    $config['data_dir'] = rtrim($config['data_dir'], '/\\');
    return $config;
}
