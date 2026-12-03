<?php
declare(strict_types=1);

namespace S3Store;

/**
 * Health checks and Prometheus metrics, at the paths MinIO uses so existing
 * monitoring works:
 *
 *   GET /minio/health/live          200 while PHP runs
 *   GET /minio/health/ready         200 when the database and data directory work, else 503
 *   GET /minio/v2/metrics/cluster   Prometheus text; needs "Authorization: Bearer <metrics_token>"
 *
 * Request counters are kept in data_dir/metrics.json (updated under a file lock)
 * only when 'metrics_token' is set, so servers that do not scrape pay nothing.
 * Figures that need a database scan (objects, bytes, queue lengths) are cached in
 * data_dir/metrics-cache.json for 'metrics_cache_seconds', so frequent scrapes of a
 * large store stay cheap.
 */
final class Metrics
{
    /** Methods counted by name. Anything else a client sends is counted as OTHER. */
    private const METHODS = ['GET', 'HEAD', 'PUT', 'POST', 'DELETE', 'OPTIONS'];

    public static function handles(string $path): bool
    {
        return in_array($path, ['/minio/health/live', '/minio/health/ready', '/minio/health/cluster', '/minio/v2/metrics/cluster'], true);
    }

    public static function serve(Store $store, array $config, Request $r): void
    {
        header('Cache-Control: no-store');
        if ($r->rawPath === '/minio/health/live') {
            http_response_code(200);
            return;
        }
        if ($r->rawPath !== '/minio/v2/metrics/cluster') {
            $ok = true;
            try {
                $store->db->one('SELECT 1');
                $ok = is_writable($store->dataDir() . '/tmp');
            } catch (\Throwable) {
                $ok = false;
            }
            http_response_code($ok ? 200 : 503);
            return;
        }
        $token = (string) ($config['metrics_token'] ?? '');
        $auth = (string) $r->header('authorization');
        if ($token === '' || !hash_equals('Bearer ' . $token, $auth)) {
            http_response_code($token === '' ? 404 : 403);
            header('Content-Type: text/plain');
            echo $token === '' ? "Metrics are off. Set 'metrics_token' in config.php.\n" : "Forbidden\n";
            return;
        }
        header('Content-Type: text/plain; version=0.0.4');
        echo self::render($store, max(0, (int) ($config['metrics_cache_seconds'] ?? 30)));
    }

    public static function render(Store $store, int $cacheSeconds = 0): string
    {
        $db = $store->db;
        $out = [];
        $g = static function (string $name, string $help, string $type, array $samples) use (&$out): void {
            $out[] = "# HELP $name $help";
            $out[] = "# TYPE $name $type";
            foreach ($samples as [$labels, $v]) {
                $l = [];
                foreach ($labels as $k => $lv) {
                    $l[] = $k . '="' . addcslashes((string) $lv, "\\\"\n") . '"';
                }
                $out[] = $name . ($l ? '{' . implode(',', $l) . '}' : '') . ' ' . (0 + $v);
            }
        };
        $s = self::gauges($store, $cacheSeconds);
        $objects = [];
        $bytes = [];
        foreach ($s['per_bucket'] as [$bucket, $n, $size]) {
            $objects[] = [['bucket' => $bucket], $n];
            $bytes[] = [['bucket' => $bucket], $size];
        }
        $g('s3store_buckets_total', 'Number of buckets.', 'gauge', [[[], $s['buckets']]]);
        $g('s3store_bucket_objects_total', 'Current objects per bucket.', 'gauge', $objects);
        $g('s3store_bucket_usage_bytes', 'Bytes in current objects per bucket.', 'gauge', $bytes);
        $g('s3store_noncurrent_versions_total', 'Noncurrent versions and delete markers.', 'gauge', [[[], $s['versions']]]);
        $g('s3store_noncurrent_versions_bytes', 'Bytes held by noncurrent versions.', 'gauge', [[[], $s['version_bytes']]]);
        $g('s3store_replication_queue_length', 'Changes waiting to be replicated.', 'gauge', [[[], $s['repl_queue']]]);
        $g('s3store_replication_failed_total', 'Objects whose replication failed.', 'gauge', [[[], $s['repl_failed']]]);
        $g('s3store_notify_queue_length', 'Event notifications waiting to be sent.', 'gauge', [[[], $s['notify_queue']]]);
        $g('s3store_multipart_uploads_open', 'Unfinished multipart uploads.', 'gauge', [[[], $s['uploads']]]);
        $g('s3store_metrics_cache_age_seconds', 'Age of the figures above (they are cached for metrics_cache_seconds).', 'gauge', [[[], max(0, time() - $s['at'])]]);

        $c = self::counters($store->dataDir());
        $req = [];
        foreach ($c['requests'] ?? [] as $k => $n) {
            [$method, $status] = explode(' ', $k, 2) + [1 => ''];
            $req[] = [['method' => $method, 'status' => $status], (int) $n];
        }
        $g('s3store_requests_total', 'S3 API requests by method and status.', 'counter', $req);

        $scrub = Scrub::lastReport($store);
        if ($scrub) {
            $g('s3store_scrub_last_run_timestamp_seconds', 'When the last bitrot scrub finished.', 'gauge', [[[], (int) $scrub['finished_at']]]);
            $g('s3store_scrub_checked_total', 'Blobs checked by the last scrub.', 'gauge', [[[], (int) $scrub['checked']]]);
            $g('s3store_scrub_corrupt_total', 'Blobs whose checksum did not match in the last scrub.', 'gauge', [[[], count($scrub['corrupt'])]]);
            $g('s3store_scrub_missing_total', 'Blobs missing from disk in the last scrub.', 'gauge', [[[], count($scrub['missing'])]]);
        }
        $free = @disk_free_space($store->dataDir());
        if ($free !== false) {
            $g('s3store_disk_free_bytes', 'Free space on the data directory volume.', 'gauge', [[[], (int) $free]]);
        }
        $g('s3store_info', 'Server version.', 'gauge', [[['version' => S3S_VERSION, 'php' => PHP_VERSION, 'db' => $db->driver], 1]]);
        return implode("\n", $out) . "\n";
    }

    /**
     * The figures that need a database scan, from the cache file while it is younger
     * than $cacheSeconds (0 = always fresh). Two scrapes at the same moment may both
     * refresh it; the file is replaced in one rename, so a reader never sees half of it.
     */
    private static function gauges(Store $store, int $cacheSeconds): array
    {
        $file = $store->dataDir() . '/metrics-cache.json';
        if ($cacheSeconds > 0) {
            $c = json_decode((string) @file_get_contents($file), true);
            $at = is_array($c) ? (int) ($c['at'] ?? 0) : 0;
            if ($at > time() - $cacheSeconds && $at <= time() && is_array($c['per_bucket'] ?? null)) {
                return $c;
            }
        }
        $db = $store->db;
        $count = static fn (string $sql): int => (int) ($db->one($sql)['n'] ?? 0);
        $perBucket = [];
        foreach ($db->all('SELECT bucket, COUNT(*) AS n, COALESCE(SUM(size), 0) AS s FROM objects GROUP BY bucket') as $row) {
            $perBucket[] = [(string) $row['bucket'], (int) $row['n'], (int) $row['s']];
        }
        $versions = $db->one('SELECT COUNT(*) AS n, COALESCE(SUM(size), 0) AS s FROM object_versions') ?? ['n' => 0, 's' => 0];
        $g = [
            'at' => time(),
            'per_bucket' => $perBucket,
            'buckets' => $count('SELECT COUNT(*) AS n FROM buckets'),
            'versions' => (int) $versions['n'],
            'version_bytes' => (int) $versions['s'],
            'repl_queue' => $count('SELECT COUNT(*) AS n FROM repl_queue'),
            'repl_failed' => $count("SELECT COUNT(*) AS n FROM objects WHERE repl_status = 'FAILED'"),
            'notify_queue' => $count('SELECT COUNT(*) AS n FROM event_queue'),
            'uploads' => $count('SELECT COUNT(*) AS n FROM uploads'),
        ];
        if ($cacheSeconds > 0) {
            $tmp = $file . '.' . bin2hex(random_bytes(4));
            if (@file_put_contents($tmp, (string) json_encode($g)) !== false && !@rename($tmp, $file)) {
                @unlink($tmp);
            }
        }
        return $g;
    }

    /** Counts a request (only when metrics are enabled). */
    public static function request(array $config, string $method, int $status): void
    {
        if (empty($config['metrics_token'])) {
            return;
        }
        // The method comes from the client: an unknown one must not add a new counter.
        $method = in_array($method, self::METHODS, true) ? $method : 'OTHER';
        $file = $config['data_dir'] . '/metrics.json';
        $fh = @fopen($file, 'c+');
        if ($fh === false) {
            return;
        }
        try {
            if (!flock($fh, LOCK_EX)) {
                return;
            }
            $data = json_decode((string) stream_get_contents($fh), true) ?: [];
            $k = $method . ' ' . $status;
            $data['requests'][$k] = ($data['requests'][$k] ?? 0) + 1;
            ftruncate($fh, 0);
            rewind($fh);
            fwrite($fh, (string) json_encode($data));
            fflush($fh);
            flock($fh, LOCK_UN);
        } finally {
            fclose($fh);
        }
    }

    private static function counters(string $dir): array
    {
        $fh = @fopen($dir . '/metrics.json', 'r');
        if ($fh === false) {
            return [];
        }
        try {
            // request() empties and rewrites the file under LOCK_EX; this waits for it.
            flock($fh, LOCK_SH);
            $raw = stream_get_contents($fh);
        } finally {
            fclose($fh);
        }
        return $raw ? (json_decode($raw, true) ?: []) : [];
    }
}
