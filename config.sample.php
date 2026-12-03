<?php
// Copy to config.php (the installer does this for you) and adjust.
return [
    // Metadata database. On cPanel, create it under MySQL Databases (or MySQL Database
    // Wizard), add a user with ALL PRIVILEGES on it, and fill in the details here.
    // cPanel prefixes both names with your account name, e.g. myacct_s3store.
    'db' => [
        'driver' => 'mysql',
        'host' => 'localhost',
        'name' => 'myacct_s3store',
        'user' => 'myacct_s3user',
        'password' => 'change-me',
    ],
    // To use a single SQLite file in data_dir instead (no setup, fine for light use):
    // 'db' => ['driver' => 'sqlite'],

    // Where objects and the metadata database live. Keep this OUTSIDE public_html.
    'data_dir' => __DIR__ . '/storage',

    // Region reported to clients. Clients may sign with any region name.
    'region' => 'us-east-1',

    // Largest single PUT or multipart part, in bytes.
    'max_object_size' => 5 * 1024 ** 3,

    // Smallest multipart part (except the last), in bytes. S3 uses 5 MiB.
    'min_part_size' => 5 * 1024 ** 2,

    // Allowed clock difference for signed requests, in seconds.
    'clock_skew' => 900,

    // Set to e.g. 's3.example.com' to also accept virtual-host style
    // requests (bucket.s3.example.com). Needs a wildcard subdomain.
    'virtual_host_domain' => null,

    // Origins allowed to call the API from a browser, e.g. ['https://app.example.com'] or ['*'].
    'cors_origins' => [],

    // Serve the web console at /_console.
    'console' => true,

    // URL folder the store is served from, e.g. '/s3' for public_html/s3. Leave null to
    // detect it automatically; set it only if links or signatures come out wrong.
    'base_path' => null,

    // Log the server's canonical request when a signature does not match (PHP error log).
    'debug_signatures' => false,

    // Server-side encryption master key, created by the installer. Keep it outside
    // public_html and outside data_dir, and back it up separately: without it,
    // encrypted objects cannot be read.
    'master_key_file' => __DIR__ . '/s3store.key',

    // Send queued replication right after each write (needs PHP-FPM or LiteSpeed), as well
    // as from the cron job. Leave off on small hosting plans: it keeps a PHP process busy.
    'replicate_after_request' => false,

    // Trust X-Forwarded-Proto. Turn on only if your host puts a proxy (e.g. cPanel's
    // nginx, or Cloudflare) in front of PHP that terminates HTTPS: without it, links come
    // out as http, SSE-C requests are refused as "not HTTPS", and aws:SecureTransport
    // in key policies is always false. This believes the header from anyone; prefer
    // trusted_proxies below, which believes it only from your proxies.
    'trust_forwarded_proto' => false,

    // Proxies (IPs or CIDRs) allowed to name the real client in X-Forwarded-For, e.g.
    // ['127.0.0.1'] or Cloudflare's published ranges. Their X-Forwarded-Proto is believed
    // too. Needed behind a proxy for aws:SourceIp in key policies, the console's sign-in
    // limit and the audit log to see the client's address instead of the proxy's.
    'trusted_proxies' => [],

    // Longest object-lock retention a request may set, in days (0 = no limit). Data
    // under compliance-mode retention cannot be deleted by anyone until it expires, so
    // a leaked write key could otherwise fill the disk with data nobody can remove.
    'object_lock_max_days' => 3650,

    // When assembling a multipart upload takes longer than this many seconds, answer
    // 200 at once and send spaces until it is done, as S3 does, so a proxy (Cloudflare
    // waits 100 s) does not give up on a large upload. 0 = never.
    'complete_keepalive_seconds' => 10,

    // Most event notifications kept waiting for delivery; while the queue is full, new
    // events are dropped and logged (0 = no limit).
    'notify_queue_max' => 100000,

    // Seconds to reuse the database figures (object counts, sizes, queue lengths) served
    // at /minio/v2/metrics/cluster, so frequent scrapes of a large store stay cheap.
    'metrics_cache_seconds' => 30,
];
