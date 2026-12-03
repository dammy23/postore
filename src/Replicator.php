<?php
declare(strict_types=1);

namespace S3Store;

/**
 * Bucket replication to another S3-compatible store (another copy of this server,
 * MinIO, AWS S3, ...).
 *
 * Targets (endpoint, bucket, keys) are added with `php bin/s3store.php replicate:target-add`,
 * which prints an ARN. A bucket's replication rules point at that ARN, set through the
 * S3 API (PutBucketReplication) or `replicate:rule-add`. Every new version or delete
 * marker in a matching bucket is queued in the same transaction as the write; this
 * worker sends the queue in order, from cron (`php bin/s3store.php replicate`, every
 * minute) and optionally right after write requests.
 *
 * What is copied: object data (decrypted, then encrypted again by the target when the
 * source was encrypted), content type, stored headers, user metadata and public-read
 * ACLs; and delete markers when the rule says so. Permanent deletes of a specific
 * version are not replicated, as on S3. Retention and legal hold are not copied.
 */
final class Replicator
{
    /** Attempts before an item is given up (about a day with the backoff below). */
    public const MAX_ATTEMPTS = 30;
    private const GONE = 'target no longer exists';
    private const GONE_SSEC = 'objects encrypted with a customer key (SSE-C) cannot be replicated';

    private const ARN = '/^arn:(?:s3store|minio):replication::([A-Za-z0-9]+):([a-z0-9.-]+)$/';

    // ------------------------------------------------------------ targets

    public static function arn(array $t): string
    {
        return 'arn:s3store:replication::' . $t['id'] . ':' . $t['bucket'];
    }

    public static function addTarget(Store $store, string $endpoint, string $bucket, string $ak, #[\SensitiveParameter] string $sk, string $region = 'us-east-1'): array
    {
        $endpoint = rtrim($endpoint, '/');
        if (!preg_match('#^https?://[^/\s]+(/\S*)?$#', $endpoint)) {
            throw new \InvalidArgumentException('Endpoint must be a URL such as https://s3.example.com');
        }
        if (!Store::validBucketName($bucket)) {
            throw new \InvalidArgumentException('Invalid target bucket name');
        }
        $t = ['id' => bin2hex(random_bytes(8)), 'endpoint' => $endpoint, 'region' => $region ?: 'us-east-1',
            'bucket' => $bucket, 'access_key' => $ak, 'secret_key' => Crypto::sealSecret($sk), 'created_at' => time()];
        $store->db->run(
            'INSERT INTO replication_targets (id, endpoint, region, bucket, access_key, secret_key, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
            array_values($t)
        );
        return $t;
    }

    public static function target(Store $store, string $id): ?array
    {
        return $store->db->one('SELECT * FROM replication_targets WHERE id = ?', [$id]);
    }

    // -------------------------------------------------------- configuration

    /** @return array{rules: array<int, array<string, mixed>>} */
    public static function parse(\DOMElement $root, Store $store): array
    {
        $rules = [];
        foreach (Xml::children($root, 'Rule') as $el) {
            $id = trim((string) Xml::text($el, 'ID')) ?: 'rule-' . bin2hex(random_bytes(4));
            $status = trim((string) Xml::text($el, 'Status'));
            if (!in_array($status, ['Enabled', 'Disabled'], true)) {
                throw new S3Error('MalformedXML', 'Rule Status must be Enabled or Disabled.');
            }
            $prefix = (string) (Xml::text($el, 'Prefix') ?? '');
            $tags = [];
            if ($f = Xml::children($el, 'Filter')) {
                $and = Xml::children($f[0], 'And');
                $scope = $and ? $and[0] : $f[0];
                $tags = Tags::filterTags($scope);
                $prefix = (string) (Xml::text($scope, 'Prefix') ?? '');
            }
            $dm = false;
            if ($d = Xml::children($el, 'DeleteMarkerReplication')) {
                $dm = trim((string) Xml::text($d[0], 'Status')) === 'Enabled';
            }
            $dest = Xml::children($el, 'Destination');
            $arn = $dest ? trim((string) Xml::text($dest[0], 'Bucket')) : '';
            if (!preg_match(self::ARN, $arn, $m) || !($t = self::target($store, $m[1])) || $t['bucket'] !== $m[2]) {
                throw new S3Error('InvalidArgument', 'Destination Bucket must be the ARN of a replication target added with '
                    . 'php bin/s3store.php replicate:target-add (arn:s3store:replication::ID:bucket).');
            }
            $rules[] = ['id' => $id, 'status' => $status, 'priority' => (int) (Xml::text($el, 'Priority') ?? 0),
                'prefix' => $prefix, 'tags' => $tags, 'target' => $t['id'], 'delete_marker' => $dm];
        }
        if (!$rules) {
            throw new S3Error('MalformedXML', 'A replication configuration needs at least one Rule.');
        }
        return ['rules' => $rules];
    }

    public static function toXml(array $cfg, ?Store $store = null): string
    {
        $out = '<Role></Role>';
        foreach ($cfg['rules'] as $r) {
            $bucket = $r['target_bucket'] ?? null;
            if ($bucket === null && $store && ($t = self::target($store, $r['target']))) {
                $bucket = $t['bucket'];
            }
            $out .= '<Rule>' . Xml::el('ID', $r['id']) . Xml::el('Priority', $r['priority'] ?? 0) . Xml::el('Status', $r['status'])
                . '<Filter>' . (empty($r['tags']) ? Xml::el('Prefix', $r['prefix'])
                    : '<And>' . Xml::el('Prefix', $r['prefix']) . Tags::filterXml($r['tags']) . '</And>') . '</Filter>'
                . '<DeleteMarkerReplication>' . Xml::el('Status', $r['delete_marker'] ? 'Enabled' : 'Disabled') . '</DeleteMarkerReplication>'
                . '<Destination>' . Xml::el('Bucket', 'arn:s3store:replication::' . $r['target'] . ':' . ($bucket ?? '')) . '</Destination></Rule>';
        }
        return Xml::doc('ReplicationConfiguration', $out);
    }

    // -------------------------------------------------------------- worker

    /**
     * Queues the current objects of $bucket under $prefix for the replication rules that match
     * them, a page at a time with each page in one transaction. SSE-C objects are skipped: the
     * server cannot read them without the client's key.
     * @return array{0:int,1:int} entries queued, SSE-C objects skipped
     */
    public static function queueExisting(Store $store, string $bucket, array $rules, string $prefix = ''): array
    {
        $n = $skipped = 0;
        $where = 'bucket = ? AND object_key >= ? AND object_key < ?';
        foreach ($store->db->pages('objects', ['bucket', 'object_key'], 'object_key, version_id, tags, ssec_md5', $where, [$bucket, $prefix, $prefix . "\xFF"]) as $page) {
            [$queued, $ssec] = $store->db->tx(function () use ($store, $page, $rules, $bucket): array {
                $queued = $ssec = 0;
                foreach ($page as $o) {
                    if ((string) $o['ssec_md5'] !== '') {
                        $ssec++;
                        continue;
                    }
                    $targets = [];
                    foreach ($rules as $r) {
                        if (str_starts_with($o['object_key'], (string) ($r['prefix'] ?? ''))
                            && (empty($r['tags']) || Tags::match($r['tags'], Tags::decode($o['tags'])))) {
                            $targets[$r['target']] = true;
                        }
                    }
                    foreach (array_keys($targets) as $t) {
                        $store->db->run('INSERT INTO repl_queue (bucket, object_key, version_id, target, attempts, next_at, last_error, created_at) VALUES (?, ?, ?, ?, 0, 0, ?, ?)',
                            [$bucket, $o['object_key'], $o['version_id'], $t, '', time()]);
                        $queued++;
                    }
                }
                return [$queued, $ssec];
            });
            $n += $queued;
            $skipped += $ssec;
        }
        return [$n, $skipped];
    }

    public static function pending(Store $store): bool
    {
        return (bool) $store->db->one('SELECT 1 FROM repl_queue WHERE next_at <= ? LIMIT 1', [time()]);
    }

    /**
     * Sends queued changes until the queue is empty or $budget seconds pass. Only one
     * worker runs at a time (a lock file in the data directory).
     * @return array{sent:int, failed:int, skipped:bool}
     */
    public static function run(Store $store, int $budget = 50): array
    {
        $lock = fopen($store->dataDir() . '/replicate.lock', 'c');
        if ($lock === false || !flock($lock, LOCK_EX | LOCK_NB)) {
            return ['sent' => 0, 'failed' => 0, 'skipped' => true];
        }
        $deadline = time() + $budget;
        $sent = 0;
        $failed = 0;
        try {
            $blockedKeys = [];
            $lastId = 0;
            while (time() < $deadline) {
                $items = $store->db->all('SELECT * FROM repl_queue WHERE next_at <= ? AND id > ? ORDER BY id LIMIT 100', [time(), $lastId]);
                if (!$items) {
                    break;
                }
                foreach ($items as $it) {
                    $lastId = (int) $it['id'];
                    if (time() >= $deadline) {
                        break 2;
                    }
                    $k = $it['bucket'] . "\0" . $it['object_key'] . "\0" . $it['target'];
                    // Earlier changes to this key have not gone through: keep the order.
                    if (isset($blockedKeys[$k]) || $store->db->one(
                        'SELECT 1 FROM repl_queue WHERE bucket = ? AND object_key = ? AND target = ? AND id < ? LIMIT 1',
                        [$it['bucket'], $it['object_key'], $it['target'], $it['id']]
                    )) {
                        $blockedKeys[$k] = true;
                        continue;
                    }
                    $err = self::sendOne($store, $it);
                    if ($err === self::GONE || $err === self::GONE_SSEC || ($err !== null && (int) $it['attempts'] + 1 >= self::MAX_ATTEMPTS)) {
                        // Give up, so one bad item does not block later changes to the key forever.
                        error_log('[s3store] replication of ' . $it['bucket'] . '/' . $it['object_key'] . ' abandoned: ' . $err);
                        $store->db->run('DELETE FROM repl_queue WHERE id = ?', [$it['id']]);
                        $store->setReplStatus($it['bucket'], $it['object_key'], $it['version_id'], 'FAILED');
                        $failed++;
                        continue;
                    }
                    if ($err === null) {
                        $store->db->run('DELETE FROM repl_queue WHERE id = ?', [$it['id']]);
                        if (!$store->db->one('SELECT 1 FROM repl_queue WHERE bucket = ? AND object_key = ? AND version_id = ? LIMIT 1', [$it['bucket'], $it['object_key'], $it['version_id']])) {
                            $store->setReplStatus($it['bucket'], $it['object_key'], $it['version_id'], 'COMPLETED');
                        }
                        $sent++;
                    } else {
                        $attempts = (int) $it['attempts'] + 1;
                        $store->db->run(
                            'UPDATE repl_queue SET attempts = ?, next_at = ?, last_error = ? WHERE id = ?',
                            [$attempts, time() + min(3600, 30 * 2 ** min($attempts, 7)), substr($err, 0, 250), $it['id']]
                        );
                        if ($attempts >= 3) {
                            $store->setReplStatus($it['bucket'], $it['object_key'], $it['version_id'], 'FAILED');
                        }
                        $blockedKeys[$k] = true;
                        $failed++;
                    }
                }
            }
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
        return ['sent' => $sent, 'failed' => $failed, 'skipped' => false];
    }

    /** @return string|null an error message, or null on success */
    private static function sendOne(Store $store, array $it): ?string
    {
        $t = self::target($store, $it['target']);
        if (!$t) {
            return self::GONE;
        }
        $v = $store->version($it['bucket'], $it['object_key'], $it['version_id']);
        if (!$v) {
            return null; // the version was deleted before it could be sent: nothing to do
        }
        if (($v['ssec_md5'] ?? '') !== '') {
            return self::GONE_SSEC; // the server never holds the customer's key: cannot be read
        }
        try {
            $client = new S3Client($t['endpoint'], $t['region'], $t['access_key'], Crypto::openSecret($t['secret_key']));
            if ((int) $v['is_delete_marker'] === 1) {
                [$status, $body] = $client->request('DELETE', $t['bucket'], $it['object_key'], ['x-s3s-replica' => '1']);
                return $status === 204 || $status === 200 || $status === 404 ? null : self::describe($status, $body);
            }
            $headers = ['content-type' => $v['content_type'], 'x-s3s-replica' => '1'];
            foreach (json_decode($v['headers'], true) ?: [] as $h => $val) {
                $headers[$h] = $val;
            }
            foreach (json_decode($v['meta'], true) ?: [] as $h => $val) {
                $headers[$h] = $val;
            }
            if (($t2 = Tags::decode($v['tags'] ?? null)) !== []) {
                $headers['x-amz-tagging'] = http_build_query($t2, '', '&', PHP_QUERY_RFC3986);
            }
            if ($v['acl'] === 'public-read') {
                $headers['x-amz-acl'] = 'public-read';
            }
            if ($v['sse'] !== '') {
                $headers['x-amz-server-side-encryption'] = 'AES256';
            }
            [$status, $body] = $client->request('PUT', $t['bucket'], $it['object_key'], $headers, $store->blobChunks($v), (int) $v['size']);
            return $status === 200 ? null : self::describe($status, $body);
        } catch (\Throwable $e) {
            return $e->getMessage();
        }
    }

    private static function describe(int $status, string $body): string
    {
        $code = preg_match('#<Code>([^<]+)</Code>#', $body, $m) ? $m[1] : '';
        return 'HTTP ' . $status . ($code !== '' ? ' ' . $code : '');
    }
}
