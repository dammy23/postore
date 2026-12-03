<?php
declare(strict_types=1);

namespace S3Store;

/**
 * Bucket event notifications to webhooks, in the S3 event message format (the same
 * shape MinIO sends, so existing receivers work).
 *
 * Webhook targets are added by an administrator (console or
 * `php bin/s3store.php notify:target-add`), which prints an ARN. A bucket's
 * notification configuration (PutBucketNotificationConfiguration, the console, or
 * `mc event add`) points QueueConfigurations at that ARN.
 *
 * Events are queued in the same transaction as the change and posted by
 * `php bin/s3store.php notify` from cron (every minute), and optionally right after
 * the request. Each POST carries `Authorization: Bearer <token>` and an
 * `X-S3S-Signature: sha256=<hmac of the body>` when the target has a token.
 *
 * A failed POST is retried after 30 s, then twice as long each time up to an hour,
 * MAX_ATTEMPTS times in all (about 13 hours), then dropped and logged. A target gets its
 * events in order: newer events wait while an older one is waiting for its retry.
 * Past notify_queue_max waiting events, new events are dropped (and logged).
 */
final class Notifier
{
    public const MAX_ATTEMPTS = 20;
    public const EVENTS = [
        's3:ObjectCreated:*', 's3:ObjectCreated:Put', 's3:ObjectCreated:Copy', 's3:ObjectCreated:CompleteMultipartUpload',
        's3:ObjectRemoved:*', 's3:ObjectRemoved:Delete', 's3:ObjectRemoved:DeleteMarkerCreated',
        's3:ObjectAccessed:*', 's3:ObjectAccessed:Get', 's3:ObjectAccessed:Head',
    ];
    private const ARN = '/^arn:(?:s3store|minio):sqs::([A-Za-z0-9]+):webhook$/';

    /** Request details added to events (set by the API for the current request). */
    public static array $context = [];

    // ------------------------------------------------------------- targets

    public static function arn(array $t): string
    {
        return 'arn:s3store:sqs::' . $t['id'] . ':webhook';
    }

    public static function addTarget(Store $store, string $endpoint, #[\SensitiveParameter] string $token = ''): array
    {
        if (!preg_match('#^https?://[^/\s]+(/\S*)?$#', $endpoint)) {
            throw new \InvalidArgumentException('Endpoint must be a URL such as https://hooks.example.com/s3');
        }
        if (strlen($endpoint) > 512) {
            throw new \InvalidArgumentException('Endpoint URLs can be at most 512 characters long.');
        }
        $t = ['id' => bin2hex(random_bytes(8)), 'endpoint' => $endpoint, 'auth_token' => Crypto::sealSecret($token), 'created_at' => time()];
        $store->db->run('INSERT INTO event_targets (id, endpoint, auth_token, created_at) VALUES (?, ?, ?, ?)', array_values($t));
        return $t;
    }

    public static function target(Store $store, string $id): ?array
    {
        return $store->db->one('SELECT * FROM event_targets WHERE id = ?', [$id]);
    }

    // --------------------------------------------------------- configuration

    /** @return array{rules: array<int, array<string, mixed>>} */
    public static function parse(\DOMElement $root, Store $store): array
    {
        foreach (['TopicConfiguration', 'CloudFunctionConfiguration', 'LambdaFunctionConfiguration', 'EventBridgeConfiguration'] as $t) {
            if (Xml::children($root, $t)) {
                throw new S3Error('NotImplemented', "$t is not supported: use a QueueConfiguration with a webhook target ARN.");
            }
        }
        $rules = [];
        foreach (Xml::children($root, 'QueueConfiguration') as $el) {
            $arn = trim((string) Xml::text($el, 'Queue'));
            if (!preg_match(self::ARN, $arn, $m) || !self::target($store, $m[1])) {
                throw new S3Error('InvalidArgument', 'Queue must be the ARN of a webhook target added with '
                    . 'php bin/s3store.php notify:target-add (arn:s3store:sqs::ID:webhook).');
            }
            $events = [];
            foreach (Xml::children($el, 'Event') as $e) {
                $name = trim($e->textContent);
                if (!in_array($name, self::EVENTS, true)) {
                    throw new S3Error('InvalidArgument', "Unsupported event type $name");
                }
                $events[] = $name;
            }
            if (!$events) {
                throw new S3Error('MalformedXML', 'A QueueConfiguration needs at least one Event.');
            }
            $prefix = '';
            $suffix = '';
            foreach (Xml::children($el, 'Filter') as $f) {
                foreach (Xml::children($f, 'S3Key') as $k) {
                    foreach (Xml::children($k, 'FilterRule') as $fr) {
                        $n = strtolower(trim((string) Xml::text($fr, 'Name')));
                        $v = (string) Xml::text($fr, 'Value');
                        if ($n === 'prefix') {
                            $prefix = $v;
                        } elseif ($n === 'suffix') {
                            $suffix = $v;
                        } else {
                            throw new S3Error('InvalidArgument', 'Filter rule names must be prefix or suffix.');
                        }
                    }
                }
            }
            $rules[] = ['id' => trim((string) Xml::text($el, 'Id')) ?: 'event-' . bin2hex(random_bytes(4)),
                'target' => $m[1], 'events' => $events, 'prefix' => $prefix, 'suffix' => $suffix];
        }
        return ['rules' => $rules];
    }

    public static function toXml(array $cfg): string
    {
        $out = '';
        foreach ($cfg['rules'] ?? [] as $r) {
            $ev = '';
            foreach ($r['events'] as $e) {
                $ev .= Xml::el('Event', $e);
            }
            $filter = '';
            foreach (['prefix', 'suffix'] as $n) {
                if (($r[$n] ?? '') !== '') {
                    $filter .= '<FilterRule>' . Xml::el('Name', $n) . Xml::el('Value', $r[$n]) . '</FilterRule>';
                }
            }
            $out .= '<QueueConfiguration>' . Xml::el('Id', $r['id']) . Xml::el('Queue', 'arn:s3store:sqs::' . $r['target'] . ':webhook')
                . $ev . ($filter !== '' ? '<Filter><S3Key>' . $filter . '</S3Key></Filter>' : '') . '</QueueConfiguration>';
        }
        return Xml::doc('NotificationConfiguration', $out);
    }

    private static function matches(string $pattern, string $event): bool
    {
        return $pattern === $event || (str_ends_with($pattern, ':*') && str_starts_with($event, substr($pattern, 0, -1)));
    }

    // -------------------------------------------------------------- queueing

    /** Queues an event for every matching rule. Cheap when the bucket has no notifications. */
    public static function enqueue(Store $store, array $bucket, string $event, string $key, array $info): void
    {
        $cfg = json_decode((string) ($bucket['notification'] ?? ''), true);
        if (!is_array($cfg) || empty($cfg['rules'])) {
            return;
        }
        $now = microtime(true);
        $full = null;
        foreach ($cfg['rules'] as $r) {
            if (!str_starts_with($key, (string) $r['prefix']) || !str_ends_with($key, (string) $r['suffix'])) {
                continue;
            }
            $hit = false;
            foreach ($r['events'] as $p) {
                $hit = $hit || self::matches($p, $event);
            }
            if (!$hit) {
                continue;
            }
            $full ??= self::queueFull($store);
            if ($full) {
                static $logged = false; // once per request: a full queue means many drops
                if (!$logged) {
                    $logged = true;
                    error_log('[s3store] event queue full (notify_queue_max = ' . $store->notifyQueueMax . '): dropping new events, first '
                        . $event . ' on ' . $bucket['name'] . '/' . $key . '. Is a webhook receiver down?');
                }
                continue;
            }
            $object = ['key' => rawurlencode($key), 'sequencer' => strtoupper(dechex((int) ($now * 1e6)))];
            if (isset($info['size'])) {
                $object['size'] = (int) $info['size'];
            }
            if (isset($info['etag'])) {
                $object['eTag'] = $info['etag'];
            }
            if (($info['version_id'] ?? 'null') !== 'null') {
                $object['versionId'] = $info['version_id'];
            }
            $record = [
                'eventVersion' => '2.0', 'eventSource' => 's3store:s3', 'awsRegion' => self::$context['region'] ?? '',
                'eventTime' => gmdate('Y-m-d\TH:i:s', (int) $now) . sprintf('.%03dZ', (int) (fmod($now, 1) * 1000)),
                'eventName' => substr($event, 3),
                'userIdentity' => ['principalId' => self::$context['access_key'] ?? ''],
                'requestParameters' => ['sourceIPAddress' => self::$context['ip'] ?? ''],
                'responseElements' => ['x-amz-request-id' => self::$context['request_id'] ?? ''],
                's3' => [
                    's3SchemaVersion' => '1.0', 'configurationId' => $r['id'],
                    'bucket' => ['name' => $bucket['name'], 'arn' => 'arn:aws:s3:::' . $bucket['name']],
                    'object' => $object,
                ],
            ];
            $payload = json_encode(['EventName' => $event, 'Key' => $bucket['name'] . '/' . $key, 'Records' => [$record]], JSON_UNESCAPED_SLASHES);
            $store->db->run(
                'INSERT INTO event_queue (target, payload, attempts, next_at, last_error, created_at) VALUES (?, ?, 0, 0, ?, ?)',
                [$r['target'], $payload, '', time()]
            );
        }
    }

    /**
     * True when notify_queue_max events are waiting. The span of ids is a cheap upper
     * bound (MIN and MAX come from the primary key); only when it reaches the limit are
     * the rows counted.
     */
    private static function queueFull(Store $store): bool
    {
        $max = $store->notifyQueueMax;
        if ($max <= 0) {
            return false;
        }
        $span = $store->db->one('SELECT MIN(id) AS lo, MAX(id) AS hi FROM event_queue');
        if ($span === null || $span['lo'] === null || (int) $span['hi'] - (int) $span['lo'] + 1 < $max) {
            return false;
        }
        return (int) ($store->db->one('SELECT COUNT(*) AS n FROM event_queue')['n'] ?? 0) >= $max;
    }

    public static function pending(Store $store): bool
    {
        return (bool) $store->db->one('SELECT 1 FROM event_queue WHERE next_at <= ? LIMIT 1', [time()]);
    }

    // ---------------------------------------------------------------- sending

    /** @return array{sent:int, failed:int, skipped:bool} */
    public static function run(Store $store, int $budget = 50): array
    {
        $lock = fopen($store->dataDir() . '/notify.lock', 'c');
        if ($lock === false || !flock($lock, LOCK_EX | LOCK_NB)) {
            return ['sent' => 0, 'failed' => 0, 'skipped' => true];
        }
        $deadline = time() + $budget;
        $sent = 0;
        $failed = 0;
        try {
            // A target's events go out in order: while its oldest event waits for a retry,
            // the newer ones wait too (they are skipped like those of a target that fails now).
            $down = [];
            foreach ($store->db->all('SELECT q.target FROM event_queue q JOIN (SELECT target, MIN(id) AS id FROM event_queue GROUP BY target) m ON m.id = q.id'
                . ' WHERE q.next_at > ?', [time()]) as $w) {
                $down[$w['target']] = true;
            }
            $lastId = 0;
            while (time() < $deadline) {
                $items = $store->db->all('SELECT * FROM event_queue WHERE next_at <= ? AND id > ? ORDER BY id LIMIT 100', [time(), $lastId]);
                if (!$items) {
                    break;
                }
                foreach ($items as $it) {
                    $lastId = (int) $it['id'];
                    if (time() >= $deadline) {
                        break 2;
                    }
                    if (isset($down[$it['target']])) {
                        continue; // keep events in order per target
                    }
                    $t = self::target($store, $it['target']);
                    $err = $t ? self::post($t, $it['payload'], max(1, $deadline - time())) : 'target no longer exists';
                    if ($err === null) {
                        $store->db->run('DELETE FROM event_queue WHERE id = ?', [$it['id']]);
                        $sent++;
                        continue;
                    }
                    $failed++;
                    $attempts = (int) $it['attempts'] + 1;
                    if (!$t || $attempts >= self::MAX_ATTEMPTS) {
                        error_log('[s3store] event to ' . $it['target'] . ' abandoned: ' . $err);
                        $store->db->run('DELETE FROM event_queue WHERE id = ?', [$it['id']]);
                        continue;
                    }
                    $store->db->run('UPDATE event_queue SET attempts = ?, next_at = ?, last_error = ? WHERE id = ?',
                        [$attempts, time() + min(3600, 15 * 2 ** min($attempts, 8)), substr($err, 0, 250), $it['id']]);
                    $down[$it['target']] = true;
                }
            }
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
        return ['sent' => $sent, 'failed' => $failed, 'skipped' => false];
    }

    /**
     * @param int $timeout seconds left in the run: a slow receiver must not hold the PHP
     *                     process past its budget (on shared hosting there are few)
     * @return string|null error, or null on a 2xx response
     */
    private static function post(array $t, string $body, int $timeout = 20): ?string
    {
        if (!function_exists('curl_init')) {
            return 'the PHP curl extension is missing';
        }
        $headers = ['Content-Type: application/json', 'Expect:', 'User-Agent: s3store/' . S3S_VERSION];
        $token = Crypto::openSecret($t['auth_token']);
        if ($token !== '') {
            $headers[] = 'Authorization: Bearer ' . $token;
            $headers[] = 'X-S3S-Signature: sha256=' . hash_hmac('sha256', $body, $token);
        }
        $ch = curl_init($t['endpoint']);
        curl_setopt_array($ch, [
            CURLOPT_POST => true, CURLOPT_POSTFIELDS => $body, CURLOPT_HTTPHEADER => $headers,
            CURLOPT_RETURNTRANSFER => true, CURLOPT_CONNECTTIMEOUT => min(5, $timeout), CURLOPT_TIMEOUT => min(20, $timeout),
            CURLOPT_FOLLOWLOCATION => false, CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
        ]);
        $ok = curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $err = curl_error($ch);
        curl_close($ch);
        if ($ok === false) {
            return 'connection failed: ' . $err;
        }
        return $status >= 200 && $status < 300 ? null : 'HTTP ' . $status;
    }
}
