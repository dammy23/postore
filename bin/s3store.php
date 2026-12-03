<?php
declare(strict_types=1);

/*
 * Command-line tool.
 *   php bin/s3store.php install                 create config.php, the database and the first admin key
 *   php bin/s3store.php key:create [options]    --name=NAME --admin --readonly --buckets=a,b
 *   php bin/s3store.php key:list
 *   php bin/s3store.php key:delete ACCESSKEY
 *   php bin/s3store.php key:disable ACCESSKEY | key:enable ACCESSKEY
 *   php bin/s3store.php gc [--days=7]            remove stale temp files and abandoned uploads, then run lifecycle rules
 *   php bin/s3store.php lifecycle                apply bucket lifecycle rules (run daily from cron)
 *   php bin/s3store.php replicate [--seconds=50] send queued replication (run every minute from cron)
 *   php bin/s3store.php replicate:target-add --endpoint=URL --bucket=NAME --access-key=AK --secret-key=SK [--region=R]
 *   php bin/s3store.php replicate:target-list | replicate:target-delete ID
 *   php bin/s3store.php replicate:rule-add BUCKET TARGET_ID [--prefix=P] [--delete-markers]
 *   php bin/s3store.php replicate:rule-delete BUCKET | replicate:status
 *   php bin/s3store.php key:policy ACCESSKEY FILE.json | key:policy ACCESSKEY --show | --clear
 *   php bin/s3store.php key:peer ACCESSKEY on|off
 *   php bin/s3store.php notify [--seconds=50]    send queued event notifications (run every minute from cron)
 *   php bin/s3store.php notify:target-add --endpoint=URL [--token=SECRET] | notify:target-list | notify:target-delete ID
 *   php bin/s3store.php notify:rule-add BUCKET TARGET_ID [--events=s3:ObjectCreated:*,...] [--prefix=P] [--suffix=S]
 *   php bin/s3store.php notify:rule-delete BUCKET | notify:status
 *   php bin/s3store.php scrub [--seconds=N] [--restart] [--backfill]   check stored files against their checksums (bitrot);
 *                      a run stopped by --seconds is continued by the next run (--restart begins a new pass)
 *   php bin/s3store.php batch:expire BUCKET [--prefix=P] [--older-than=DAYS] [--dry-run]
 *   php bin/s3store.php batch:replicate BUCKET [--prefix=P]   queue existing objects for replication
 *   php bin/s3store.php key:rotate-master [--drop-old [--force]]  new master key; re-wrap every data key and secret
 *                      (--rewrap: re-wrap with the current key only, e.g. for a second database sharing the key file;
 *                      --drop-old refuses while any data key cannot be opened, unless --force is given)
 *   php bin/s3store.php check                    report PHP settings that limit uploads
 */

if (PHP_SAPI !== 'cli') {
    exit("Run this from the command line.\n");
}
require __DIR__ . '/../src/bootstrap.php';

use S3Store\Audit;
use S3Store\Crypto;
use S3Store\Lifecycle;
use S3Store\Notifier;
use S3Store\Policy;
use S3Store\Replicator;
use S3Store\Scrub;
use S3Store\Store;

$cmd = $argv[1] ?? 'help';
$opts = [];
$args = [];
foreach (array_slice($argv, 2) as $a) {
    if (preg_match('/^--([a-z-]+)(?:=(.*))?$/', $a, $m)) {
        $opts[$m[1]] = $m[2] ?? true;
    } else {
        $args[] = $a;
    }
}

function out(string $s = ''): void
{
    fwrite(STDOUT, $s . "\n");
}

function fail(string $s): never
{
    $GLOBALS['s3sFailure'] = $s;
    fwrite(STDERR, $s . "\n");
    exit(1);
}

// Admin commands are written to the audit log (when 'audit_log' is set), next to the API
// requests. Cron jobs and read-only commands are not, so the log is not flooded.
const S3S_NOT_AUDITED = ['help', 'key:list', 'gc', 'lifecycle', 'replicate', 'replicate:target-list', 'replicate:status',
    'check', 'notify', 'notify:target-list', 'notify:status', 'scrub'];
if (!in_array($cmd, S3S_NOT_AUDITED, true)) {
    $started = microtime(true);
    register_shutdown_function(static function () use ($cmd, $opts, $args, $started): void {
        try {
            $config = s3s_config();
        } catch (\Throwable) {
            return; // no config.php (yet)
        }
        // Option values that may be credentials (--secret-key, --token, --endpoint, which
        // can carry a password) are replaced; the rest are recorded as given.
        $shown = ['prefix', 'seconds', 'days', 'days-ahead', 'older-than', 'name', 'buckets', 'bucket', 'region', 'events',
            'suffix', 'admin', 'readonly', 'delete-markers', 'drop-old', 'force', 'rewrap', 'dry-run', 'clear', 'show',
            'restart', 'backfill', 'verbose', 'existing', 'access-key'];
        $options = [];
        foreach ($opts as $k => $v) {
            $options[$k] = in_array($k, $shown, true) ? $v : 'REDACTED';
        }
        $fatal = error_get_last();
        $error = $GLOBALS['s3sFailure'] ?? ($fatal !== null && in_array($fatal['type'], [E_ERROR, E_PARSE, E_CORE_ERROR, E_COMPILE_ERROR], true) ? 'Fatal error' : '');
        Audit::log($config, [
            'time' => gmdate('Y-m-d\TH:i:s\Z'), 'source' => 'cli', 'api' => $cmd, 'args' => $args, 'options' => $options,
            'error' => substr((string) $error, 0, 300),
            'user' => function_exists('posix_geteuid') ? (string) (posix_getpwuid(posix_geteuid())['name'] ?? '') : '',
            'durationMs' => (int) round((microtime(true) - $started) * 1000),
        ]);
    });
}

function store(): Store
{
    return new Store(s3s_config()['data_dir'], s3s_config());
}

/**
 * Queues the current objects of $bucket under $prefix for the replication rules that match
 * them, a page at a time with each page in one transaction. SSE-C objects are skipped: the
 * server cannot read them without the client's key.
 * @return array{0:int,1:int} entries queued, SSE-C objects skipped
 */
function queueExisting(Store $store, string $bucket, array $rules, string $prefix = ''): array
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
                        && (empty($r['tags']) || \S3Store\Tags::match($r['tags'], \S3Store\Tags::decode($o['tags'])))) {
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

function printKey(array $k): void
{
    out('  Access key: ' . $k['access_key']);
    out('  Secret key: ' . $k['secret_key']);
}

switch ($cmd) {
    case 'install':
        $cfg = getenv('S3S_CONFIG') ?: S3S_ROOT . '/config.php';
        if (!is_file($cfg)) {
            if (!copy(S3S_ROOT . '/config.sample.php', $cfg)) {
                fail('Could not create config.php');
            }
            @chmod($cfg, 0600);
            out('Created config.php');
        } else {
            out('config.php already exists; keeping it.');
        }
        if (PHP_VERSION_ID < 80100) {
            fail('PHP 8.1 or newer is required; this is ' . PHP_VERSION);
        }
        $db = s3s_config()['db'];
        $driver = $db['driver'] ?? 'sqlite';
        $missing = array_filter(['pdo_' . $driver, 'hash', 'dom'], fn ($e) => !extension_loaded($e));
        $optional = array_filter(['openssl' => 'server-side encryption', 'curl' => 'replication'], fn ($what, $e) => !extension_loaded($e), ARRAY_FILTER_USE_BOTH);
        if ($missing) {
            fail('Missing PHP extensions: ' . implode(', ', $missing) . '. Enable them in cPanel > Select PHP Version.');
        }
        if ($driver === 'mysql' && (($db['password'] ?? '') === 'change-me' || ($db['name'] ?? '') === 'myacct_s3store')) {
            fail("Edit the 'db' section of $cfg with your MySQL database name, user and password, then run install again.\n"
                . "Create them in cPanel > MySQL Databases and give the user ALL PRIVILEGES on the database.");
        }
        try {
            $store = store();
        } catch (PDOException $e) {
            fail('Could not connect to the database: ' . $e->getMessage() . "\nCheck the 'db' section of $cfg.");
        }
        out('Database: ' . $driver . ' (tables ready)');
        foreach ($optional as $ext => $what) {
            out("Note: the PHP $ext extension is missing, so $what will not work until it is enabled.");
        }
        $mk = s3s_config()['master_key_file'];
        if (extension_loaded('openssl')) {
            if (str_starts_with(realpath(dirname($mk)) ?: $mk, realpath(s3s_config()['data_dir']) ?: "\0")) {
                out('Warning: master_key_file is inside data_dir, so a copy of the data includes its key.');
            }
            if (Crypto::createMasterKey($mk)) {
                out("Created the encryption master key at $mk.");
                out('Back it up somewhere other than your data backups: without it, encrypted objects cannot be read.');
            } else {
                out("Encryption master key: $mk (kept)");
            }
            if (($n = $store->sealAccessKeys()) > 0) {
                out("Sealed $n access-key secret(s) with the master key: a copy of the database alone no longer holds working keys.");
            }
        }
        $admins = $store->db->one('SELECT COUNT(*) AS n FROM access_keys WHERE is_admin = 1')['n'];
        if ((int) $admins === 0) {
            $k = $store->createKey('root', true, '*', false);
            out('Created the admin key. Store it somewhere safe; it is also your console login.');
            printKey($k);
        } else {
            out('An admin key already exists. Use key:create --admin to add another.');
        }
        out('Data directory: ' . s3s_config()['data_dir']);
        break;

    case 'key:create':
        $k = store()->createKey(
            is_string($opts['name'] ?? null) ? $opts['name'] : '',
            isset($opts['admin']),
            is_string($opts['buckets'] ?? null) ? $opts['buckets'] : '*',
            isset($opts['readonly'])
        );
        out('Created key:');
        printKey($k);
        break;

    case 'key:list':
        foreach (store()->db->all('SELECT * FROM access_keys ORDER BY created_at') as $k) {
            out(sprintf(
                '%-22s %-16s %-6s %-9s %-8s buckets=%s',
                $k['access_key'], $k['name'] ?: '-', $k['is_admin'] ? 'admin' : 'user',
                $k['readonly'] ? 'readonly' : 'readwrite', $k['enabled'] ? 'enabled' : 'DISABLED', $k['buckets']
            ));
        }
        break;

    case 'key:peer':
        // Marks a key as a replication peer: its writes carrying x-s3s-replica: 1 are
        // stored as replicas and not replicated again (needed for two-way replication).
        $ak = $args[0] ?? fail('Give the access key, then on or off.');
        $on = ($args[1] ?? 'on') !== 'off';
        out(store()->db->run('UPDATE access_keys SET replication_peer = ? WHERE access_key = ?', [$on ? 1 : 0, $ak]) ? 'Done.' : 'No such key (or no change).');
        break;

    case 'key:delete':
    case 'key:disable':
    case 'key:enable':
        $ak = $args[0] ?? fail('Give the access key.');
        $db = store()->db;
        $n = match ($cmd) {
            'key:delete' => $db->run('DELETE FROM access_keys WHERE access_key = ?', [$ak]),
            'key:disable' => $db->run('UPDATE access_keys SET enabled = 0 WHERE access_key = ?', [$ak]),
            'key:enable' => $db->run('UPDATE access_keys SET enabled = 1 WHERE access_key = ?', [$ak]),
        };
        out($n ? 'Done.' : 'No such key.');
        break;

    case 'gc':
        $days = (int) ($opts['days'] ?? 7);
        $store = store();
        $removed = 0;
        foreach (glob($store->dataDir() . '/tmp/*.part') ?: [] as $f) {
            if (filemtime($f) < time() - 86400) {
                @unlink($f);
                $removed++;
            }
        }
        $old = $store->db->all('SELECT id FROM uploads WHERE created_at < ?', [time() - $days * 86400]);
        foreach ($old as $u) {
            $store->abortUpload($u['id']);
        }
        out("Removed $removed stale temp files and " . count($old) . " multipart uploads older than $days days.");
        $st = Lifecycle::run($store, null, (int) s3s_config()['lifecycle_day']);
        out(sprintf('Lifecycle: %d expired, %d noncurrent versions removed, %d delete markers removed, %d uploads aborted, %d locked versions kept.',
            $st['expired'], $st['noncurrent'], $st['markers'], $st['uploads'], $st['locked']));
        break;

    case 'lifecycle':
        // --days-ahead=N runs the rules as if N days had passed (for testing rules).
        $ahead = (int) ($opts['days-ahead'] ?? 0);
        $st = Lifecycle::run(store(), time() + $ahead * 86400, (int) s3s_config()['lifecycle_day']);
        out(sprintf('Lifecycle: %d expired, %d noncurrent versions removed, %d delete markers removed, %d uploads aborted, %d locked versions kept.',
            $st['expired'], $st['noncurrent'], $st['markers'], $st['uploads'], $st['locked']));
        break;

    case 'replicate':
        $st = Replicator::run(store(), max(5, (int) ($opts['seconds'] ?? 50)));
        if ($st['skipped']) {
            out('Another replication run is in progress.');
        } elseif ($st['sent'] || $st['failed'] || isset($opts['verbose'])) {
            out("Replication: {$st['sent']} sent, {$st['failed']} failed (will retry).");
        }
        break;

    case 'replicate:target-add':
        foreach (['endpoint', 'bucket', 'access-key', 'secret-key'] as $o) {
            if (!is_string($opts[$o] ?? null) || $opts[$o] === '') {
                fail("Missing --$o=...");
            }
        }
        try {
            $t = Replicator::addTarget(store(), $opts['endpoint'], $opts['bucket'], $opts['access-key'], $opts['secret-key'], is_string($opts['region'] ?? null) ? $opts['region'] : 'us-east-1');
        } catch (InvalidArgumentException $e) {
            fail($e->getMessage());
        }
        out('Added replication target ' . $t['id'] . '.');
        out('  ARN: ' . Replicator::arn($t));
        out('Turn it on for a bucket with: php bin/s3store.php replicate:rule-add BUCKET ' . $t['id']);
        break;

    case 'replicate:target-list':
        foreach (store()->db->all('SELECT * FROM replication_targets ORDER BY created_at') as $t) {
            out(sprintf('%-16s %s/%s  key=%s  %s', $t['id'], $t['endpoint'], $t['bucket'], $t['access_key'], Replicator::arn($t)));
        }
        break;

    case 'replicate:target-delete':
        $id = $args[0] ?? fail('Give the target id.');
        out(store()->db->run('DELETE FROM replication_targets WHERE id = ?', [$id]) ? 'Done. Remove any bucket rules that point at it.' : 'No such target.');
        break;

    case 'replicate:rule-add':
        [$bucket, $tid] = [$args[0] ?? fail('Give the bucket name.'), $args[1] ?? fail('Give the target id.')];
        $store = store();
        $b = $store->bucket($bucket) ?? fail("No bucket $bucket.");
        Replicator::target($store, $tid) ?? fail("No target $tid.");
        if ($b['versioning'] !== 'Enabled') {
            fail('Turn on versioning for the bucket first (console Settings, or mc version enable).');
        }
        $cfg = json_decode((string) ($b['replication'] ?? ''), true) ?: ['rules' => []];
        $rule = ['id' => 'rule-' . bin2hex(random_bytes(4)), 'status' => 'Enabled', 'priority' => count($cfg['rules']) + 1,
            'prefix' => is_string($opts['prefix'] ?? null) ? $opts['prefix'] : '', 'target' => $tid, 'delete_marker' => isset($opts['delete-markers'])];
        $cfg['rules'][] = $rule;
        $store->setBucketSetting($bucket, 'replication', (string) json_encode($cfg));
        out("Replication on for $bucket. New uploads are queued; add a cron job running: php " . __FILE__ . ' replicate');
        if (isset($opts['existing'])) {
            [$n, $skipped] = queueExisting($store, $bucket, [$rule], $rule['prefix']);
            out("Queued $n existing objects." . ($skipped ? " Skipped $skipped stored with SSE-C (customer-provided keys), which the server cannot read." : ''));
        }
        break;

    case 'replicate:rule-delete':
        $bucket = $args[0] ?? fail('Give the bucket name.');
        store()->setBucketSetting($bucket, 'replication', null);
        out('Replication off for ' . $bucket . '. Already queued changes are still sent.');
        break;

    case 'replicate:status':
        $db = store()->db;
        $row = $db->one('SELECT COUNT(*) AS n, COALESCE(MAX(attempts),0) AS a FROM repl_queue');
        out('Queued: ' . $row['n']);
        foreach ($db->all('SELECT * FROM repl_queue WHERE attempts > 0 ORDER BY id LIMIT 20') as $q) {
            out(sprintf('  %s/%s  attempts=%d  next=%s  %s', $q['bucket'], $q['object_key'], $q['attempts'], gmdate('H:i:s', (int) $q['next_at']), $q['last_error']));
        }
        break;

    case 'check':
        $toBytes = function (string $v): int {
            $v = trim($v);
            $n = (int) $v;
            return match (strtolower(substr($v, -1))) {
                'g' => $n * 1024 ** 3, 'm' => $n * 1024 ** 2, 'k' => $n * 1024, default => $n,
            };
        };
        out('PHP ' . PHP_VERSION . ' (' . PHP_SAPI . ')');
        foreach (['pdo_' . ($cfg0 = s3s_config())['db']['driver'], 'hash', 'dom', 'openssl', 'curl'] as $e) {
            out(sprintf('  %-12s %s', $e, extension_loaded($e) ? 'ok' : 'MISSING'));
        }
        $mk = $cfg0['master_key_file'];
        out('  master key   ' . $mk . (is_file($mk) ? ' (present)' : ' (missing: run install before turning on encryption)'));
        out('  crc32c      ' . (in_array('crc32c', hash_algos(), true) ? 'ok' : 'not available (CRC32C checksums are not verified)'));
        out('  memory_limit ' . ini_get('memory_limit') . ' (uploads stream to disk, so this can stay small)');
        $cfg = s3s_config();
        out('  data_dir     ' . $cfg['data_dir'] . (is_writable($cfg['data_dir']) ? ' (writable)' : ' (NOT WRITABLE)'));
        $free = @disk_free_space($cfg['data_dir']);
        if ($free !== false) {
            out('  disk free    ' . round($free / 1024 ** 3, 1) . ' GiB');
        }
        out('  Note: web requests may use different limits from the CLI. The console Server page shows those.');
        break;

    case 'key:policy':
        $ak = $args[0] ?? fail('Give the access key, then a policy JSON file, --show or --clear.');
        $store = store();
        $k = $store->db->one('SELECT * FROM access_keys WHERE access_key = ?', [$ak]) ?? fail("No key $ak.");
        if (isset($opts['show'])) {
            out(trim((string) $k['policy']) !== '' ? $k['policy'] : '(no policy: the key uses its bucket list and read-only flag)');
            break;
        }
        if (isset($opts['clear'])) {
            $store->db->run('UPDATE access_keys SET policy = ? WHERE access_key = ?', ['', $ak]);
            out('Policy removed.');
            break;
        }
        if ((int) $k['is_admin'] === 1) {
            fail('Admin keys have full access and take no policy. To limit an app, create a key that is not an admin key (key:create) and give it the policy.');
        }
        $file = $args[1] ?? fail('Give a policy JSON file.');
        $json = @file_get_contents($file);
        if ($json === false) {
            fail("Cannot read $file");
        }
        try {
            $norm = Policy::normalise($json);
        } catch (\InvalidArgumentException $e) {
            fail('Invalid policy: ' . $e->getMessage());
        }
        $store->db->run('UPDATE access_keys SET policy = ? WHERE access_key = ?', [$norm, $ak]);
        out('Policy set.');
        break;
    case 'notify':
        $r = Notifier::run(store(), (int) ($opts['seconds'] ?? 50));
        out($r['skipped'] ? 'Another notify run is in progress.' : "Sent {$r['sent']}, failed {$r['failed']}.");
        break;
    case 'notify:target-add':
        $ep = is_string($opts['endpoint'] ?? null) ? $opts['endpoint'] : fail('Give --endpoint=URL.');
        try {
            $t = Notifier::addTarget(store(), $ep, is_string($opts['token'] ?? null) ? $opts['token'] : '');
        } catch (\InvalidArgumentException $e) {
            fail($e->getMessage());
        }
        out('Webhook target added. ID: ' . $t['id']);
        out('ARN for notification configurations: ' . Notifier::arn($t));
        break;
    case 'notify:target-list':
        foreach (store()->db->all('SELECT * FROM event_targets ORDER BY created_at') as $t) {
            out($t['id'] . '  ' . $t['endpoint'] . '  ' . Notifier::arn($t) . ($t['auth_token'] !== '' ? '  (token set)' : ''));
        }
        break;
    case 'notify:target-delete':
        $id = $args[0] ?? fail('Give the target id.');
        $store = store();
        $store->db->run('DELETE FROM event_targets WHERE id = ?', [$id]);
        $store->db->run('DELETE FROM event_queue WHERE target = ?', [$id]);
        out('Deleted. Bucket rules that pointed at it no longer send anything.');
        break;
    case 'notify:rule-add':
        [$bucket, $tid] = [$args[0] ?? fail('Give the bucket name.'), $args[1] ?? fail('Give the target id.')];
        $store = store();
        $b = $store->bucket($bucket) ?? fail("No bucket $bucket.");
        Notifier::target($store, $tid) ?? fail("No target $tid.");
        $events = array_values(array_filter(array_map('trim', explode(',', is_string($opts['events'] ?? null) ? $opts['events'] : 's3:ObjectCreated:*,s3:ObjectRemoved:*'))));
        foreach ($events as $e) {
            in_array($e, Notifier::EVENTS, true) || fail("Unknown event $e. Known: " . implode(', ', Notifier::EVENTS));
        }
        $cfg = json_decode((string) ($b['notification'] ?? ''), true) ?: ['rules' => []];
        $cfg['rules'][] = ['id' => 'event-' . bin2hex(random_bytes(4)), 'target' => $tid, 'events' => $events,
            'prefix' => is_string($opts['prefix'] ?? null) ? $opts['prefix'] : '', 'suffix' => is_string($opts['suffix'] ?? null) ? $opts['suffix'] : ''];
        $store->setBucketSetting($bucket, 'notification', (string) json_encode($cfg));
        out("Events for $bucket now go to target $tid. Add a cron job running: php " . __FILE__ . ' notify');
        break;
    case 'notify:rule-delete':
        $bucket = $args[0] ?? fail('Give the bucket name.');
        store()->setBucketSetting($bucket, 'notification', null);
        out("Notifications off for $bucket.");
        break;
    case 'notify:status':
        $store = store();
        $n = (int) ($store->db->one('SELECT COUNT(*) AS n FROM event_queue')['n'] ?? 0);
        out("$n event(s) queued.");
        foreach ($store->db->all("SELECT target, attempts, last_error FROM event_queue WHERE last_error <> '' ORDER BY id LIMIT 10") as $e) {
            out('  ' . $e['target'] . '  attempts ' . $e['attempts'] . '  ' . $e['last_error']);
        }
        break;
    case 'scrub':
        $store = store();
        if (isset($opts['backfill'])) {
            out('Added checksums to ' . Scrub::backfill($store) . ' file(s) stored before checksums existed.');
        }
        $r = Scrub::run($store, (int) ($opts['seconds'] ?? 0), null, isset($opts['restart']));
        out(sprintf('Checked %d file(s), %.1f MB%s. Corrupt: %d. Missing: %d. Without checksum: %d. Changed during the scan: %d.',
            $r['checked'], $r['bytes'] / 1048576,
            $r['pass_started_at'] < $r['started_at'] ? ' in this pass (begun ' . date('Y-m-d H:i', $r['pass_started_at']) . ')' : '',
            count($r['corrupt']), count($r['missing']), $r['skipped'], $r['changed']));
        if (!$r['complete']) {
            out('Stopped at the time limit. The next scrub run carries on from here (--restart begins a new pass).');
        }
        foreach (array_merge(array_map(fn ($x) => ['CORRUPT'] + $x, $r['corrupt']), array_map(fn ($x) => ['MISSING'] + $x, $r['missing'])) as $x) {
            out("  {$x[0]}  {$x['bucket']}/{$x['key']}  version {$x['version_id']}");
        }
        if ($r['corrupt'] || $r['missing']) {
            out('Restore these from a replica or backup (upload them again).');
            exit(2);
        }
        break;
    case 'batch:expire':
        $bucket = $args[0] ?? fail('Give the bucket name.');
        $store = store();
        $store->bucket($bucket) ?? fail("No bucket $bucket.");
        $prefix = is_string($opts['prefix'] ?? null) ? $opts['prefix'] : '';
        $cutoff = isset($opts['older-than']) ? time() - (int) $opts['older-than'] * 86400 : PHP_INT_MAX;
        $dry = isset($opts['dry-run']);
        $n = 0;
        $bytes = 0;
        $after = '';
        do {
            $rows = $store->db->all('SELECT object_key, size, modified_at FROM objects WHERE bucket = ? AND object_key >= ? AND object_key > ? AND object_key < ? ORDER BY object_key LIMIT 500',
                [$bucket, $prefix, $after, $prefix . "\xFF"]);
            foreach ($rows as $o) {
                $after = $o['object_key'];
                if ((int) $o['modified_at'] > $cutoff) {
                    continue;
                }
                if ($dry) {
                    out('  would delete ' . $o['object_key']);
                } else {
                    $store->deleteObject($bucket, $o['object_key']);
                }
                $n++;
                $bytes += (int) $o['size'];
            }
        } while (count($rows) === 500);
        out(($dry ? 'Would delete ' : 'Deleted ') . "$n object(s), " . round($bytes / 1048576, 1) . ' MB.'
            . ($dry ? '' : ' In a versioning bucket these became delete markers; lifecycle rules remove old versions.'));
        break;
    case 'batch:replicate':
        $bucket = $args[0] ?? fail('Give the bucket name.');
        $store = store();
        $b = $store->bucket($bucket) ?? fail("No bucket $bucket.");
        $rules = $store->replicationRules($b) ?: fail("$bucket has no enabled replication rules.");
        $prefix = is_string($opts['prefix'] ?? null) ? $opts['prefix'] : '';
        [$n, $skipped] = queueExisting($store, $bucket, $rules, $prefix);
        out("Queued $n object(s). They are sent by: php " . __FILE__ . ' replicate');
        if ($skipped > 0) {
            out("Skipped $skipped object(s) stored with SSE-C (customer-provided keys): the server cannot read them to copy them.");
        }
        break;
    case 'key:rotate-master':
        $cfg = s3s_config();
        $file = $cfg['master_key_file'];
        Crypto::$keyFile = $file;
        $old = Crypto::masterKeys();
        $stamp = date('Ymd-His');
        if (!isset($opts['drop-old']) && !isset($opts['rewrap'])) {
            // Written (and verified) before the database is touched, so a failure changes nothing.
            try {
                Crypto::writeKeyFile($file, array_merge([random_bytes(32)], $old), "$file.bak-$stamp");
            } catch (\RuntimeException $e) {
                fail('The key file was not changed: ' . $e->getMessage());
            }
            out("New master key added to $file (old keys kept below it). The previous file was copied to $file.bak-$stamp.");
        }
        $store = store();
        $current = Crypto::masterKey();
        // SSE-C data keys are wrapped with the customer's key, which the server never has.
        $ssecUploads = [];
        foreach ($store->db->all('SELECT id, extra FROM uploads') as $u) {
            if ((json_decode((string) ($u['extra'] ?? ''), true)['ssec_md5'] ?? '') !== '') {
                $ssecUploads[$u['id']] = true;
            }
        }
        $done = $kept = $ssec = 0;
        $bad = [];
        $tables = ['objects' => ['bucket', 'object_key'], 'object_versions' => ['bucket', 'object_key', 'version_id'], 'parts' => ['upload_id', 'part_number']];
        foreach ($tables as $table => $pk) {
            $cols = implode(', ', $pk) . ', data_key' . ($table === 'parts' ? '' : ', ssec_md5');
            foreach ($store->db->pages($table, $pk, $cols, "data_key <> ''") as $rows) {
                // One transaction per page; the closure may run twice after a deadlock, so it only returns counts.
                $r = $store->db->tx(function () use ($store, $table, $pk, $rows, $current, $ssecUploads) {
                    $r = ['done' => 0, 'kept' => 0, 'ssec' => 0, 'bad' => []];
                    foreach ($rows as $row) {
                        if ($table === 'parts' ? isset($ssecUploads[$row['upload_id']]) : ($row['ssec_md5'] ?? '') !== '') {
                            $r['ssec']++;
                            continue;
                        }
                        try {
                            Crypto::unwrap($row['data_key'], $current);
                            $r['kept']++; // already wrapped with the current key
                            continue;
                        } catch (\RuntimeException) {
                        }
                        try {
                            $dk = Crypto::unwrap($row['data_key'], null);
                        } catch (\RuntimeException) {
                            $r['bad'][] = $table . ' ' . implode(' / ', array_map(fn ($c) => (string) $row[$c], $pk));
                            continue;
                        }
                        $where = implode(' AND ', array_map(fn ($c) => "$c = ?", $pk));
                        $store->db->run("UPDATE $table SET data_key = ? WHERE $where AND data_key = ?",
                            array_merge([Crypto::wrap($dk, $current)], array_map(fn ($c) => $row[$c], $pk), [$row['data_key']]));
                        $r['done']++;
                    }
                    return $r;
                });
                $done += $r['done'];
                $kept += $r['kept'];
                $ssec += $r['ssec'];
                array_push($bad, ...$r['bad']);
            }
        }
        $secrets = 0;
        foreach ([['replication_targets', 'id', 'secret_key'], ['event_targets', 'id', 'auth_token'], ['access_keys', 'access_key', 'secret_key']] as [$table, $id, $col]) {
            foreach ($store->db->all("SELECT $id, $col FROM $table") as $row) {
                if (str_starts_with((string) $row[$col], 'enc1:')) {
                    try {
                        $plain = Crypto::openSecret($row[$col]);
                    } catch (\RuntimeException) {
                        $bad[] = "$table {$row[$id]} ($col)";
                        continue;
                    }
                    $store->db->run("UPDATE $table SET $col = ? WHERE $id = ?", [Crypto::sealSecret($plain), $row[$id]]);
                    $secrets++;
                }
            }
        }
        $secrets += $store->sealAccessKeys(); // any still stored in plain text
        out("Re-wrapped $done data key(s) ($kept already used the current key) and $secrets secret(s). Skipped $ssec SSE-C key(s).");
        if ($bad) {
            out(count($bad) . ' key(s) cannot be opened with any key in ' . $file . ':');
            foreach (array_slice($bad, 0, 20) as $b) {
                out("  $b");
            }
            out('These were not wrapped with any key in this file (a database restored from elsewhere, or a key line removed by hand).');
        }
        if (isset($opts['drop-old'])) {
            if ($bad && !isset($opts['force'])) {
                fail('Old keys were NOT removed, because the keys above cannot be opened. Find the key file they need, or run with --force to remove the old keys anyway.');
            }
            if (count($old) < 2) {
                out("$file holds only one key; nothing to remove.");
                break;
            }
            try {
                Crypto::writeKeyFile($file, [$current], "$file.old-$stamp");
            } catch (\RuntimeException $e) {
                fail('The key file was not changed: ' . $e->getMessage());
            }
            out("Old keys removed from $file. A copy with them is in $file.old-$stamp: move it offline, or delete it once your backups no longer need it.");
        } elseif (!isset($opts['rewrap'])) {
            out('Old keys still work. When you are happy, run again with --drop-old to remove them.');
        }
        break;
    default:
        out('Usage: php bin/s3store.php install | key:create | key:list | key:delete | key:disable | key:enable | gc | lifecycle'
            . ' | replicate | replicate:target-add | replicate:target-list | replicate:target-delete | replicate:rule-add'
            . ' | replicate:rule-delete | replicate:status | key:policy | key:peer | notify | notify:target-add | notify:target-list'
            . ' | notify:target-delete | notify:rule-add | notify:rule-delete | notify:status | scrub | batch:expire | batch:replicate'
            . ' | key:rotate-master | check');
}
