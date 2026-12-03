<?php
declare(strict_types=1);

/*
 * Runs inside a test container for tests/review_test.php, as www-data:
 *   php /app/tests/docker/review_helper.php COMMAND [ARGS]
 *
 *   corrupt-key BUCKET KEY   re-wrap the object's data key with a random key (old value kept in /tmp)
 *   restore-key BUCKET KEY   put the data key saved by corrupt-key back
 *   rotate-full-disk         run key:rotate-master with a file-size limit of 0, as on a full disk
 *   sql "SELECT ..." [ARGS]  run a query and print the rows as JSON
 *   sql-run "UPDATE ..." [ARGS]  run a statement and print the number of rows changed
 *   drop-blob BUCKET KEY     delete the stored file of an object (its row stays), as if the disk lost it
 *   drop-part UPLOAD PART    delete the stored file of an uploaded part
 *   slow-part UPLOAD PART SECONDS [BYTES]
 *                            replace a part's file with a named pipe that gets the part's bytes (or
 *                            only the first BYTES of them) SECONDS from now, so completing the upload
 *                            takes that long (and fails, when cut short)
 *   scrub-race BUCKET KEY    run a fresh scrub pass that deletes the object after 100 files, as a
 *                            client would while the scan runs; print the report as JSON
 *   scrub-slow               run a fresh scrub pass with a 1-second limit that is slowed down so it
 *                            stops early; print the report as JSON
 *   metrics-cache AGE BUCKETS  write a metrics cache AGE seconds old (by this container's clock)
 *                            that reports BUCKETS buckets
 */

require '/app/src/bootstrap.php';

use S3Store\Crypto;
use S3Store\Scrub;
use S3Store\Store;

$store = new Store(s3s_config()['data_dir'], s3s_config());
Crypto::$keyFile = s3s_config()['master_key_file'];
[$cmd, $a, $b] = array_slice($argv, 1) + [null, null, null];
$save = '/tmp/rv-oldkey-' . sha1($a . '/' . $b);

switch ($cmd) {
    case 'corrupt-key':
        $row = $store->db->one('SELECT data_key FROM objects WHERE bucket = ? AND object_key = ?', [$a, $b]);
        if (!$row || $row['data_key'] === '') {
            exit("no encrypted object $a/$b\n");
        }
        file_put_contents($save, $row['data_key']);
        $store->db->run('UPDATE objects SET data_key = ? WHERE bucket = ? AND object_key = ?', [Crypto::wrap(random_bytes(32), random_bytes(32)), $a, $b]);
        echo "corrupted\n";
        break;
    case 'restore-key':
        $store->db->run('UPDATE objects SET data_key = ? WHERE bucket = ? AND object_key = ?', [(string) file_get_contents($save), $a, $b]);
        @unlink($save);
        echo "restored\n";
        break;
    case 'rotate-full-disk':
        $out = [];
        exec("sh -c 'trap \"\" XFSZ; ulimit -f 0; exec php /app/bin/s3store.php key:rotate-master' 2>&1", $out, $rc);
        echo implode("\n", $out), "\nexit=$rc\n";
        break;
    case 'sql':
        echo json_encode($store->db->all($a, array_slice($argv, 3)), JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE), "\n";
        break;
    case 'sql-run':
        echo $store->db->run($a, array_slice($argv, 3)), "\n";
        break;
    case 'drop-blob':
        $row = $store->db->one('SELECT blob_id FROM objects WHERE bucket = ? AND object_key = ?', [$a, $b]);
        echo $row && @unlink($store->blobPath($row['blob_id'])) ? "dropped\n" : "no such object\n";
        break;
    case 'drop-part':
        $row = $store->db->one('SELECT blob_id FROM parts WHERE upload_id = ? AND part_number = ?', [$a, (int) $b]);
        echo $row && @unlink($store->blobPath($row['blob_id'])) ? "dropped\n" : "no such part\n";
        break;
    case 'slow-part':
        [$secs, $bytes] = array_slice($argv, 4) + [3, null];
        $row = $store->db->one('SELECT blob_id FROM parts WHERE upload_id = ? AND part_number = ?', [$a, (int) $b]);
        if (!$row) {
            exit("no such part\n");
        }
        $path = $store->blobPath($row['blob_id']);
        $saved = '/tmp/rv-part-' . $row['blob_id'];
        if (!rename($path, $saved) || !posix_mkfifo($path, 0600)) {
            exit("could not make the pipe\n");
        }
        $feed = $bytes === null ? 'cat ' . escapeshellarg($saved) : 'head -c ' . (int) $bytes . ' ' . escapeshellarg($saved);
        // In the background, detached from this command's output so "docker compose exec" returns now.
        exec('timeout 120 sh -c ' . escapeshellarg('sleep ' . (int) $secs . "; $feed > " . escapeshellarg($path) . '; rm -f ' . escapeshellarg($saved))
            . ' < /dev/null > /dev/null 2>&1 &');
        echo "slowed\n";
        break;
    case 'scrub-race':
        $done = false;
        $r = Scrub::run($store, 0, static function () use (&$done, $store, $a, $b): void {
            if (!$done) {
                $done = true;
                $store->deleteObject($a, $b);
            }
        }, true);
        echo json_encode($r, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE), "\n";
        break;
    case 'scrub-slow':
        $r = Scrub::run($store, 1, static function (): void {
            sleep(2);
        }, true);
        echo json_encode($r, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE), "\n";
        break;
    case 'metrics-cache':
        file_put_contents(s3s_config()['data_dir'] . '/metrics-cache.json', json_encode(['at' => time() - (int) $a, 'per_bucket' => [],
            'buckets' => (int) $b, 'versions' => 0, 'version_bytes' => 0, 'repl_queue' => 0, 'repl_failed' => 0, 'notify_queue' => 0, 'uploads' => 0]));
        echo "written\n";
        break;
    default:
        exit("unknown command\n");
}
