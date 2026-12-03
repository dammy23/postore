<?php
declare(strict_types=1);

namespace S3Store;

/**
 * Bitrot detection. Every blob written since version 2.1 carries an xxh128 checksum
 * of the bytes on disk (content_hash). `php bin/s3store.php scrub` re-reads blobs and
 * compares; the report is saved to data_dir/scrub.json and shown on the console's
 * Server page and in metrics. With a single copy of the data there is nothing to heal
 * from: a corrupt object should be restored from a replica or backup (the report
 * lists the bucket, key and version).
 *
 * A run with a time limit (--seconds) saves where it stopped, and the next run carries
 * on from there until the pass over all data is complete. Objects that are overwritten
 * or deleted while the scan runs are counted as "changed", not as missing or corrupt.
 */
final class Scrub
{
    private const PAGE = 500;
    private const COLS = 'bucket, object_key, version_id, blob_id, content_hash, size';
    private const SOURCES = [
        'objects' => ['pk' => ['bucket', 'object_key'], 'where' => "blob_id <> ''"],
        'object_versions' => ['pk' => ['bucket', 'object_key', 'version_id'], 'where' => "is_delete_marker = 0 AND blob_id <> ''"],
    ];

    /**
     * @param int $budget seconds this run may take (0 = no limit)
     * @param bool $restart start a new pass instead of continuing an unfinished one
     * @return array{started_at:int, pass_started_at:int, finished_at:int, checked:int, skipped:int, changed:int, bytes:int, corrupt:array, missing:array, complete:bool, cursor?:array}
     */
    public static function run(Store $store, int $budget = 0, ?callable $progress = null, bool $restart = false): array
    {
        $started = time();
        $prev = $restart ? null : self::lastReport($store);
        $cursor = null;
        if ($prev && empty($prev['complete']) && isset($prev['cursor']['table'], self::SOURCES[$prev['cursor']['table']])) {
            $rep = $prev + ['changed' => 0, 'pass_started_at' => (int) ($prev['started_at'] ?? $started)];
            $cursor = $prev['cursor'];
        } else {
            $rep = ['pass_started_at' => $started, 'checked' => 0, 'skipped' => 0, 'changed' => 0, 'bytes' => 0, 'corrupt' => [], 'missing' => []];
        }
        unset($rep['cursor']);
        $rep['started_at'] = $started;
        $rep['complete'] = true;
        $seen = 0;
        $tables = array_keys(self::SOURCES);
        foreach (array_slice($tables, $cursor ? (int) array_search($cursor['table'], $tables, true) : 0) as $table) {
            $src = self::SOURCES[$table];
            $after = $cursor !== null && $cursor['table'] === $table ? self::decodeAfter($cursor['after'] ?? null, count($src['pk'])) : null;
            $cursor = null;
            do {
                [$cond, $params] = $after === null ? ['1 = 1', []] : Db::keysetAfter($src['pk'], $after);
                $rows = $store->db->all('SELECT ' . self::COLS . " FROM $table WHERE {$src['where']} AND $cond ORDER BY "
                    . implode(', ', $src['pk']) . ' LIMIT ' . self::PAGE, $params);
                foreach ($rows as $row) {
                    if ($budget > 0 && time() - $started >= $budget) {
                        $rep['complete'] = false;
                        // Base64, because keys are bytes and JSON would mangle any that are not UTF-8.
                        $rep['cursor'] = ['table' => $table, 'after' => $after === null ? null : array_map('base64_encode', array_map('strval', $after))];
                        break 3;
                    }
                    self::check($store, $table, $src['pk'], $row, $rep);
                    $after = array_map(static fn ($c) => $row[$c], $src['pk']);
                    if ($progress && ++$seen % 100 === 0) {
                        $progress($rep);
                    }
                }
            } while (count($rows) === self::PAGE);
        }
        $rep['finished_at'] = time();
        @file_put_contents($store->dataDir() . '/scrub.json', json_encode($rep, JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT | JSON_INVALID_UTF8_SUBSTITUTE), LOCK_EX);
        return $rep;
    }

    /** Checks one stored file and records the result in $rep. */
    private static function check(Store $store, string $table, array $pk, array $row, array &$rep): void
    {
        $where = ['bucket' => $row['bucket'], 'key' => $row['object_key'], 'version_id' => $row['version_id'], 'blob' => $row['blob_id']];
        $path = $store->blobPath($row['blob_id']);
        $want = (string) $row['content_hash'];
        $actual = is_file($path) ? HashFilter::ofFile($path) : null;
        if ($actual !== null && ($want === '' || $want === 'missing')) {
            $rep['skipped']++; // written before checksums existed: scrub --backfill adds them
            return;
        }
        if ($actual !== null && hash_equals($want, $actual)) {
            $rep['checked']++;
            $rep['bytes'] += (int) @filesize($path);
            return;
        }
        // Missing or different. If the object was overwritten or deleted meanwhile, its
        // row no longer points at this file: that is a normal change, not damage.
        $cond = implode(' AND ', array_map(static fn ($c) => "$c = ?", $pk));
        $args = array_merge(array_map(static fn ($c) => $row[$c], $pk), [$row['blob_id']]);
        if (!$store->db->one("SELECT 1 FROM $table WHERE $cond AND blob_id = ?", $args)) {
            $rep['changed']++;
            return;
        }
        if ($actual === null) {
            $rep['missing'][] = $where;
            error_log('[s3store] missing file: ' . $row['bucket'] . '/' . $row['object_key'] . ' (' . $row['version_id'] . ')');
            return;
        }
        $rep['checked']++;
        $rep['bytes'] += (int) @filesize($path);
        $rep['corrupt'][] = $where;
        error_log('[s3store] bitrot: ' . $row['bucket'] . '/' . $row['object_key'] . ' (' . $row['version_id'] . ') checksum mismatch');
    }

    /**
     * Adds checksums to blobs written before they existed. A file that is missing is
     * left without one (the scrub reports it), so restoring it later is not taken for
     * corruption. @return int blobs updated
     */
    public static function backfill(Store $store): int
    {
        $n = 0;
        foreach (self::SOURCES as $table => $src) {
            $pages = $store->db->pages($table, $src['pk'], 'bucket, object_key, version_id, blob_id',
                $src['where'] . " AND content_hash IN ('', 'missing')");
            foreach ($pages as $rows) {
                foreach ($rows as $row) {
                    $path = $store->blobPath($row['blob_id']);
                    $hash = is_file($path) ? HashFilter::ofFile($path) : null;
                    if ($hash === null) {
                        continue;
                    }
                    $cond = implode(' AND ', array_map(static fn ($c) => "$c = ?", $src['pk']));
                    $n += $store->db->run("UPDATE $table SET content_hash = ? WHERE $cond AND blob_id = ? AND content_hash IN ('', 'missing')",
                        array_merge([$hash], array_map(static fn ($c) => $row[$c], $src['pk']), [$row['blob_id']]));
                }
            }
        }
        return $n;
    }

    /** The saved cursor's key values, or null (start the table again) if it is unusable. */
    private static function decodeAfter(mixed $after, int $cols): ?array
    {
        if (!is_array($after) || count($after) !== $cols) {
            return null;
        }
        $out = [];
        foreach (array_values($after) as $v) {
            $d = is_string($v) ? base64_decode($v, true) : false;
            if ($d === false) {
                return null;
            }
            $out[] = $d;
        }
        return $out;
    }

    public static function lastReport(Store $store): ?array
    {
        $raw = @file_get_contents($store->dataDir() . '/scrub.json');
        $r = $raw ? json_decode($raw, true) : null;
        return is_array($r) ? $r : null;
    }
}
