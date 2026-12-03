<?php
declare(strict_types=1);

namespace S3Store;

/**
 * Buckets, objects, versions and multipart uploads. Each stored body is a file named
 * by a random id under data_dir/blobs; keys never touch the file system.
 *
 * Versioning model: `objects` holds the live (current, not deleted) version of each key,
 * so ordinary listings stay a single indexed range scan. `object_versions` holds every
 * older version and every delete marker, including a delete marker that is currently the
 * latest. A key's history is ordered by `seq`, which only ever increases per key.
 * Invariant: when a key has an `objects` row, that row has the highest seq.
 */
final class Store
{
    public const LOCK_MODES = ['GOVERNANCE', 'COMPLIANCE'];

    private const OBJECT_COLS = [
        'bucket', 'object_key', 'blob_id', 'size', 'etag', 'content_type', 'headers', 'meta', 'acl', 'modified_at',
        'version_id', 'seq', 'sse', 'data_key', 'lock_mode', 'lock_until', 'legal_hold', 'repl_status',
        'tags', 'content_hash', 'ssec_md5',
    ];

    public readonly Db $db;
    /** Most event notifications kept waiting (0 = no limit). */
    public readonly int $notifyQueueMax;
    private string $dir;
    private int $maxLockDays;

    public function __construct(string $dataDir, array $config = [])
    {
        $this->dir = $dataDir;
        $this->maxLockDays = max(0, (int) ($config['object_lock_max_days'] ?? 3650));
        $this->notifyQueueMax = max(0, (int) ($config['notify_queue_max'] ?? 100000));
        foreach (['', '/blobs', '/tmp'] as $d) {
            if (!is_dir($this->dir . $d) && !@mkdir($this->dir . $d, 0700, true) && !is_dir($this->dir . $d)) {
                throw new \RuntimeException('Cannot create data directory ' . $this->dir . $d);
            }
        }
        Crypto::$keyFile = $config['master_key_file'] ?? null;
        $this->db = new Db($config, $this->dir);
    }

    // ---------------------------------------------------------------- blobs

    /**
     * A new temporary file. With a data key, everything written to it is encrypted.
     * The returned BlobHash receives the checksum of the bytes stored on disk once the
     * file is closed.
     * @return array{0:string,1:resource,2:BlobHash}
     */
    public function tempFile(?string $key = null): array
    {
        $path = $this->dir . '/tmp/' . bin2hex(random_bytes(16)) . '.part';
        $fh = fopen($path, 'xb');
        if ($fh === false) {
            throw new \RuntimeException('Cannot create temporary file');
        }
        if ($key !== null) {
            EncryptFilter::register();
            if (!stream_filter_append($fh, 's3s.encrypt', STREAM_FILTER_WRITE, ['key' => $key])) {
                fclose($fh);
                @unlink($path);
                throw new \RuntimeException('Cannot attach encryption filter');
            }
        }
        $hash = new BlobHash();
        HashFilter::register();
        stream_filter_append($fh, 's3s.hash', STREAM_FILTER_WRITE, $hash);
        return [$path, $fh, $hash];
    }

    /**
     * A data key for a new blob. $customerKey is an SSE-C key: the data key is then
     * wrapped with it instead of the master key.
     * @return array{0:?string,1:string} plaintext data key (null = not encrypted), wrapped key for the database
     */
    public function newBlobKey(bool $encrypt, #[\SensitiveParameter] ?string $customerKey = null): array
    {
        if (!$encrypt && $customerKey === null) {
            return [null, ''];
        }
        if (!Crypto::available()) {
            throw new S3Error('NotImplemented', 'Server-side encryption needs the PHP openssl extension.');
        }
        return Crypto::newDataKey($customerKey);
    }

    public function commitBlob(string $tmpPath): string
    {
        $id = bin2hex(random_bytes(16));
        $dest = $this->blobPath($id);
        $dir = dirname($dest);
        if (!is_dir($dir)) {
            @mkdir($dir, 0700, true);
        }
        if (!rename($tmpPath, $dest)) {
            @unlink($tmpPath);
            throw new \RuntimeException('Cannot move upload into place');
        }
        return $id;
    }

    public function blobPath(string $id): string
    {
        if (!preg_match('/^[0-9a-f]{32}$/', $id)) {
            throw new \RuntimeException('Bad blob id');
        }
        return $this->dir . '/blobs/' . substr($id, 0, 2) . '/' . substr($id, 2, 2) . '/' . $id;
    }

    public function deleteBlob(string $id): void
    {
        if ($id !== '') {
            @unlink($this->blobPath($id));
        }
    }

    /**
     * Yields the plaintext of bytes [$start, $start + $len) of a stored object or part,
     * decrypting when the row carries a data key. Every read of object bytes goes here.
     * @return \Generator<string>
     */
    public function blobChunks(array $row, int $start = 0, ?int $len = null, #[\SensitiveParameter] ?string $customerKey = null): \Generator
    {
        $size = (int) $row['size'];
        $len ??= $size - $start;
        if (($row['data_key'] ?? '') !== '') {
            if (($row['ssec_md5'] ?? '') !== '' && $customerKey === null) {
                throw new S3Error('InvalidRequest', 'The object was stored using a form of Server Side Encryption. The correct parameters must be provided to retrieve the object.');
            }
            $dk = Crypto::unwrap($row['data_key'], ($row['ssec_md5'] ?? '') !== '' ? $customerKey : null);
            yield from Crypto::readRange($this->blobPath($row['blob_id']), $dk, $size, $start, $len);
            return;
        }
        if ($len <= 0) {
            return;
        }
        $fh = fopen($this->blobPath($row['blob_id']), 'rb');
        if ($fh === false) {
            throw new \RuntimeException('Cannot open blob');
        }
        try {
            fseek($fh, $start);
            while ($len > 0) {
                $buf = fread($fh, min(1 << 20, $len));
                if ($buf === false || $buf === '') {
                    break;
                }
                $len -= strlen($buf);
                yield $buf;
            }
        } finally {
            fclose($fh);
        }
    }

    /**
     * Writes chunks into a new blob, encrypted when asked.
     * @param iterable<string> $chunks
     * @return array{blob_id:string, data_key:string, size:int, md5:string, content_hash:string}
     */
    public function writeBlob(iterable $chunks, bool $encrypt, #[\SensitiveParameter] ?string $customerKey = null): array
    {
        [$key, $wrapped] = $this->newBlobKey($encrypt, $customerKey);
        [$tmp, $fh, $hash] = $this->tempFile($key);
        $md5 = hash_init('md5');
        $size = 0;
        try {
            foreach ($chunks as $c) {
                hash_update($md5, $c);
                $size += strlen($c);
                if (fwrite($fh, $c) !== strlen($c)) {
                    throw new \RuntimeException('Write failed');
                }
            }
            fclose($fh);
            $fh = null;
        } catch (\Throwable $e) {
            if ($fh) {
                fclose($fh);
            }
            @unlink($tmp);
            throw $e;
        }
        return ['blob_id' => $this->commitBlob($tmp), 'data_key' => $wrapped, 'size' => $size, 'md5' => hash_final($md5), 'content_hash' => $hash->value];
    }

    public function dataDir(): string
    {
        return $this->dir;
    }

    // -------------------------------------------------------------- buckets

    public static function validBucketName(string $name): bool
    {
        return strlen($name) >= 3 && strlen($name) <= 63
            && preg_match('/^[a-z0-9][a-z0-9.-]*[a-z0-9]$/', $name)
            && !str_contains($name, '..')
            && !preg_match('/^\d+\.\d+\.\d+\.\d+$/', $name)
            && !str_starts_with($name, 'xn--');
    }

    public function bucket(string $name): ?array
    {
        return $this->db->one('SELECT * FROM buckets WHERE name = ?', [$name]);
    }

    public function requireBucket(string $name): array
    {
        $b = $this->bucket($name);
        if (!$b) {
            throw new S3Error('NoSuchBucket', 'The specified bucket does not exist.');
        }
        return $b;
    }

    /**
     * requireBucket() for a transaction that adds rows to the bucket. On MySQL/MariaDB the
     * shared lock makes deleteBucket() (FOR UPDATE on the same row) wait for this write to
     * commit, and makes this write wait for a delete in progress, then find no bucket. So a
     * bucket cannot be deleted while an object is being written into it.
     */
    private function requireBucketForWrite(string $name): array
    {
        $b = $this->db->one('SELECT * FROM buckets WHERE name = ?' . $this->db->shareLock(), [$name]);
        if (!$b) {
            throw new S3Error('NoSuchBucket', 'The specified bucket does not exist.');
        }
        return $b;
    }

    public function buckets(): array
    {
        return $this->db->all('SELECT * FROM buckets ORDER BY name');
    }

    public function createBucket(string $name, bool $objectLock = false): void
    {
        if (!self::validBucketName($name)) {
            throw new S3Error('InvalidBucketName', 'The specified bucket is not valid.');
        }
        if ($this->bucket($name)) {
            throw new S3Error('BucketAlreadyOwnedByYou', 'Your previous request to create the named bucket succeeded and you already own it.');
        }
        $this->db->run(
            'INSERT INTO buckets (name, created_at, versioning, lock_enabled) VALUES (?, ?, ?, ?)',
            [$name, time(), $objectLock ? 'Enabled' : '', $objectLock ? 1 : 0]
        );
    }

    /**
     * Checks the bucket is empty and deletes it in one transaction. On MySQL/MariaDB the
     * FOR UPDATE on the bucket row waits for object writes in flight (they hold a shared
     * lock on it, see requireBucketForWrite) and keeps new ones out until this commits;
     * on SQLite, BEGIN IMMEDIATE does the same. Part files are removed after the commit.
     */
    public function deleteBucket(string $name): void
    {
        $blobs = $this->db->tx(function () use ($name): array {
            if (!$this->db->one('SELECT name FROM buckets WHERE name = ?' . $this->db->forUpdate(), [$name])) {
                throw new S3Error('NoSuchBucket', 'The specified bucket does not exist.');
            }
            // Locking reads see the latest committed rows, whenever the snapshot was taken.
            if ($this->db->one('SELECT 1 FROM objects WHERE bucket = ? LIMIT 1' . $this->db->shareLock(), [$name])
                || $this->db->one('SELECT 1 FROM object_versions WHERE bucket = ? LIMIT 1' . $this->db->shareLock(), [$name])) {
                throw new S3Error('BucketNotEmpty', 'The bucket you tried to delete is not empty. You must delete all versions in the bucket.');
            }
            $blobs = [];
            foreach ($this->db->all('SELECT id FROM uploads WHERE bucket = ?' . $this->db->forUpdate(), [$name]) as $u) {
                foreach ($this->db->all('SELECT blob_id FROM parts WHERE upload_id = ?' . $this->db->forUpdate(), [$u['id']]) as $p) {
                    $blobs[] = $p['blob_id'];
                }
                $this->db->run('DELETE FROM parts WHERE upload_id = ?', [$u['id']]);
            }
            $this->db->run('DELETE FROM uploads WHERE bucket = ?', [$name]);
            $this->db->run('DELETE FROM repl_queue WHERE bucket = ?', [$name]);
            $this->db->run('DELETE FROM buckets WHERE name = ?', [$name]);
            return $blobs;
        });
        foreach ($blobs as $b) {
            $this->deleteBlob($b);
        }
    }

    public function setPolicy(string $bucket, string $policy): void
    {
        if (!in_array($policy, ['none', 'download', 'readonly'], true)) {
            throw new \InvalidArgumentException('Bad policy');
        }
        $this->db->run('UPDATE buckets SET policy = ? WHERE name = ?', [$policy, $bucket]);
    }

    public function setVersioning(string $bucket, string $status): void
    {
        if (!in_array($status, ['Enabled', 'Suspended'], true)) {
            throw new S3Error('MalformedXML', 'Versioning status must be Enabled or Suspended.');
        }
        $b = $this->requireBucket($bucket);
        if ($status === 'Enabled') {
            $this->db->run("UPDATE buckets SET versioning = 'Enabled' WHERE name = ?", [$bucket]);
            return;
        }
        if ($b['versioning'] === '') {
            return; // S3 keeps a never-versioned bucket unversioned
        }
        if ($this->replicationRules($b)) {
            throw new S3Error('InvalidBucketState', 'Replication is configured on this bucket, so versioning cannot be suspended.');
        }
        // One statement, so it cannot interleave with turning object lock on.
        if ($this->db->run("UPDATE buckets SET versioning = 'Suspended' WHERE name = ? AND lock_enabled = 0", [$bucket]) === 0
            && (int) ($this->bucket($bucket)['lock_enabled'] ?? 0) === 1) {
            throw new S3Error('InvalidBucketState', 'An Object Lock configuration is present on this bucket, so the versioning state cannot be changed.');
        }
    }

    /** Turns object lock on; only possible while versioning is Enabled (checked in the same statement). */
    public function enableObjectLock(string $bucket): void
    {
        if ($this->db->run("UPDATE buckets SET lock_enabled = 1 WHERE name = ? AND versioning = 'Enabled'", [$bucket]) === 0) {
            $b = $this->requireBucket($bucket);
            if ((int) $b['lock_enabled'] !== 1) {
                throw new S3Error('InvalidBucketState', 'Versioning must be enabled on the bucket to turn on Object Lock.');
            }
        }
    }

    /** Sets one of the JSON or text settings columns on a bucket. */
    public function setBucketSetting(string $bucket, string $column, ?string $value): void
    {
        if (!in_array($column, ['lock_config', 'encryption', 'lifecycle', 'replication', 'tags', 'notification'], true)) {
            throw new \InvalidArgumentException('Bad bucket setting');
        }
        if ($value === null && in_array($column, ['lock_config', 'encryption'], true)) {
            $value = '';
        }
        $this->db->run("UPDATE buckets SET $column = ? WHERE name = ?", [$value, $bucket]);
    }

    public function bucketStats(): array
    {
        $out = [];
        foreach ($this->db->all('SELECT bucket, COUNT(*) AS n, COALESCE(SUM(size),0) AS bytes FROM objects GROUP BY bucket') as $r) {
            $out[$r['bucket']] = ['objects' => (int) $r['n'], 'bytes' => (int) $r['bytes'], 'versions' => 0, 'version_bytes' => 0];
        }
        foreach ($this->db->all('SELECT bucket, COUNT(*) AS n, COALESCE(SUM(size),0) AS bytes FROM object_versions GROUP BY bucket') as $r) {
            $out[$r['bucket']] ??= ['objects' => 0, 'bytes' => 0];
            $out[$r['bucket']]['versions'] = (int) $r['n'];
            $out[$r['bucket']]['version_bytes'] = (int) $r['bytes'];
        }
        return $out;
    }

    // -------------------------------------------------------------- objects

    /** The live version of a key, or null when it does not exist or its latest version is a delete marker. */
    public function object(string $bucket, string $key): ?array
    {
        return $this->db->one('SELECT * FROM objects WHERE bucket = ? AND object_key = ?', [$bucket, $key]);
    }

    /** The latest version of a key, which may be a delete marker (is_delete_marker = 1). */
    public function latest(string $bucket, string $key): ?array
    {
        $o = $this->object($bucket, $key);
        if ($o) {
            $o['is_delete_marker'] = 0;
            return $o;
        }
        return $this->db->one('SELECT * FROM object_versions WHERE bucket = ? AND object_key = ? ORDER BY seq DESC LIMIT 1', [$bucket, $key]);
    }

    /** A specific version (the current one or an older one), with is_latest set. */
    public function version(string $bucket, string $key, string $vid): ?array
    {
        $o = $this->db->one('SELECT * FROM objects WHERE bucket = ? AND object_key = ? AND version_id = ?', [$bucket, $key, $vid]);
        if ($o) {
            $o['is_delete_marker'] = 0;
            $o['is_latest'] = 1;
            return $o;
        }
        $v = $this->db->one('SELECT * FROM object_versions WHERE bucket = ? AND object_key = ? AND version_id = ?', [$bucket, $key, $vid]);
        if ($v) {
            $latest = $this->latest($bucket, $key);
            $v['is_latest'] = ($latest && $latest['version_id'] === $vid) ? 1 : 0;
        }
        return $v;
    }

    /** Every version of one key, newest first. */
    public function versionsOf(string $bucket, string $key): array
    {
        $out = [];
        if ($o = $this->object($bucket, $key)) {
            $o['is_delete_marker'] = 0;
            $out[] = $o;
        }
        foreach ($this->db->all('SELECT * FROM object_versions WHERE bucket = ? AND object_key = ? ORDER BY seq DESC', [$bucket, $key]) as $v) {
            $out[] = $v;
        }
        foreach ($out as $i => &$v) {
            $v['is_latest'] = $i === 0 ? 1 : 0;
        }
        return $out;
    }

    /**
     * versionsOf() for several keys in two queries, rather than two per key.
     * @param string[] $keys
     * @return array<string, array> versions of each key, newest first
     */
    public function versionsOfMany(string $bucket, array $keys): array
    {
        $out = [];
        foreach ($keys as $k) {
            $out[$k] = [];
        }
        if (!$keys) {
            return $out;
        }
        $in = implode(', ', array_fill(0, count($keys), '?'));
        $args = array_merge([$bucket], array_values($keys));
        foreach ($this->db->all("SELECT * FROM objects WHERE bucket = ? AND object_key IN ($in)", $args) as $o) {
            $o['is_delete_marker'] = 0;
            $out[$o['object_key']][] = $o;
        }
        foreach ($this->db->all("SELECT * FROM object_versions WHERE bucket = ? AND object_key IN ($in) ORDER BY seq DESC", $args) as $v) {
            $out[$v['object_key']][] = $v;
        }
        foreach ($out as &$list) {
            foreach ($list as $i => &$v) {
                $v['is_latest'] = $i === 0 ? 1 : 0;
            }
            unset($v);
        }
        unset($list);
        return $out;
    }

    public static function newVersionId(): string
    {
        // Sortable prefix is not needed: order comes from seq. URL-safe, 32 chars.
        return rtrim(strtr(base64_encode(random_bytes(24)), '+/', '._'), '=');
    }

    private function nextSeq(string $bucket, string $key): int
    {
        $a = $this->db->one('SELECT seq FROM objects WHERE bucket = ? AND object_key = ?', [$bucket, $key]);
        $b = $this->db->one('SELECT MAX(seq) AS seq FROM object_versions WHERE bucket = ? AND object_key = ?', [$bucket, $key]);
        $prev = max((int) ($a['seq'] ?? 0), (int) ($b['seq'] ?? 0));
        return max((int) (microtime(true) * 1e6), $prev + 1);
    }

    private function insertObjectRow(array $row): void
    {
        $vals = [];
        foreach (self::OBJECT_COLS as $c) {
            $vals[] = $row[$c];
        }
        $this->db->run('INSERT INTO objects (' . implode(', ', self::OBJECT_COLS) . ') VALUES (' . rtrim(str_repeat('?, ', count($vals)), ', ') . ')', $vals);
    }

    private function insertVersionRow(array $row, int $noncurrentAt): void
    {
        $cols = array_merge(self::OBJECT_COLS, ['is_delete_marker', 'noncurrent_at']);
        $row['is_delete_marker'] = (int) ($row['is_delete_marker'] ?? 0);
        $row['noncurrent_at'] = $noncurrentAt;
        $vals = [];
        foreach ($cols as $c) {
            $vals[] = $row[$c] ?? '';
        }
        $this->db->run('INSERT INTO object_versions (' . implode(', ', $cols) . ') VALUES (' . rtrim(str_repeat('?, ', count($vals)), ', ') . ')', $vals);
    }

    /** Moves the live row into history (it is no longer current). Call inside a locked transaction. */
    private function demoteCurrent(array $cur, int $now): void
    {
        $this->db->run('DELETE FROM objects WHERE bucket = ? AND object_key = ?', [$cur['bucket'], $cur['object_key']]);
        $this->insertVersionRow($cur, $now);
    }

    /** Removes the "null" version from history (suspended buckets keep only one). Returns its blob. */
    private function dropNullVersion(string $bucket, string $key): ?string
    {
        $n = $this->db->one("SELECT * FROM object_versions WHERE bucket = ? AND object_key = ? AND version_id = 'null'" . $this->db->forUpdate(), [$bucket, $key]);
        if (!$n) {
            return null;
        }
        if ((int) $n['is_delete_marker'] !== 1) {
            self::checkLock($n, false);
        }
        $this->db->run("DELETE FROM object_versions WHERE bucket = ? AND object_key = ? AND version_id = 'null'", [$bucket, $key]);
        return $n['blob_id'];
    }

    /**
     * Stores a new version of an object (or replaces it, in an unversioned bucket).
     * $row needs bucket, object_key, blob_id, size, etag, content_type, headers (array),
     * meta (array), acl; optional: modified_at, sse, data_key, lock_mode, lock_until,
     * legal_hold, replica (bool: written by a replication source, do not re-replicate).
     * Returns the new version id ('null' when the bucket is not versioning).
     */
    public function putObject(array $row): string
    {
        $bucket = $row['bucket'];
        $key = $row['object_key'];
        $now = time();
        [$vid, $dropBlobs] = $this->db->locked($bucket . "\0" . $key, function () use ($row, $bucket, $key, $now) {
            $b = $this->requireBucketForWrite($bucket);
            $state = $b['versioning'];
            // A caller that has already told the client the version id (a streamed
            // CompleteMultipartUpload) passes it in.
            $vid = $state === 'Enabled' ? ($row['preset_version_id'] ?? self::newVersionId()) : 'null';
            $drop = [];
            $cur = $this->db->one('SELECT * FROM objects WHERE bucket = ? AND object_key = ?' . $this->db->forUpdate(), [$bucket, $key]);
            $seq = $this->nextSeq($bucket, $key);
            if ($state === '') {
                if ($cur) {
                    $this->db->run('DELETE FROM objects WHERE bucket = ? AND object_key = ?', [$bucket, $key]);
                    $drop[] = $cur['blob_id'];
                }
            } else {
                if ($cur && $cur['version_id'] === 'null' && $vid === 'null') {
                    self::checkLock($cur, false);
                    $this->db->run('DELETE FROM objects WHERE bucket = ? AND object_key = ?', [$bucket, $key]);
                    $drop[] = $cur['blob_id'];
                } elseif ($cur) {
                    $this->demoteCurrent($cur, $now);
                }
                if ($vid === 'null') {
                    $drop[] = $this->dropNullVersion($bucket, $key);
                }
                // A delete marker that was latest is now superseded.
                $this->db->run('UPDATE object_versions SET noncurrent_at = ? WHERE bucket = ? AND object_key = ? AND noncurrent_at = 0', [$now, $bucket, $key]);
            }
            $replStatus = !empty($row['replica']) ? 'REPLICA' : '';
            // An SSE-C object cannot be read without the client's key, so it is not replicated.
            if ($replStatus === '' && ($row['ssec_md5'] ?? '') === ''
                && $this->enqueueReplication($b, $key, $vid, false, (array) ($row['tags'] ?? []))) {
                $replStatus = 'PENDING';
            }
            $this->insertObjectRow([
                'bucket' => $bucket, 'object_key' => $key, 'blob_id' => $row['blob_id'], 'size' => $row['size'],
                'etag' => $row['etag'], 'content_type' => $row['content_type'],
                'headers' => json_encode((object) $row['headers']), 'meta' => json_encode((object) $row['meta']),
                'acl' => $row['acl'], 'modified_at' => $row['modified_at'] ?? $now, 'version_id' => $vid, 'seq' => $seq,
                'sse' => $row['sse'] ?? '', 'data_key' => $row['data_key'] ?? '',
                'lock_mode' => $row['lock_mode'] ?? '', 'lock_until' => (int) ($row['lock_until'] ?? 0),
                'legal_hold' => (int) ($row['legal_hold'] ?? 0), 'repl_status' => $replStatus,
                'tags' => !empty($row['tags']) ? json_encode((object) $row['tags']) : null,
                'content_hash' => $row['content_hash'] ?? '', 'ssec_md5' => $row['ssec_md5'] ?? '',
            ]);
            Notifier::enqueue($this, $b, 's3:ObjectCreated:' . ($row['event'] ?? 'Put'), $key, ['size' => $row['size'], 'etag' => $row['etag'], 'version_id' => $vid]);
            return [$vid, $drop];
        });
        foreach ($dropBlobs as $blob) {
            if ($blob !== null && $blob !== $row['blob_id']) {
                $this->deleteBlob($blob);
            }
        }
        return $vid;
    }

    /**
     * Deletes a key the way DELETE without a versionId does: removes it in an
     * unversioned bucket, otherwise adds a delete marker. Nothing permanent is lost in a
     * versioning bucket, so object lock does not apply here.
     * @return array{deleted:bool, marker:bool, version_id:?string}
     */
    public function delete(string $bucket, string $key, bool $replica = false): array
    {
        $now = time();
        [$res, $drop] = $this->db->locked($bucket . "\0" . $key, function () use ($bucket, $key, $now, $replica) {
            $b = $this->requireBucketForWrite($bucket);
            $state = $b['versioning'];
            $cur = $this->db->one('SELECT * FROM objects WHERE bucket = ? AND object_key = ?' . $this->db->forUpdate(), [$bucket, $key]);
            if ($state === '') {
                if (!$cur) {
                    return [['deleted' => false, 'marker' => false, 'version_id' => null], []];
                }
                $this->db->run('DELETE FROM objects WHERE bucket = ? AND object_key = ?', [$bucket, $key]);
                Notifier::enqueue($this, $b, 's3:ObjectRemoved:Delete', $key, []);
                return [['deleted' => true, 'marker' => false, 'version_id' => null], [$cur['blob_id']]];
            }
            $drop = [];
            $seq = $this->nextSeq($bucket, $key);
            $vid = $state === 'Enabled' ? self::newVersionId() : 'null';
            if ($cur && $cur['version_id'] === 'null' && $vid === 'null') {
                self::checkLock($cur, false);
                $this->db->run('DELETE FROM objects WHERE bucket = ? AND object_key = ?', [$bucket, $key]);
                $drop[] = $cur['blob_id'];
            } elseif ($cur) {
                $this->demoteCurrent($cur, $now);
            }
            if ($vid === 'null') {
                $drop[] = $this->dropNullVersion($bucket, $key);
            }
            // The version that was latest before this marker becomes noncurrent now.
            $this->db->run('UPDATE object_versions SET noncurrent_at = ? WHERE bucket = ? AND object_key = ? AND noncurrent_at = 0', [$now, $bucket, $key]);
            $replStatus = $replica ? 'REPLICA' : '';
            if (!$replica && $this->enqueueReplication($b, $key, $vid, true)) {
                $replStatus = 'PENDING';
            }
            $this->insertVersionRow([
                'bucket' => $bucket, 'object_key' => $key, 'blob_id' => '', 'size' => 0, 'etag' => '', 'content_type' => '',
                'headers' => '{}', 'meta' => '{}', 'acl' => 'private', 'modified_at' => $now, 'version_id' => $vid, 'seq' => $seq,
                'sse' => '', 'data_key' => '', 'lock_mode' => '', 'lock_until' => 0, 'legal_hold' => 0, 'repl_status' => $replStatus,
                'is_delete_marker' => 1,
            ], 0);
            Notifier::enqueue($this, $b, 's3:ObjectRemoved:DeleteMarkerCreated', $key, ['version_id' => $vid]);
            return [['deleted' => true, 'marker' => true, 'version_id' => $vid], $drop];
        });
        foreach ($drop as $blob) {
            if ($blob !== null) {
                $this->deleteBlob($blob);
            }
        }
        return $res;
    }

    /** Old interface: true when something was removed or hidden. */
    public function deleteObject(string $bucket, string $key): bool
    {
        return $this->delete($bucket, $key)['deleted'];
    }

    /** Throws when object lock forbids permanently removing or overwriting this version. */
    public static function checkLock(array $row, bool $bypassGovernance): void
    {
        if ((int) ($row['legal_hold'] ?? 0) === 1) {
            throw new S3Error('AccessDenied', 'Object is WORM protected and cannot be overwritten (legal hold).');
        }
        if ((int) ($row['lock_until'] ?? 0) > time()) {
            if ($row['lock_mode'] === 'COMPLIANCE' || !$bypassGovernance) {
                throw new S3Error('AccessDenied', 'Object is WORM protected and cannot be overwritten (retention until '
                    . gmdate('Y-m-d\TH:i:s\Z', (int) $row['lock_until']) . ').');
            }
        }
    }

    /**
     * Permanently removes one version. This is the only way a version's data is lost, so
     * object lock is enforced here, inside the transaction. When the latest version goes,
     * the next newest becomes current again.
     * @return array{marker:bool}|null null when there is no such version
     */
    public function deleteVersion(string $bucket, string $key, string $vid, bool $bypassGovernance = false): ?array
    {
        [$res, $blob] = $this->db->locked($bucket . "\0" . $key, function () use ($bucket, $key, $vid, $bypassGovernance) {
            $cur = $this->db->one('SELECT * FROM objects WHERE bucket = ? AND object_key = ? AND version_id = ?' . $this->db->forUpdate(), [$bucket, $key, $vid]);
            if ($cur) {
                self::checkLock($cur, $bypassGovernance);
                $this->db->run('DELETE FROM objects WHERE bucket = ? AND object_key = ?', [$bucket, $key]);
                $this->promoteNewest($bucket, $key);
                Notifier::enqueue($this, $this->requireBucket($bucket), 's3:ObjectRemoved:Delete', $key, ['version_id' => $vid]);
                return [['marker' => false], $cur['blob_id']];
            }
            $v = $this->db->one('SELECT * FROM object_versions WHERE bucket = ? AND object_key = ? AND version_id = ?' . $this->db->forUpdate(), [$bucket, $key, $vid]);
            if (!$v) {
                return [null, null];
            }
            if ((int) $v['is_delete_marker'] !== 1) {
                self::checkLock($v, $bypassGovernance);
            }
            $this->db->run('DELETE FROM object_versions WHERE bucket = ? AND object_key = ? AND version_id = ?', [$bucket, $key, $vid]);
            $this->promoteNewest($bucket, $key);
            Notifier::enqueue($this, $this->requireBucket($bucket), 's3:ObjectRemoved:Delete', $key, ['version_id' => $vid]);
            return [['marker' => (int) $v['is_delete_marker'] === 1], $v['blob_id']];
        });
        if ($blob !== null) {
            $this->deleteBlob($blob);
        }
        return $res;
    }

    /** After the latest version was removed: if the newest remaining one is real data, make it live again. */
    private function promoteNewest(string $bucket, string $key): void
    {
        if ($this->db->one('SELECT 1 FROM objects WHERE bucket = ? AND object_key = ?', [$bucket, $key])) {
            return;
        }
        $n = $this->db->one('SELECT * FROM object_versions WHERE bucket = ? AND object_key = ? ORDER BY seq DESC LIMIT 1' . $this->db->forUpdate(), [$bucket, $key]);
        if (!$n || (int) $n['is_delete_marker'] === 1) {
            return;
        }
        $this->db->run('DELETE FROM object_versions WHERE bucket = ? AND object_key = ? AND version_id = ?', [$bucket, $key, $n['version_id']]);
        $this->insertObjectRow($n);
    }

    /**
     * Changes retention on one version. The rules are checked against the row as read
     * inside the per-key lock, so two concurrent changes cannot weaken each other:
     *  - an active lock may always be extended or strengthened (GOVERNANCE -> COMPLIANCE);
     *  - shortening or removing it, or switching COMPLIANCE to anything weaker, is
     *    refused, except shortening GOVERNANCE with an administrator bypass.
     */
    /** Longest retention a request may set, in days; 0 means no limit (config object_lock_max_days). */
    public function maxLockDays(): int
    {
        return $this->maxLockDays;
    }

    /** Refuses a retain-until date further ahead than object_lock_max_days. */
    public function checkRetention(int $until): void
    {
        if ($this->maxLockDays > 0 && $until > time() + $this->maxLockDays * 86400) {
            throw new S3Error('InvalidArgument', "The retain until date can be at most {$this->maxLockDays} days ahead on this server (object_lock_max_days).");
        }
    }

    public function changeRetention(string $bucket, string $key, string $vid, string $mode, int $until, bool $bypassGovernance): void
    {
        if ($mode !== '') {
            $this->checkRetention($until);
        }
        $this->db->locked($bucket . "\0" . $key, function () use ($bucket, $key, $vid, $mode, $until, $bypassGovernance) {
            $o = $this->lockedVersionRow($bucket, $key, $vid);
            $oldUntil = (int) $o['lock_until'];
            if ($oldUntil > time() && $o['lock_mode'] !== '') {
                $weaker = $mode === '' || $until < $oldUntil || ($o['lock_mode'] === 'COMPLIANCE' && $mode !== 'COMPLIANCE');
                if ($weaker && !($o['lock_mode'] === 'GOVERNANCE' && $bypassGovernance)) {
                    throw new S3Error('AccessDenied', $o['lock_mode'] === 'COMPLIANCE'
                        ? 'Compliance-mode retention can only be extended, never shortened or removed.'
                        : 'Shortening or removing governance-mode retention needs an administrator key and x-amz-bypass-governance-retention: true.');
                }
            }
            $this->updateVersionFields($bucket, $key, $vid, ['lock_mode' => $mode, 'lock_until' => $until]);
        });
    }

    /** Sets or releases a legal hold. Releasing needs an administrator. */
    public function setLegalHold(string $bucket, string $key, string $vid, bool $on, bool $isAdmin): void
    {
        if (!$on && !$isAdmin) {
            throw new S3Error('AccessDenied', 'Only an administrator key can release a legal hold.');
        }
        $this->db->locked($bucket . "\0" . $key, function () use ($bucket, $key, $vid, $on) {
            $this->lockedVersionRow($bucket, $key, $vid);
            $this->updateVersionFields($bucket, $key, $vid, ['legal_hold' => $on ? 1 : 0]);
        });
    }

    private function lockedVersionRow(string $bucket, string $key, string $vid): array
    {
        $o = $this->db->one('SELECT * FROM objects WHERE bucket = ? AND object_key = ? AND version_id = ?' . $this->db->forUpdate(), [$bucket, $key, $vid])
            ?? $this->db->one('SELECT * FROM object_versions WHERE bucket = ? AND object_key = ? AND version_id = ? AND is_delete_marker = 0' . $this->db->forUpdate(), [$bucket, $key, $vid]);
        if (!$o) {
            throw new S3Error('NoSuchVersion', 'The specified version does not exist.');
        }
        return $o;
    }

    /** Updates whitelisted columns on one version wherever it lives. Call inside a locked transaction. */
    private function updateVersionFields(string $bucket, string $key, string $vid, array $fields): void
    {
        $sets = [];
        $vals = [];
        foreach (['lock_mode', 'lock_until', 'legal_hold', 'tags'] as $c) {
            if (array_key_exists($c, $fields)) {
                $sets[] = "$c = ?";
                $vals[] = $fields[$c];
            }
        }
        if (!$sets) {
            return;
        }
        $vals = array_merge($vals, [$bucket, $key, $vid]);
        $sql = ' SET ' . implode(', ', $sets) . ' WHERE bucket = ? AND object_key = ? AND version_id = ?';
        $this->db->run('UPDATE objects' . $sql, $vals);
        $this->db->run('UPDATE object_versions' . $sql, $vals);
    }

    /** Replaces the tag set of one version (null removes all tags). */
    public function setTags(string $bucket, string $key, string $vid, ?array $tags): void
    {
        $this->db->locked($bucket . "\0" . $key, function () use ($bucket, $key, $vid, $tags) {
            $this->lockedVersionRow($bucket, $key, $vid);
            $this->updateVersionFields($bucket, $key, $vid, ['tags' => $tags ? json_encode((object) $tags) : null]);
        });
    }

    public function setAcl(string $bucket, string $key, string $acl, ?string $vid = null): void
    {
        if ($vid === null) {
            $this->db->run('UPDATE objects SET acl = ? WHERE bucket = ? AND object_key = ?', [$acl, $bucket, $key]);
            return;
        }
        $this->db->run('UPDATE objects SET acl = ? WHERE bucket = ? AND object_key = ? AND version_id = ?', [$acl, $bucket, $key, $vid]);
        $this->db->run('UPDATE object_versions SET acl = ? WHERE bucket = ? AND object_key = ? AND version_id = ?', [$acl, $bucket, $key, $vid]);
    }

    /** Deletes every live object whose key starts with $prefix (adds markers when versioning). Returns the count. */
    public function deletePrefix(string $bucket, string $prefix): int
    {
        $n = 0;
        $after = null;
        do {
            $rows = $after === null
                ? $this->db->all('SELECT object_key FROM objects WHERE bucket = ? AND object_key >= ? AND object_key < ? ORDER BY object_key LIMIT 500', [$bucket, $prefix, $prefix . "\xFF"])
                : $this->db->all('SELECT object_key FROM objects WHERE bucket = ? AND object_key > ? AND object_key < ? ORDER BY object_key LIMIT 500', [$bucket, $after, $prefix . "\xFF"]);
            foreach ($rows as $r) {
                $n += $this->deleteObject($bucket, $r['object_key']) ? 1 : 0;
                $after = $r['object_key'];
            }
        } while (count($rows) === 500);
        return $n;
    }

    /**
     * Permanently removes every version under a prefix. Locked versions are kept.
     * @return array{removed:int, locked:int}
     */
    public function purgePrefix(string $bucket, string $prefix, bool $bypassGovernance = false): array
    {
        $removed = 0;
        $locked = 0;
        $after = '';
        $first = true;
        while (true) {
            $keys = $this->keysUnion($bucket, $prefix, $first ? null : $after, 200);
            if (!$keys) {
                break;
            }
            foreach ($keys as $k) {
                foreach ($this->versionsOf($bucket, $k) as $v) {
                    try {
                        $this->deleteVersion($bucket, $k, $v['version_id'], $bypassGovernance);
                        $removed++;
                    } catch (S3Error) {
                        $locked++;
                    }
                }
                $after = $k;
            }
            $first = false;
        }
        return ['removed' => $removed, 'locked' => $locked];
    }

    /** Distinct keys under a prefix that have any version, in byte order, after $after (exclusive). */
    private function keysUnion(string $bucket, string $prefix, ?string $after, int $limit): array
    {
        $lo = $after ?? $prefix;
        $op = $after === null ? '>=' : '>';
        $rows = $this->db->all(
            "SELECT object_key FROM objects WHERE bucket = ? AND object_key $op ? AND object_key < ?
             UNION SELECT object_key FROM object_versions WHERE bucket = ? AND object_key $op ? AND object_key < ?
             ORDER BY object_key LIMIT " . (int) $limit,
            [$bucket, $lo, $prefix . "\xFF", $bucket, $lo, $prefix . "\xFF"]
        );
        return array_column($rows, 'object_key');
    }

    /**
     * Lists keys in byte order, rolling keys up into common prefixes at the delimiter.
     * $after is exclusive: nothing <= $after is returned, and a common prefix equal to
     * $after is skipped as a whole.
     *
     * @return array{items: array<int, array{type:string, key:string, row?:array}>, truncated: bool}
     */
    public function list(string $bucket, string $prefix, string $delimiter, string $after, int $max): array
    {
        $items = [];
        if ($max <= 0) {
            return ['items' => [], 'truncated' => false];
        }
        $hi = $prefix . "\xFF";
        $lower = ($after !== '' && strcmp($after, $prefix) >= 0) ? $after : null;
        $lastPrefix = null;
        while (true) {
            if ($lower === null) {
                $rows = $this->db->all(
                    'SELECT * FROM objects WHERE bucket = ? AND object_key >= ? AND object_key < ? ORDER BY object_key LIMIT 1000',
                    [$bucket, $prefix, $hi]
                );
            } else {
                $rows = $this->db->all(
                    'SELECT * FROM objects WHERE bucket = ? AND object_key > ? AND object_key < ? ORDER BY object_key LIMIT 1000',
                    [$bucket, $lower, $hi]
                );
            }
            if (!$rows) {
                return ['items' => $items, 'truncated' => false];
            }
            $jumped = false;
            foreach ($rows as $row) {
                $key = $row['object_key'];
                if ($delimiter !== '') {
                    $pos = strpos($key, $delimiter, strlen($prefix));
                    if ($pos !== false) {
                        $cp = substr($key, 0, $pos + strlen($delimiter));
                        // Skip every key under this prefix in one jump.
                        $lower = $cp . "\xFF";
                        $jumped = true;
                        if ($cp !== $lastPrefix && ($after === '' || strcmp($cp, $after) > 0)) {
                            if (count($items) === $max) {
                                return ['items' => $items, 'truncated' => true];
                            }
                            $items[] = ['type' => 'prefix', 'key' => $cp];
                            $lastPrefix = $cp;
                        }
                        break;
                    }
                }
                if (count($items) === $max) {
                    return ['items' => $items, 'truncated' => true];
                }
                $items[] = ['type' => 'object', 'key' => $key, 'row' => $row];
                $lower = $key;
            }
            if (!$jumped && count($rows) < 1000) {
                return ['items' => $items, 'truncated' => false];
            }
        }
    }

    /**
     * Lists every version and delete marker, key by key in byte order and newest first
     * within a key. Paging follows S3: ($keyMarker, $vidMarker) is the last version
     * returned; with only $keyMarker, listing resumes after that whole key.
     *
     * @return array{items: array<int, array{type:string, key:string, row?:array}>, truncated: bool}
     */
    public function listVersions(string $bucket, string $prefix, string $delimiter, string $keyMarker, string $vidMarker, int $max): array
    {
        $items = [];
        if ($max <= 0) {
            return ['items' => [], 'truncated' => false];
        }
        $lower = null;
        if ($keyMarker !== '') {
            $lower = $keyMarker;
            if ($vidMarker !== '') {
                $rest = $this->versionsOf($bucket, $keyMarker);
                $found = false;
                foreach ($rest as $v) {
                    if ($found) {
                        if (count($items) === $max) {
                            return ['items' => $items, 'truncated' => true];
                        }
                        $items[] = ['type' => 'version', 'key' => $keyMarker, 'row' => $v];
                    } elseif ($v['version_id'] === $vidMarker) {
                        $found = true;
                    }
                }
                if (!$found) {
                    throw new S3Error('InvalidArgument', 'Invalid version id specified');
                }
            }
        }
        if ($lower !== null && strcmp($lower, $prefix) < 0) {
            $lower = null;
        }
        $lastPrefix = null;
        while (true) {
            $keys = $this->keysUnion($bucket, $prefix, $lower, 1000);
            if (!$keys) {
                return ['items' => $items, 'truncated' => false];
            }
            $jumped = false;
            $fetched = [];
            foreach ($keys as $i => $key) {
                if ($delimiter !== '') {
                    $pos = strpos($key, $delimiter, strlen($prefix));
                    if ($pos !== false) {
                        $cp = substr($key, 0, $pos + strlen($delimiter));
                        $lower = $cp . "\xFF";
                        $jumped = true;
                        if ($cp !== $lastPrefix && ($keyMarker === '' || strcmp($cp, $keyMarker) > 0)) {
                            if (count($items) === $max) {
                                return ['items' => $items, 'truncated' => true];
                            }
                            $items[] = ['type' => 'prefix', 'key' => $cp];
                            $lastPrefix = $cp;
                        }
                        break;
                    }
                }
                if (!array_key_exists($key, $fetched)) {
                    // Fetch this key's versions with those of the keys the loop reaches next:
                    // up to the next one rolled into a common prefix, and no more than can
                    // still fit in the page (every key has at least one version).
                    $batch = [];
                    $need = min(100, $max - count($items) + 1);
                    for ($j = $i; $j < count($keys) && count($batch) < $need; $j++) {
                        if ($delimiter !== '' && strpos($keys[$j], $delimiter, strlen($prefix)) !== false) {
                            break;
                        }
                        $batch[] = $keys[$j];
                    }
                    $fetched = $this->versionsOfMany($bucket, $batch);
                }
                foreach ($fetched[$key] as $v) {
                    if (count($items) === $max) {
                        return ['items' => $items, 'truncated' => true];
                    }
                    $items[] = ['type' => 'version', 'key' => $key, 'row' => $v];
                }
                $lower = $key;
            }
            if (!$jumped && count($keys) < 1000) {
                return ['items' => $items, 'truncated' => false];
            }
        }
    }

    // ------------------------------------------------------------ replication

    /** @return array<int, array{id:string, prefix:string, target:string, delete_marker:bool}> enabled rules */
    public function replicationRules(array $bucket): array
    {
        $cfg = json_decode((string) ($bucket['replication'] ?? ''), true);
        $out = [];
        foreach ((array) ($cfg['rules'] ?? []) as $r) {
            if (($r['status'] ?? '') === 'Enabled') {
                $out[] = $r;
            }
        }
        return $out;
    }

    /** Queues a new version for each matching replication rule. Call inside the write transaction. */
    private function enqueueReplication(array $bucket, string $key, string $vid, bool $marker, array $tags = []): bool
    {
        $queued = false;
        $targets = [];
        foreach ($this->replicationRules($bucket) as $r) {
            if (!str_starts_with($key, (string) ($r['prefix'] ?? '')) || ($marker && empty($r['delete_marker']))
                || (!$marker && !empty($r['tags']) && !Tags::match($r['tags'], $tags))) {
                continue;
            }
            $targets[$r['target']] = true;
        }
        foreach (array_keys($targets) as $t) {
            $this->db->run(
                'INSERT INTO repl_queue (bucket, object_key, version_id, target, attempts, next_at, last_error, created_at) VALUES (?, ?, ?, ?, 0, 0, ?, ?)',
                [$bucket['name'], $key, $vid, $t, '', time()]
            );
            $queued = true;
        }
        return $queued;
    }

    public function setReplStatus(string $bucket, string $key, string $vid, string $status): void
    {
        foreach (['objects', 'object_versions'] as $t) {
            $this->db->run("UPDATE $t SET repl_status = ? WHERE bucket = ? AND object_key = ? AND version_id = ?", [$status, $bucket, $key, $vid]);
        }
    }

    // ------------------------------------------------------------ multipart

    public function createUpload(string $bucket, string $key, string $contentType, array $headers, array $meta, string $acl, array $extra = []): string
    {
        $id = bin2hex(random_bytes(24));
        $this->db->run(
            'INSERT INTO uploads (id, bucket, object_key, content_type, headers, meta, acl, created_at, extra) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
            [$id, $bucket, $key, $contentType, json_encode((object) $headers), json_encode((object) $meta), $acl, time(), json_encode((object) $extra)]
        );
        return $id;
    }

    public function upload(string $id, string $bucket, string $key): array
    {
        $u = $this->db->one('SELECT * FROM uploads WHERE id = ?', [$id]);
        if (!$u || $u['bucket'] !== $bucket || $u['object_key'] !== $key) {
            throw new S3Error('NoSuchUpload', 'The specified multipart upload does not exist.');
        }
        $u['extra'] = json_decode((string) ($u['extra'] ?? ''), true) ?: [];
        return $u;
    }

    public function putPart(string $uploadId, int $n, string $blob, int $size, string $etag, string $dataKey = '', string $contentHash = ''): void
    {
        $old = $this->db->tx(function () use ($uploadId, $n, $blob, $size, $etag, $dataKey, $contentHash) {
            $prev = $this->db->one('SELECT blob_id FROM parts WHERE upload_id = ? AND part_number = ?' . $this->db->forUpdate(), [$uploadId, $n]);
            if ($prev) {
                $this->db->run('DELETE FROM parts WHERE upload_id = ? AND part_number = ?', [$uploadId, $n]);
            }
            $this->db->run(
                'INSERT INTO parts (upload_id, part_number, blob_id, size, etag, modified_at, data_key, content_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
                [$uploadId, $n, $blob, $size, $etag, time(), $dataKey, $contentHash]
            );
            return $prev['blob_id'] ?? null;
        });
        if ($old !== null) {
            $this->deleteBlob($old);
        }
    }

    public function parts(string $uploadId): array
    {
        return $this->db->all('SELECT * FROM parts WHERE upload_id = ? ORDER BY part_number', [$uploadId]);
    }

    public function abortUpload(string $id): void
    {
        $blobs = $this->db->tx(function () use ($id) {
            $rows = $this->db->all('SELECT blob_id FROM parts WHERE upload_id = ?' . $this->db->forUpdate(), [$id]);
            $this->db->run('DELETE FROM parts WHERE upload_id = ?', [$id]);
            $this->db->run('DELETE FROM uploads WHERE id = ?', [$id]);
            return array_column($rows, 'blob_id');
        });
        foreach ($blobs as $b) {
            $this->deleteBlob($b);
        }
    }

    public function uploads(string $bucket, string $prefix): array
    {
        return $this->db->all(
            'SELECT * FROM uploads WHERE bucket = ? AND object_key >= ? AND object_key < ? ORDER BY object_key, created_at LIMIT 1000',
            [$bucket, $prefix, $prefix . "\xFF"]
        );
    }

    // ---------------------------------------------------------- access keys

    /**
     * An enabled key, with its secret opened. Secrets are stored sealed with the master
     * key (when there is one), so a copy of the database alone does not give working keys.
     */
    public function accessKey(string $ak): ?array
    {
        $row = $this->db->one('SELECT * FROM access_keys WHERE access_key = ? AND enabled = 1', [$ak]);
        if ($row) {
            try {
                $row['secret_key'] = Crypto::openSecret((string) $row['secret_key']);
            } catch (\RuntimeException $e) {
                error_log('[s3store] cannot open the secret of access key ' . $ak . ': ' . $e->getMessage());
                return null;
            }
        }
        return $row;
    }

    /**
     * Seals any access-key secrets still stored in plain text. A secret longer than 62
     * characters (only possible if one was put in the database by hand) is left as it is,
     * because sealed it would not fit the 128-character column on MySQL.
     * @return int keys sealed
     */
    public function sealAccessKeys(): int
    {
        $n = 0;
        foreach ($this->db->all('SELECT access_key, secret_key FROM access_keys') as $k) {
            $s = (string) $k['secret_key'];
            if (!str_starts_with($s, 'enc1:') && ($sealed = Crypto::sealSecret($s)) !== $s && strlen($sealed) <= 128) {
                $n += $this->db->run('UPDATE access_keys SET secret_key = ? WHERE access_key = ? AND secret_key = ?', [$sealed, $k['access_key'], $s]);
            }
        }
        return $n;
    }

    public static function newAccessKey(): string
    {
        $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
        $s = '';
        for ($i = 0; $i < 20; $i++) {
            $s .= $alphabet[random_int(0, 35)];
        }
        return $s;
    }

    public static function newSecretKey(): string
    {
        return substr(strtr(base64_encode(random_bytes(30)), '+/', 'AB'), 0, 40);
    }

    public function createKey(string $name, bool $admin, string $buckets, bool $readonly): array
    {
        $ak = self::newAccessKey();
        $sk = self::newSecretKey();
        $this->db->run(
            'INSERT INTO access_keys (access_key, secret_key, name, is_admin, buckets, readonly, enabled, created_at) VALUES (?, ?, ?, ?, ?, ?, 1, ?)',
            [$ak, Crypto::sealSecret($sk), $name, $admin ? 1 : 0, $buckets === '' ? '*' : $buckets, $readonly ? 1 : 0, time()]
        );
        return ['access_key' => $ak, 'secret_key' => $sk];
    }
}
