<?php
declare(strict_types=1);

namespace S3Store;

/**
 * Metadata store: MySQL/MariaDB (recommended on cPanel) or SQLite. Object bytes
 * live in plain files; this holds names, sizes and keys.
 *
 * Keys are stored as binary strings so both engines sort them byte by byte,
 * which is the order S3 listing requires.
 */
final class Db
{
    private const SCHEMA_VERSION = 3;

    public readonly \PDO $pdo;
    public readonly string $driver;

    public function __construct(array $config, string $dataDir)
    {
        $db = $config['db'] ?? ['driver' => 'sqlite'];
        $this->driver = $db['driver'] ?? 'sqlite';
        $opts = [
            \PDO::ATTR_ERRMODE => \PDO::ERRMODE_EXCEPTION,
            \PDO::ATTR_DEFAULT_FETCH_MODE => \PDO::FETCH_ASSOC,
        ];
        if ($this->driver === 'mysql') {
            $dsn = 'mysql:host=' . ($db['host'] ?? 'localhost')
                . (isset($db['port']) ? ';port=' . (int) $db['port'] : '')
                . (isset($db['socket']) ? ';unix_socket=' . $db['socket'] : '')
                . ';dbname=' . $db['name'] . ';charset=utf8mb4';
            $opts[\PDO::ATTR_EMULATE_PREPARES] = false;
            $opts[\PDO::ATTR_STRINGIFY_FETCHES] = true;
            $this->pdo = new \PDO($dsn, $db['user'], $db['password'] ?? '', $opts);
            $this->pdo->exec("SET SESSION sql_mode = 'STRICT_ALL_TABLES,NO_ZERO_DATE,NO_ENGINE_SUBSTITUTION'");
            $this->pdo->exec('SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED');
        } elseif ($this->driver === 'sqlite') {
            $file = $db['file'] ?? $dataDir . '/meta.sqlite';
            $new = !is_file($file);
            $this->pdo = new \PDO('sqlite:' . $file, null, null, $opts);
            $this->pdo->exec('PRAGMA busy_timeout = 15000');
            if ($new) {
                @chmod($file, 0600);
            }
        } else {
            throw new \RuntimeException('Unknown db driver ' . $this->driver . '; use mysql or sqlite');
        }
        $this->migrateIfNeeded($dataDir);
    }

    /** Creates tables once; a marker file avoids a schema check on every request. */
    private function migrateIfNeeded(string $dataDir): void
    {
        $marker = $dataDir . '/.schema-' . $this->driver . '-v' . self::SCHEMA_VERSION;
        if (is_file($marker)) {
            return;
        }
        $this->migrate();
        @touch($marker);
    }

    public function migrate(): void
    {
        foreach ($this->driver === 'mysql' ? $this->mysqlSchema() : $this->sqliteSchema() as $sql) {
            $this->pdo->exec($sql);
        }
        // Version 2 columns, added in place to databases created by version 1.
        $my = $this->driver === 'mysql';
        $add = [
            'buckets' => [
                'versioning' => "VARCHAR(16) NOT NULL DEFAULT ''",
                'lock_enabled' => 'INTEGER NOT NULL DEFAULT 0',
                'lock_config' => "VARCHAR(255) NOT NULL DEFAULT ''",
                'encryption' => "VARCHAR(16) NOT NULL DEFAULT ''",
                'lifecycle' => 'TEXT NULL',
                'replication' => 'TEXT NULL',
                'tags' => 'TEXT NULL',
                'notification' => 'TEXT NULL',
            ],
            'objects' => self::VERSION_COLUMNS,
            'object_versions' => ['tags' => 'TEXT NULL', 'content_hash' => "VARCHAR(64) NOT NULL DEFAULT ''", 'ssec_md5' => "VARCHAR(32) NOT NULL DEFAULT ''"],
            'parts' => ['data_key' => "VARCHAR(255) NOT NULL DEFAULT ''", 'content_hash' => "VARCHAR(64) NOT NULL DEFAULT ''"],
            'uploads' => ['extra' => 'TEXT NULL'],
            'access_keys' => ['policy' => 'TEXT NULL', 'replication_peer' => 'INTEGER NOT NULL DEFAULT 0'],
        ];
        foreach ($add as $table => $cols) {
            $have = $my
                ? array_column($this->all('SHOW COLUMNS FROM ' . $table), 'Field')
                : array_column($this->all('PRAGMA table_info(' . $table . ')'), 'name');
            foreach ($cols as $name => $type) {
                if (!in_array($name, $have, true)) {
                    $this->pdo->exec("ALTER TABLE $table ADD COLUMN $name " . ($my ? str_replace('INTEGER', 'BIGINT', $type) : $type));
                }
            }
        }
    }

    /** Columns shared by current objects and older versions. */
    private const VERSION_COLUMNS = [
        'version_id' => "VARCHAR(64) NOT NULL DEFAULT 'null'",
        'seq' => 'INTEGER NOT NULL DEFAULT 0',
        'sse' => "VARCHAR(16) NOT NULL DEFAULT ''",
        'data_key' => "VARCHAR(255) NOT NULL DEFAULT ''",
        'lock_mode' => "VARCHAR(16) NOT NULL DEFAULT ''",
        'lock_until' => 'INTEGER NOT NULL DEFAULT 0',
        'legal_hold' => 'INTEGER NOT NULL DEFAULT 0',
        'repl_status' => "VARCHAR(16) NOT NULL DEFAULT ''",
        'tags' => 'TEXT NULL',
        'content_hash' => "VARCHAR(64) NOT NULL DEFAULT ''",
        'ssec_md5' => "VARCHAR(32) NOT NULL DEFAULT ''",
    ];

    private function mysqlSchema(): array
    {
        $t = 'ENGINE=InnoDB DEFAULT CHARSET=utf8mb4';
        return [
            "CREATE TABLE IF NOT EXISTS buckets (
                name VARBINARY(63) NOT NULL PRIMARY KEY,
                created_at BIGINT NOT NULL,
                policy VARCHAR(16) NOT NULL DEFAULT 'none'
            ) $t",
            "CREATE TABLE IF NOT EXISTS objects (
                bucket VARBINARY(63) NOT NULL,
                object_key VARBINARY(1024) NOT NULL,
                blob_id CHAR(32) NOT NULL,
                size BIGINT NOT NULL,
                etag VARCHAR(48) NOT NULL,
                content_type VARCHAR(255) NOT NULL,
                headers TEXT NOT NULL,
                meta TEXT NOT NULL,
                acl VARCHAR(16) NOT NULL DEFAULT 'private',
                modified_at BIGINT NOT NULL,
                PRIMARY KEY (bucket, object_key)
            ) $t",
            "CREATE TABLE IF NOT EXISTS uploads (
                id VARCHAR(64) NOT NULL PRIMARY KEY,
                bucket VARBINARY(63) NOT NULL,
                object_key VARBINARY(1024) NOT NULL,
                content_type VARCHAR(255) NOT NULL,
                headers TEXT NOT NULL,
                meta TEXT NOT NULL,
                acl VARCHAR(16) NOT NULL DEFAULT 'private',
                created_at BIGINT NOT NULL,
                KEY uploads_bucket (bucket, object_key(255))
            ) $t",
            "CREATE TABLE IF NOT EXISTS parts (
                upload_id VARCHAR(64) NOT NULL,
                part_number INT NOT NULL,
                blob_id CHAR(32) NOT NULL,
                size BIGINT NOT NULL,
                etag VARCHAR(48) NOT NULL,
                modified_at BIGINT NOT NULL,
                PRIMARY KEY (upload_id, part_number)
            ) $t",
            "CREATE TABLE IF NOT EXISTS access_keys (
                access_key VARCHAR(64) NOT NULL PRIMARY KEY,
                secret_key VARCHAR(128) NOT NULL,
                name VARCHAR(255) NOT NULL DEFAULT '',
                is_admin TINYINT NOT NULL DEFAULT 0,
                buckets TEXT NOT NULL,
                readonly TINYINT NOT NULL DEFAULT 0,
                enabled TINYINT NOT NULL DEFAULT 1,
                created_at BIGINT NOT NULL
            ) $t",
            "CREATE TABLE IF NOT EXISTS login_attempts (
                ip VARCHAR(64) NOT NULL PRIMARY KEY,
                failures INT NOT NULL,
                first_at BIGINT NOT NULL
            ) $t",
            "CREATE TABLE IF NOT EXISTS object_versions (
                bucket VARBINARY(63) NOT NULL,
                object_key VARBINARY(1024) NOT NULL,
                version_id VARCHAR(64) NOT NULL,
                seq BIGINT NOT NULL,
                is_delete_marker TINYINT NOT NULL DEFAULT 0,
                blob_id VARCHAR(32) NOT NULL DEFAULT '',
                size BIGINT NOT NULL DEFAULT 0,
                etag VARCHAR(48) NOT NULL DEFAULT '',
                content_type VARCHAR(255) NOT NULL DEFAULT '',
                headers TEXT NOT NULL,
                meta TEXT NOT NULL,
                acl VARCHAR(16) NOT NULL DEFAULT 'private',
                modified_at BIGINT NOT NULL,
                noncurrent_at BIGINT NOT NULL DEFAULT 0,
                sse VARCHAR(16) NOT NULL DEFAULT '',
                data_key VARCHAR(255) NOT NULL DEFAULT '',
                lock_mode VARCHAR(16) NOT NULL DEFAULT '',
                lock_until BIGINT NOT NULL DEFAULT 0,
                legal_hold TINYINT NOT NULL DEFAULT 0,
                repl_status VARCHAR(16) NOT NULL DEFAULT '',
                PRIMARY KEY (bucket, object_key, version_id),
                KEY versions_seq (bucket, object_key(255), seq)
            ) $t",
            "CREATE TABLE IF NOT EXISTS replication_targets (
                id VARCHAR(32) NOT NULL PRIMARY KEY,
                endpoint VARCHAR(255) NOT NULL,
                region VARCHAR(64) NOT NULL,
                bucket VARCHAR(63) NOT NULL,
                access_key VARCHAR(128) NOT NULL,
                secret_key VARCHAR(255) NOT NULL,
                created_at BIGINT NOT NULL
            ) $t",
            "CREATE TABLE IF NOT EXISTS repl_queue (
                id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
                bucket VARBINARY(63) NOT NULL,
                object_key VARBINARY(1024) NOT NULL,
                version_id VARCHAR(64) NOT NULL,
                target VARCHAR(32) NOT NULL,
                attempts INT NOT NULL DEFAULT 0,
                next_at BIGINT NOT NULL,
                last_error VARCHAR(255) NOT NULL DEFAULT '',
                created_at BIGINT NOT NULL,
                KEY repl_next (next_at)
            ) $t",
            "CREATE TABLE IF NOT EXISTS event_targets (
                id VARCHAR(32) NOT NULL PRIMARY KEY,
                endpoint VARCHAR(512) NOT NULL,
                auth_token VARCHAR(255) NOT NULL DEFAULT '',
                created_at BIGINT NOT NULL
            ) $t",
            "CREATE TABLE IF NOT EXISTS event_queue (
                id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
                target VARCHAR(32) NOT NULL,
                payload MEDIUMTEXT NOT NULL,
                attempts INT NOT NULL DEFAULT 0,
                next_at BIGINT NOT NULL,
                last_error VARCHAR(255) NOT NULL DEFAULT '',
                created_at BIGINT NOT NULL,
                KEY event_next (next_at)
            ) $t",
        ];
    }

    private function sqliteSchema(): array
    {
        return [
            "CREATE TABLE IF NOT EXISTS buckets (name TEXT PRIMARY KEY, created_at INTEGER NOT NULL, policy TEXT NOT NULL DEFAULT 'none')",
            "CREATE TABLE IF NOT EXISTS objects (bucket TEXT NOT NULL, object_key TEXT NOT NULL, blob_id TEXT NOT NULL, size INTEGER NOT NULL,
                etag TEXT NOT NULL, content_type TEXT NOT NULL, headers TEXT NOT NULL DEFAULT '{}', meta TEXT NOT NULL DEFAULT '{}',
                acl TEXT NOT NULL DEFAULT 'private', modified_at INTEGER NOT NULL, PRIMARY KEY (bucket, object_key))",
            "CREATE TABLE IF NOT EXISTS uploads (id TEXT PRIMARY KEY, bucket TEXT NOT NULL, object_key TEXT NOT NULL, content_type TEXT NOT NULL,
                headers TEXT NOT NULL DEFAULT '{}', meta TEXT NOT NULL DEFAULT '{}', acl TEXT NOT NULL DEFAULT 'private', created_at INTEGER NOT NULL)",
            'CREATE INDEX IF NOT EXISTS uploads_bucket ON uploads (bucket, object_key)',
            'CREATE TABLE IF NOT EXISTS parts (upload_id TEXT NOT NULL, part_number INTEGER NOT NULL, blob_id TEXT NOT NULL, size INTEGER NOT NULL,
                etag TEXT NOT NULL, modified_at INTEGER NOT NULL, PRIMARY KEY (upload_id, part_number))',
            "CREATE TABLE IF NOT EXISTS access_keys (access_key TEXT PRIMARY KEY, secret_key TEXT NOT NULL, name TEXT NOT NULL DEFAULT '',
                is_admin INTEGER NOT NULL DEFAULT 0, buckets TEXT NOT NULL DEFAULT '*', readonly INTEGER NOT NULL DEFAULT 0,
                enabled INTEGER NOT NULL DEFAULT 1, created_at INTEGER NOT NULL)",
            'CREATE TABLE IF NOT EXISTS login_attempts (ip TEXT PRIMARY KEY, failures INTEGER NOT NULL, first_at INTEGER NOT NULL)',
            "CREATE TABLE IF NOT EXISTS object_versions (bucket TEXT NOT NULL, object_key TEXT NOT NULL, version_id TEXT NOT NULL,
                seq INTEGER NOT NULL, is_delete_marker INTEGER NOT NULL DEFAULT 0, blob_id TEXT NOT NULL DEFAULT '', size INTEGER NOT NULL DEFAULT 0,
                etag TEXT NOT NULL DEFAULT '', content_type TEXT NOT NULL DEFAULT '', headers TEXT NOT NULL DEFAULT '{}', meta TEXT NOT NULL DEFAULT '{}',
                acl TEXT NOT NULL DEFAULT 'private', modified_at INTEGER NOT NULL, noncurrent_at INTEGER NOT NULL DEFAULT 0,
                sse TEXT NOT NULL DEFAULT '', data_key TEXT NOT NULL DEFAULT '', lock_mode TEXT NOT NULL DEFAULT '', lock_until INTEGER NOT NULL DEFAULT 0,
                legal_hold INTEGER NOT NULL DEFAULT 0, repl_status TEXT NOT NULL DEFAULT '', PRIMARY KEY (bucket, object_key, version_id))",
            'CREATE INDEX IF NOT EXISTS versions_seq ON object_versions (bucket, object_key, seq)',
            'CREATE TABLE IF NOT EXISTS replication_targets (id TEXT PRIMARY KEY, endpoint TEXT NOT NULL, region TEXT NOT NULL, bucket TEXT NOT NULL,
                access_key TEXT NOT NULL, secret_key TEXT NOT NULL, created_at INTEGER NOT NULL)',
            "CREATE TABLE IF NOT EXISTS repl_queue (id INTEGER PRIMARY KEY AUTOINCREMENT, bucket TEXT NOT NULL, object_key TEXT NOT NULL,
                version_id TEXT NOT NULL, target TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, next_at INTEGER NOT NULL,
                last_error TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL)",
            'CREATE INDEX IF NOT EXISTS repl_next ON repl_queue (next_at)',
            "CREATE TABLE IF NOT EXISTS event_targets (id TEXT PRIMARY KEY, endpoint TEXT NOT NULL, auth_token TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL)",
            "CREATE TABLE IF NOT EXISTS event_queue (id INTEGER PRIMARY KEY AUTOINCREMENT, target TEXT NOT NULL, payload TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0, next_at INTEGER NOT NULL, last_error TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL)",
            'CREATE INDEX IF NOT EXISTS event_next ON event_queue (next_at)',
        ];
    }

    /** " FOR UPDATE" on MySQL, so a read inside tx() locks the row it will replace. */
    public function forUpdate(): string
    {
        return $this->driver === 'mysql' ? ' FOR UPDATE' : '';
    }

    /**
     * A shared row lock on MySQL/MariaDB: other shared locks may be held at once, FOR
     * UPDATE waits for them. SQLite needs none, as BEGIN IMMEDIATE runs writers one at a time.
     */
    public function shareLock(): string
    {
        return $this->driver === 'mysql' ? ' LOCK IN SHARE MODE' : '';
    }

    public function one(string $sql, array $args = []): ?array
    {
        $st = $this->pdo->prepare($sql);
        $st->execute($args);
        $row = $st->fetch();
        $st->closeCursor();
        return $row === false ? null : $row;
    }

    public function all(string $sql, array $args = []): array
    {
        $st = $this->pdo->prepare($sql);
        $st->execute($args);
        return $st->fetchAll();
    }

    public function run(string $sql, array $args = []): int
    {
        $st = $this->pdo->prepare($sql);
        $st->execute($args);
        return $st->rowCount();
    }

    /**
     * Runs $fn in a transaction while holding a named lock, so writers to one object key
     * take turns even when no row exists yet. SQLite's BEGIN IMMEDIATE already serialises writers.
     */
    public function locked(string $name, callable $fn): mixed
    {
        if ($this->driver !== 'mysql') {
            return $this->tx($fn);
        }
        $lock = 's3s:' . sha1($name);
        $got = $this->one('SELECT GET_LOCK(?, 30) AS ok', [$lock]);
        if ((int) ($got['ok'] ?? 0) !== 1) {
            throw new S3Error('SlowDown', 'Another request is changing this object. Please retry.');
        }
        try {
            return $this->tx($fn);
        } finally {
            $this->one('SELECT RELEASE_LOCK(?) AS ok', [$lock]);
        }
    }

    public function lastId(): int
    {
        return (int) $this->pdo->lastInsertId();
    }

    /**
     * SQL meaning "(c1, c2, ...) > (v1, v2, ...)", written out as ORs of ANDs so that
     * MySQL, MariaDB and SQLite all use the primary key for keyset paging.
     * @return array{0:string,1:array} condition and its parameters
     */
    public static function keysetAfter(array $cols, array $vals): array
    {
        $or = [];
        $params = [];
        foreach (array_values($cols) as $i => $col) {
            $and = [];
            for ($j = 0; $j < $i; $j++) {
                $and[] = $cols[$j] . ' = ?';
                $params[] = $vals[$j];
            }
            $and[] = $col . ' > ?';
            $params[] = $vals[$i];
            $or[] = '(' . implode(' AND ', $and) . ')';
        }
        return ['(' . implode(' OR ', $or) . ')', $params];
    }

    /**
     * Pages through $table in primary-key order, $size rows at a time, so a whole table
     * is never held in memory. Rows may be updated (not re-keyed) between pages.
     * @param string[] $pk primary-key columns, in index order
     * @return \Generator<int, array<int, array<string, mixed>>>
     */
    public function pages(string $table, array $pk, string $cols, string $where = '1 = 1', array $args = [], int $size = 500): \Generator
    {
        $after = null;
        do {
            [$cond, $params] = $after === null ? ['1 = 1', []] : self::keysetAfter($pk, $after);
            $rows = $this->all("SELECT $cols FROM $table WHERE ($where) AND $cond ORDER BY " . implode(', ', $pk) . " LIMIT $size", array_merge($args, $params));
            if ($rows) {
                yield $rows;
                $last = end($rows);
                $after = array_map(static fn ($c) => $last[$c], $pk);
            }
        } while (count($rows) === $size);
    }

    /** Runs $fn in a write transaction; retries once on a MySQL deadlock. */
    public function tx(callable $fn): mixed
    {
        for ($attempt = 1; ; $attempt++) {
            if ($this->driver === 'sqlite') {
                $this->pdo->exec('BEGIN IMMEDIATE');
            } else {
                $this->pdo->beginTransaction();
            }
            try {
                $r = $fn();
                $this->driver === 'sqlite' ? $this->pdo->exec('COMMIT') : $this->pdo->commit();
                return $r;
            } catch (\Throwable $e) {
                $this->driver === 'sqlite' ? $this->pdo->exec('ROLLBACK') : $this->pdo->rollBack();
                $deadlock = $e instanceof \PDOException && in_array((string) ($e->errorInfo[1] ?? ''), ['1213', '1205'], true);
                if (!$deadlock || $attempt >= 3) {
                    throw $e;
                }
            }
        }
    }
}
