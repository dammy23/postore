<?php
declare(strict_types=1);

namespace S3Store;

/**
 * Server-side encryption (SSE-S3 style).
 *
 * Every blob gets its own random 256-bit data key. The data key is stored in the
 * database wrapped (AES-256-GCM) with the master key, which lives in a file outside
 * the data directory. A blob is a run of 64 KiB plaintext segments, each sealed with
 * AES-256-GCM; the nonce is the segment index and the authenticated data marks the
 * last segment, so segments cannot be reordered, dropped or truncated unnoticed.
 * Fixed-size segments let a ranged GET decrypt only the segments it needs.
 */
final class Crypto
{
    public const SEG = 65536;
    public const TAG = 16;
    private const CIPHER = 'aes-256-gcm';

    private static ?string $master = null;
    public static ?string $keyFile = null;

    public static function available(): bool
    {
        return function_exists('openssl_encrypt') && in_array(self::CIPHER, openssl_get_cipher_methods(), true);
    }

    /** The current master key (first line of the key file). */
    public static function masterKey(): string
    {
        return self::masterKeys()[0];
    }

    /**
     * Every master key in the file: the first is current, later lines are older keys
     * still accepted for unwrapping while `key:rotate-master` re-wraps data keys.
     * @return string[]
     */
    public static function masterKeys(): array
    {
        static $keys = null;
        if ($keys !== null && self::$master === 'loaded') {
            return $keys;
        }
        $file = self::$keyFile;
        $keys = self::parseKeys(($file !== null && is_file($file)) ? (string) file_get_contents($file) : '');
        if (!$keys) {
            throw new \RuntimeException('Encryption master key not found or invalid at ' . ($file ?? '(not set)')
                . '. Run php bin/s3store.php install to create it, or restore it from your backup.');
        }
        self::$master = 'loaded';
        return $keys;
    }

    /** Forgets cached keys (after the key file changed). */
    public static function reload(): void
    {
        self::$master = null;
    }

    /**
     * The keys in a key file's text: one 64-character hex key per line, current first.
     * @return string[] raw 32-byte keys
     */
    public static function parseKeys(#[\SensitiveParameter] string $text): array
    {
        $keys = [];
        foreach (preg_split('/\R/', trim($text)) ?: [] as $l) {
            if (preg_match('/^[0-9a-f]{64}$/', trim($l))) {
                $keys[] = (string) hex2bin(trim($l));
            }
        }
        return $keys;
    }

    /** Creates the master key file if it does not exist. Returns true if it was created. */
    public static function createMasterKey(string $file): bool
    {
        if (is_file($file)) {
            return false;
        }
        $old = umask(0077);
        try {
            self::writeNewFile($file, bin2hex(random_bytes(32)) . "\n");
        } finally {
            umask($old);
        }
        return true;
    }

    /**
     * Replaces the key file with $keys (raw, current first) without ever leaving a damaged
     * file in place: the old file is first copied to $backup, and the new text is written
     * to a temporary file, flushed to disk and read back before it is renamed over the old
     * one. On any failure this throws and the key file is left as it was.
     * @param string[] $keys
     */
    public static function writeKeyFile(string $file, #[\SensitiveParameter] array $keys, string $backup): void
    {
        if (!$keys || array_filter($keys, static fn ($k) => strlen($k) !== 32)) {
            throw new \RuntimeException('Refusing to write a key file without valid keys');
        }
        $text = implode("\n", array_map('bin2hex', $keys)) . "\n";
        $old = umask(0077);
        $tmp = $file . '.tmp-' . bin2hex(random_bytes(4));
        try {
            $current = @file_get_contents($file);
            if ($current === false || !self::parseKeys($current)) {
                throw new \RuntimeException("Cannot read the current key file $file");
            }
            self::writeNewFile($backup, $current);
            self::writeNewFile($tmp, $text);
            if (self::parseKeys((string) file_get_contents($tmp)) !== $keys) {
                throw new \RuntimeException("The new key file did not read back correctly ($tmp)");
            }
            if (!@rename($tmp, $file)) {
                throw new \RuntimeException("Cannot replace $file");
            }
        } finally {
            umask($old);
            if (is_file($tmp)) {
                @unlink($tmp);
            }
        }
        self::reload();
        if (self::masterKeys() !== $keys) {
            throw new \RuntimeException("$file does not hold the expected keys after writing it. Restore it from $backup.");
        }
    }

    /** Writes $data to a file that must not exist yet, flushes it to disk and checks it reads back the same. */
    private static function writeNewFile(string $path, #[\SensitiveParameter] string $data): void
    {
        $fh = @fopen($path, 'xb');
        if ($fh === false) {
            throw new \RuntimeException('Cannot create ' . $path);
        }
        $ok = @fwrite($fh, $data) === strlen($data) && fflush($fh) && @fsync($fh);
        $ok = fclose($fh) && $ok;
        @chmod($path, 0600);
        if (!$ok || @file_get_contents($path) !== $data) {
            @unlink($path);
            throw new \RuntimeException("Could not write $path completely. Is the disk full or the account over its quota?");
        }
    }

    /**
     * A new random data key, wrapped with the master key, or with $wrapKey (a
     * customer-provided SSE-C key, which is never stored).
     * @return array{0:string,1:string} plaintext data key, wrapped form for the database
     */
    public static function newDataKey(#[\SensitiveParameter] ?string $wrapKey = null): array
    {
        $k = random_bytes(32);
        return [$k, self::wrap($k, $wrapKey ?? self::masterKey())];
    }

    public static function wrap(#[\SensitiveParameter] string $dataKey, #[\SensitiveParameter] string $wrapKey): string
    {
        $n = random_bytes(12);
        $tag = '';
        $c = openssl_encrypt($dataKey, self::CIPHER, $wrapKey, OPENSSL_RAW_DATA, $n, $tag, 's3s-key-v1');
        if ($c === false) {
            throw new \RuntimeException('Key wrapping failed');
        }
        return 'v1:' . base64_encode($n . $c . $tag);
    }

    /** Encrypts a short secret (a remote store's key) for the database, when a master key exists. */
    public static function sealSecret(#[\SensitiveParameter] string $plain): string
    {
        if ($plain === '' || !self::available() || self::$keyFile === null || !is_file(self::$keyFile)) {
            return $plain;
        }
        $n = random_bytes(12);
        $tag = '';
        $c = openssl_encrypt($plain, self::CIPHER, self::masterKey(), OPENSSL_RAW_DATA, $n, $tag, 's3s-secret-v1');
        return 'enc1:' . base64_encode($n . $c . $tag);
    }

    public static function openSecret(#[\SensitiveParameter] string $stored): string
    {
        if (!str_starts_with($stored, 'enc1:')) {
            return $stored;
        }
        $raw = (string) base64_decode(substr($stored, 5), true);
        $p = false;
        foreach (self::masterKeys() as $mk) {
            $p = openssl_decrypt(substr($raw, 12, -self::TAG), self::CIPHER, $mk, OPENSSL_RAW_DATA, substr($raw, 0, 12), substr($raw, -self::TAG), 's3s-secret-v1');
            if ($p !== false) {
                break;
            }
        }
        if ($p === false) {
            throw new \RuntimeException('Cannot decrypt a stored secret: wrong master key?');
        }
        return $p;
    }

    /** Unwraps a data key with $wrapKey (SSE-C) or any master key in the key file. */
    public static function unwrap(string $wrapped, #[\SensitiveParameter] ?string $wrapKey = null): string
    {
        $raw = str_starts_with($wrapped, 'v1:') ? base64_decode(substr($wrapped, 3), true) : false;
        if ($raw === false || strlen($raw) !== 12 + 32 + self::TAG) {
            throw new \RuntimeException('Malformed wrapped key');
        }
        foreach ($wrapKey !== null ? [$wrapKey] : self::masterKeys() as $mk) {
            $k = openssl_decrypt(substr($raw, 12, 32), self::CIPHER, $mk, OPENSSL_RAW_DATA, substr($raw, 0, 12), substr($raw, -self::TAG), 's3s-key-v1');
            if ($k !== false) {
                return $k;
            }
        }
        throw new \RuntimeException('Cannot unwrap data key: wrong key?');
    }

    private static function nonce(int $i): string
    {
        return "\0\0\0\0" . pack('J', $i);
    }

    private static function aad(int $i, bool $last): string
    {
        return pack('J', $i) . ($last ? "\1" : "\0");
    }

    public static function seal(#[\SensitiveParameter] string $key, int $i, bool $last, string $plain): string
    {
        $tag = '';
        $c = openssl_encrypt($plain, self::CIPHER, $key, OPENSSL_RAW_DATA, self::nonce($i), $tag, self::aad($i, $last));
        if ($c === false) {
            throw new \RuntimeException('Encryption failed');
        }
        return $c . $tag;
    }

    public static function open(#[\SensitiveParameter] string $key, int $i, bool $last, string $sealed): string
    {
        if (strlen($sealed) < self::TAG) {
            throw new \RuntimeException('Encrypted object is truncated');
        }
        $p = openssl_decrypt(substr($sealed, 0, -self::TAG), self::CIPHER, $key, OPENSSL_RAW_DATA, self::nonce($i), substr($sealed, -self::TAG), self::aad($i, $last));
        if ($p === false) {
            throw new \RuntimeException('Encrypted object failed its integrity check');
        }
        return $p;
    }

    public static function segments(int $size): int
    {
        return $size === 0 ? 1 : intdiv($size + self::SEG - 1, self::SEG);
    }

    /**
     * Yields the plaintext of bytes [$start, $start + $len) of an encrypted blob.
     * @return \Generator<string>
     */
    public static function readRange(string $path, #[\SensitiveParameter] string $key, int $size, int $start, int $len): \Generator
    {
        $len = min($len, $size - $start);
        if ($len <= 0) {
            return;
        }
        $fh = fopen($path, 'rb');
        if ($fh === false) {
            throw new \RuntimeException('Cannot open blob');
        }
        try {
            $n = self::segments($size);
            $i = intdiv($start, self::SEG);
            fseek($fh, $i * (self::SEG + self::TAG));
            $skip = $start - $i * self::SEG;
            while ($len > 0) {
                $plainLen = min(self::SEG, $size - $i * self::SEG);
                $sealed = '';
                $want = $plainLen + self::TAG;
                while (strlen($sealed) < $want) {
                    $buf = fread($fh, $want - strlen($sealed));
                    if ($buf === false || $buf === '') {
                        break;
                    }
                    $sealed .= $buf;
                }
                $plain = self::open($key, $i, $i === $n - 1, $sealed);
                $piece = substr($plain, $skip, $len);
                $skip = 0;
                $len -= strlen($piece);
                $i++;
                yield $piece;
            }
        } finally {
            fclose($fh);
        }
    }
}
