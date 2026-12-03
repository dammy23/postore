<?php
declare(strict_types=1);

namespace S3Store;

/**
 * JSON audit log: one line per S3 API request (who, what, result), written when the
 * config sets 'audit_log' to a file path. Console form posts ("source": "console") and
 * admin commands run with bin/s3store.php ("source": "cli") are logged there too. The file is rotated when it reaches
 * 'audit_log_max_bytes' (old files: .1, .2, ... up to 'audit_log_keep').
 * Secrets are never logged: only the access key, never bodies, and the signature of
 * a presigned URL is replaced with REDACTED (a logged URL must not work as a credential).
 */
final class Audit
{
    /** Query parameters whose values work as credentials. */
    private const SECRET_PARAMS = ['x-amz-signature', 'x-amz-security-token'];

    /** The raw query string with credential values replaced by REDACTED. */
    public static function redactQuery(string $query): string
    {
        if ($query === '') {
            return '';
        }
        $parts = explode('&', $query);
        foreach ($parts as $i => $p) {
            $name = explode('=', $p, 2)[0];
            if (in_array(strtolower(urldecode($name)), self::SECRET_PARAMS, true)) {
                $parts[$i] = $name . '=REDACTED';
            }
        }
        return implode('&', $parts);
    }

    public static function log(array $config, array $entry): void
    {
        $file = $config['audit_log'] ?? null;
        if (!$file) {
            return;
        }
        try {
            $max = (int) ($config['audit_log_max_bytes'] ?? 50 * 1024 * 1024);
            $keep = max(1, (int) ($config['audit_log_keep'] ?? 5));
            clearstatcache(true, $file);
            if ($max > 0 && is_file($file) && filesize($file) >= $max) {
                self::rotate($file, $keep);
            }
            $line = json_encode($entry, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE) . "\n";
            file_put_contents($file, $line, FILE_APPEND | LOCK_EX);
        } catch (\Throwable $e) {
            error_log('[s3store] audit log: ' . $e->getMessage());
        }
    }

    private static function rotate(string $file, int $keep): void
    {
        $lock = @fopen($file . '.lock', 'c');
        if ($lock === false || !flock($lock, LOCK_EX | LOCK_NB)) {
            return; // another request is rotating
        }
        try {
            clearstatcache(true, $file);
            if (!is_file($file)) {
                return;
            }
            @unlink($file . '.' . $keep);
            for ($i = $keep - 1; $i >= 1; $i--) {
                if (is_file($file . '.' . $i)) {
                    @rename($file . '.' . $i, $file . '.' . ($i + 1));
                }
            }
            @rename($file, $file . '.1');
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }
}
