<?php
declare(strict_types=1);

namespace S3Store;

/**
 * Write-side stream filter that hashes exactly the bytes that reach the disk (after
 * encryption, when that filter runs first). The hash is stored with the object and
 * checked by `php bin/s3store.php scrub` to find silent corruption (bitrot) without
 * needing any keys.
 */
final class HashFilter extends \php_user_filter
{
    public const ALGO = 'xxh128';

    private ?BlobHash $sink = null;

    public function onCreate(): bool
    {
        $this->sink = $this->params instanceof BlobHash ? $this->params : null;
        return $this->sink !== null;
    }

    public function filter($in, $out, &$consumed, bool $closing): int
    {
        while ($bucket = stream_bucket_make_writeable($in)) {
            $this->sink->update($bucket->data);
            $consumed += $bucket->datalen;
            stream_bucket_append($out, $bucket);
        }
        if ($closing) {
            $this->sink->finish();
        }
        return PSFS_PASS_ON;
    }

    public static function register(): void
    {
        static $done = false;
        if (!$done) {
            stream_filter_register('s3s.hash', self::class);
            $done = true;
        }
    }

    /** Hash of a stored file, in the same form as BlobHash::$value. */
    public static function ofFile(string $path): ?string
    {
        $h = @hash_file(self::ALGO, $path);
        return $h === false ? null : self::ALGO . ':' . $h;
    }
}
