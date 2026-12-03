<?php
declare(strict_types=1);

namespace S3Store;

/**
 * Write-side stream filter: plaintext in, sealed segments out. The last segment is held
 * back until the stream closes, so it can be marked as last.
 */
final class EncryptFilter extends \php_user_filter
{
    private string $buf = '';
    private int $i = 0;
    private string $key = '';

    public function onCreate(): bool
    {
        $this->key = (string) ($this->params['key'] ?? '');
        return strlen($this->key) === 32;
    }

    public function filter($in, $out, &$consumed, bool $closing): int
    {
        while ($bucket = stream_bucket_make_writeable($in)) {
            $this->buf .= $bucket->data;
            $consumed += $bucket->datalen;
        }
        $emit = '';
        while (strlen($this->buf) > Crypto::SEG) {
            $emit .= Crypto::seal($this->key, $this->i++, false, substr($this->buf, 0, Crypto::SEG));
            $this->buf = substr($this->buf, Crypto::SEG);
        }
        if ($closing) {
            $emit .= Crypto::seal($this->key, $this->i++, true, $this->buf);
            $this->buf = '';
        }
        if ($emit !== '') {
            stream_bucket_append($out, stream_bucket_new($this->stream, $emit));
        }
        return PSFS_PASS_ON;
    }

    public static function register(): void
    {
        static $done = false;
        if (!$done) {
            stream_filter_register('s3s.encrypt', self::class);
            $done = true;
        }
    }
}
