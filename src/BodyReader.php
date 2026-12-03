<?php
declare(strict_types=1);

namespace S3Store;

/**
 * Reads the request body into a stream while hashing it. Decodes the
 * aws-chunked framing that SDKs use for streaming uploads, verifies chunk
 * signatures, and checks x-amz-checksum-* values when PHP can compute them.
 */
final class BodyReader
{
    private const CHECKSUM_ALGOS = ['crc32' => 'crc32b', 'crc32c' => 'crc32c', 'sha1' => 'sha1', 'sha256' => 'sha256'];

    /** @var resource */
    private $in;
    private \HashContext $md5;
    private ?\HashContext $sha256 = null;
    /** @var array<string, \HashContext> */
    private array $checksums = [];
    private int $size = 0;

    /** @param resource|null $in */
    private function __construct(private Request $r, private ?AuthResult $auth, private int $max, $in = null, private bool $checksumHeaders = true)
    {
        $this->in = $in ?? fopen('php://input', 'rb');
        $this->md5 = hash_init('md5');
    }

    /**
     * @param resource $out
     * @return array{size:int, md5:string, checksums:array<string,string>}
     */
    public static function receive(Request $r, ?AuthResult $auth, $out, int $max, $in = null, bool $checksumHeaders = true): array
    {
        $self = new self($r, $auth, $max, $in, $checksumHeaders);
        return $self->run($out);
    }

    /**
     * Reads a small body (XML documents) into memory. Pass $checksumHeaders = false
     * where x-amz-checksum-* headers describe the object, not this body
     * (CompleteMultipartUpload).
     */
    public static function readAll(Request $r, ?AuthResult $auth, int $max = 4 * 1024 * 1024, bool $checksumHeaders = true): string
    {
        $tmp = fopen('php://temp', 'w+b');
        self::receive($r, $auth, $tmp, $max, null, $checksumHeaders);
        rewind($tmp);
        $s = stream_get_contents($tmp);
        fclose($tmp);
        return $s === false ? '' : $s;
    }

    private function run($out): array
    {
        $mode = $this->auth?->payloadHash ?? 'UNSIGNED-PAYLOAD';
        $declared = $this->r->header('x-amz-decoded-content-length') ?? $this->r->header('content-length');
        if ($declared !== null && (int) $declared > $this->max) {
            throw new S3Error('EntityTooLarge', 'Your proposed upload exceeds the maximum allowed size.');
        }

        // Which checksum does the client want verified?
        $expect = [];
        foreach (self::CHECKSUM_ALGOS as $name => $algo) {
            $v = $this->checksumHeaders ? $this->r->header('x-amz-checksum-' . $name) : null;
            if ($v !== null) {
                $expect[$name] = $v;
            }
        }
        $trailerNames = array_filter(array_map('trim', explode(',', strtolower($this->r->header('x-amz-trailer') ?? ''))));
        $want = array_keys($expect);
        foreach ($trailerNames as $t) {
            if (str_starts_with($t, 'x-amz-checksum-')) {
                $want[] = substr($t, 15);
            }
        }
        foreach (array_unique($want) as $name) {
            $algo = self::CHECKSUM_ALGOS[$name] ?? null;
            if ($algo !== null && in_array($algo, hash_algos(), true)) {
                $this->checksums[$name] = hash_init($algo);
            }
        }

        if (preg_match('/^[0-9a-f]{64}$/', $mode)) {
            $this->sha256 = hash_init('sha256');
        }

        if (str_starts_with($mode, 'STREAMING-')) {
            if (SigV4::$debug) {
                error_log('[s3store] chunked upload, mode ' . $mode . ', trailer ' . ($this->r->header('x-amz-trailer') ?? 'none'));
            }
            $trailers = $this->readChunked($out, $mode);
            $decoded = $this->r->header('x-amz-decoded-content-length');
            if ($decoded !== null && (int) $decoded !== $this->size) {
                throw new S3Error('IncompleteBody', 'You did not provide the number of bytes specified by the x-amz-decoded-content-length header.');
            }
            foreach ($trailers as $name => $value) {
                if (str_starts_with($name, 'x-amz-checksum-')) {
                    $expect[substr($name, 15)] = $value;
                }
            }
        } else {
            $this->readPlain($out);
            $cl = $this->r->header('content-length');
            if ($cl !== null && (int) $cl !== $this->size) {
                throw new S3Error('IncompleteBody', 'You did not provide the number of bytes specified by the Content-Length HTTP header.');
            }
        }

        if ($this->sha256 !== null && !hash_equals($mode, hash_final($this->sha256))) {
            throw new S3Error('XAmzContentSHA256Mismatch', 'The provided \'x-amz-content-sha256\' header does not match what was computed.');
        }
        $computed = [];
        foreach ($this->checksums as $name => $ctx) {
            $computed[$name] = base64_encode(hash_final($ctx, true));
        }
        foreach ($expect as $name => $value) {
            if (isset($computed[$name]) && !hash_equals($computed[$name], trim($value))) {
                throw new S3Error('BadDigest', "The $name you specified did not match the calculated checksum.");
            }
        }
        $md5 = hash_final($this->md5);
        $contentMd5 = $this->r->header('content-md5');
        if ($contentMd5 !== null && $contentMd5 !== '') {
            $raw = base64_decode($contentMd5, true);
            if ($raw === false || strlen($raw) !== 16) {
                throw new S3Error('InvalidDigest', 'The Content-MD5 you specified is not valid.');
            }
            if (!hash_equals(bin2hex($raw), $md5)) {
                throw new S3Error('BadDigest', 'The Content-MD5 you specified did not match what we received.');
            }
        }
        return ['size' => $this->size, 'md5' => $md5, 'checksums' => $computed];
    }

    private function consume($out, string $data): void
    {
        $this->size += strlen($data);
        if ($this->size > $this->max) {
            throw new S3Error('EntityTooLarge', 'Your proposed upload exceeds the maximum allowed size.');
        }
        hash_update($this->md5, $data);
        if ($this->sha256 !== null) {
            hash_update($this->sha256, $data);
        }
        foreach ($this->checksums as $ctx) {
            hash_update($ctx, $data);
        }
        $len = strlen($data);
        $done = 0;
        while ($done < $len) {
            $w = fwrite($out, $done === 0 ? $data : substr($data, $done));
            if ($w === false || $w === 0) {
                throw new \RuntimeException('Disk write failed (disk full or quota reached?)');
            }
            $done += $w;
        }
    }

    private function readPlain($out): void
    {
        while (!feof($this->in)) {
            $buf = fread($this->in, 1 << 20);
            if ($buf === false) {
                throw new S3Error('IncompleteBody', 'Could not read request body.');
            }
            if ($buf !== '') {
                $this->consume($out, $buf);
            }
        }
    }

    private function readLine(): string
    {
        $line = fgets($this->in, 8192);
        if ($line === false) {
            throw new S3Error('IncompleteBody', 'The request body ended early.');
        }
        return rtrim($line, "\r\n");
    }

    private function readExact(int $n): string
    {
        $buf = '';
        while (strlen($buf) < $n) {
            $chunk = fread($this->in, min(1 << 20, $n - strlen($buf)));
            if ($chunk === false || ($chunk === '' && feof($this->in))) {
                throw new S3Error('IncompleteBody', 'The request body ended early.');
            }
            $buf .= $chunk;
        }
        return $buf;
    }

    /** @return array<string,string> trailing headers */
    private function readChunked($out, string $mode): array
    {
        $signed = in_array($mode, ['STREAMING-AWS4-HMAC-SHA256-PAYLOAD', 'STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER'], true);
        $hasTrailer = str_ends_with($mode, '-TRAILER');
        if (!$signed && $mode !== 'STREAMING-UNSIGNED-PAYLOAD-TRAILER') {
            throw new S3Error('NotImplemented', "Payload mode $mode is not supported.");
        }
        $prev = $this->auth?->seedSignature ?? '';
        while (true) {
            $header = $this->readLine();
            $parts = explode(';', $header, 2);
            if (!preg_match('/^[0-9a-fA-F]+$/', $parts[0])) {
                throw new S3Error('IncompleteBody', 'Malformed chunk header.');
            }
            $len = (int) hexdec($parts[0]);
            $chunkSig = null;
            if (isset($parts[1]) && preg_match('/chunk-signature=([0-9a-f]{64})/', $parts[1], $m)) {
                $chunkSig = $m[1];
            }
            if ($signed && $chunkSig === null) {
                throw new S3Error('SignatureDoesNotMatch', 'Chunk signature missing.');
            }

            $ctx = $signed ? hash_init('sha256') : null;
            $left = $len;
            while ($left > 0) {
                $data = $this->readExact(min($left, 1 << 20));
                $left -= strlen($data);
                if ($ctx) {
                    hash_update($ctx, $data);
                }
                $this->consume($out, $data);
            }
            if ($signed) {
                $sts = implode("\n", [
                    'AWS4-HMAC-SHA256-PAYLOAD', $this->auth->amzDate, $this->auth->scope,
                    $prev, SigV4::EMPTY_SHA256, hash_final($ctx),
                ]);
                $expected = hash_hmac('sha256', $sts, $this->auth->signingKey);
                if (!hash_equals($expected, $chunkSig)) {
                    throw new S3Error('SignatureDoesNotMatch', 'The chunk signature does not match.');
                }
                $prev = $chunkSig;
            }
            if ($len === 0) {
                break;
            }
            if ($this->readExact(2) !== "\r\n") {
                throw new S3Error('IncompleteBody', 'Malformed chunk terminator.');
            }
        }

        // Trailing headers, then a blank line. Tolerate a missing blank line at EOF.
        $trailers = [];
        $trailerSig = null;
        $canonical = '';
        while (!feof($this->in)) {
            $line = fgets($this->in, 8192);
            if ($line === false) {
                break;
            }
            $line = rtrim($line, "\r\n");
            if ($line === '') {
                if ($trailers || $trailerSig !== null || !$hasTrailer) {
                    break;
                }
                continue;
            }
            if (!$hasTrailer) {
                throw new S3Error('IncompleteBody', 'Unexpected data after the final chunk.');
            }
            $kv = explode(':', $line, 2);
            $name = strtolower(trim($kv[0]));
            $value = trim($kv[1] ?? '');
            if ($name === 'x-amz-trailer-signature') {
                $trailerSig = $value;
                continue;
            }
            $trailers[$name] = $value;
            $canonical .= $name . ':' . $value . "\n";
        }
        if ($signed && $hasTrailer) {
            $sts = implode("\n", ['AWS4-HMAC-SHA256-TRAILER', $this->auth->amzDate, $this->auth->scope, $prev, hash('sha256', $canonical)]);
            if ($trailerSig === null || !hash_equals(hash_hmac('sha256', $sts, $this->auth->signingKey), $trailerSig)) {
                throw new S3Error('SignatureDoesNotMatch', 'The trailer signature does not match.');
            }
        }
        return $trailers;
    }
}
