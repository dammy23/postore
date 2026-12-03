<?php
declare(strict_types=1);

namespace S3Store;

/** A minimal SigV4 S3 client (path-style, unsigned payload) for replication. */
final class S3Client
{
    public function __construct(private string $endpoint, private string $region, private string $ak, #[\SensitiveParameter] private string $sk)
    {
        if (!function_exists('curl_init')) {
            throw new \RuntimeException('Replication needs the PHP curl extension');
        }
    }

    /**
     * @param iterable<string>|null $body
     * @return array{0:int,1:string} status, response body (truncated)
     */
    public function request(string $method, string $bucket, string $key, array $headers = [], ?iterable $body = null, int $length = 0): array
    {
        $base = parse_url($this->endpoint);
        // curl leaves a default port out of the Host header, so the signature must too.
        $default = ($base['scheme'] ?? 'http') === 'https' ? 443 : 80;
        $host = $base['host'] . (isset($base['port']) && (int) $base['port'] !== $default ? ':' . $base['port'] : '');
        $path = rtrim($base['path'] ?? '', '/') . '/' . $bucket . '/' . $key;
        $canonPath = SigV4::uriEncodePath($path);
        $url = $base['scheme'] . '://' . $host . $canonPath;

        $amzDate = gmdate('Ymd\THis\Z');
        $date = substr($amzDate, 0, 8);
        $h = ['host' => $host, 'x-amz-date' => $amzDate, 'x-amz-content-sha256' => 'UNSIGNED-PAYLOAD'];
        foreach ($headers as $k => $v) {
            $h[strtolower($k)] = trim(preg_replace('/\s+/', ' ', (string) $v) ?? '');
        }
        if ($body !== null) {
            $h['content-length'] = (string) $length;
        }
        ksort($h);
        $canonHeaders = '';
        foreach ($h as $k => $v) {
            $canonHeaders .= $k . ':' . $v . "\n";
        }
        $signed = implode(';', array_keys($h));
        $creq = $method . "\n" . $canonPath . "\n\n" . $canonHeaders . "\n" . $signed . "\nUNSIGNED-PAYLOAD";
        $scope = "$date/{$this->region}/s3/aws4_request";
        $sts = "AWS4-HMAC-SHA256\n$amzDate\n$scope\n" . hash('sha256', $creq);
        $sig = hash_hmac('sha256', $sts, SigV4::signingKey($this->sk, $date, $this->region, 's3'));
        $auth = "AWS4-HMAC-SHA256 Credential={$this->ak}/$scope, SignedHeaders=$signed, Signature=$sig";

        $out = [];
        foreach ($h as $k => $v) {
            if ($k !== 'host') {
                $out[] = $k . ': ' . $v;
            }
        }
        $out[] = 'Authorization: ' . $auth;
        $out[] = 'Expect:';

        $ch = curl_init($url);
        $resp = '';
        curl_setopt_array($ch, [
            CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_HTTPHEADER => $out,
            CURLOPT_CONNECTTIMEOUT => 15,
            CURLOPT_TIMEOUT => 0,
            CURLOPT_LOW_SPEED_LIMIT => 1,
            CURLOPT_LOW_SPEED_TIME => 60,
            CURLOPT_WRITEFUNCTION => static function ($ch, string $data) use (&$resp): int {
                if (strlen($resp) < 65536) {
                    $resp .= $data;
                }
                return strlen($data);
            },
        ]);
        if ($body !== null) {
            $gen = (static fn () => yield from $body)();
            $buf = '';
            curl_setopt_array($ch, [
                CURLOPT_UPLOAD => true,
                CURLOPT_INFILESIZE => $length,
                CURLOPT_READFUNCTION => static function ($ch, $fd, int $n) use ($gen, &$buf): string {
                    while (strlen($buf) < $n && $gen->valid()) {
                        $buf .= $gen->current();
                        $gen->next();
                    }
                    $piece = substr($buf, 0, $n);
                    $buf = substr($buf, strlen($piece));
                    return $piece;
                },
            ]);
            curl_setopt($ch, CURLOPT_CUSTOMREQUEST, $method);
        }
        $ok = curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $err = curl_error($ch);
        curl_close($ch);
        if ($ok === false) {
            throw new \RuntimeException('Connection to ' . $host . ' failed: ' . $err);
        }
        return [$status, $resp];
    }
}
