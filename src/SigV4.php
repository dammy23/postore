<?php
declare(strict_types=1);

namespace S3Store;

/** AWS Signature Version 4: verifies header-signed and presigned requests, and presigns URLs. */
final class SigV4
{
    public const ALGO = 'AWS4-HMAC-SHA256';
    /** When true, failed signature checks log the canonical request to the PHP error log. */
    public static bool $debug = false;

    public const EMPTY_SHA256 = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';

    public static function signingKey(#[\SensitiveParameter] string $secret, string $date, string $region, string $service): string
    {
        $k = hash_hmac('sha256', $date, 'AWS4' . $secret, true);
        $k = hash_hmac('sha256', $region, $k, true);
        $k = hash_hmac('sha256', $service, $k, true);
        return hash_hmac('sha256', 'aws4_request', $k, true);
    }

    public static function uriEncodePath(string $decoded): string
    {
        return implode('/', array_map('rawurlencode', explode('/', $decoded)));
    }

    /** @param array<int, array{0:string,1:string}> $pairs decoded pairs */
    public static function canonicalQuery(array $pairs, array $exclude = []): string
    {
        $enc = [];
        foreach ($pairs as [$k, $v]) {
            if (in_array($k, $exclude, true)) {
                continue;
            }
            $enc[] = [rawurlencode($k), rawurlencode($v)];
        }
        usort($enc, static fn ($a, $b) => strcmp($a[0], $b[0]) ?: strcmp($a[1], $b[1]));
        return implode('&', array_map(static fn ($p) => $p[0] . '=' . $p[1], $enc));
    }

    private static function canonicalHeaders(Request $r, array $signed): string
    {
        $out = '';
        foreach ($signed as $name) {
            $v = $r->header($name) ?? '';
            $out .= $name . ':' . preg_replace('/\s+/', ' ', trim($v)) . "\n";
        }
        return $out;
    }

    /**
     * A canonical request fit for the error log: the SSE-C key, if it was signed as a
     * header (name:value) or sent in the query (name=value), is blanked out. The rest,
     * the -md5 headers included, is what a mismatch needs to be tracked down.
     */
    private static function forLog(string $creq): string
    {
        return (string) preg_replace('/((?:^|[&\n])x-amz-(?:copy-source-)?server-side-encryption-customer-key[:=])[^&\n]*/i', '$1REDACTED', $creq);
    }

    /** Raw path as sent, and the same path decoded and re-encoded the AWS way. */
    private static function uriCandidates(Request $r): array
    {
        $raw = $r->rawFullPath === '' ? '/' : $r->rawFullPath;
        $norm = self::uriEncodePath(rawurldecode($raw));
        return array_values(array_unique([$raw, $norm]));
    }

    private static function parseAmzDate(string $v): ?int
    {
        $d = \DateTimeImmutable::createFromFormat('Ymd\THis\Z', $v, new \DateTimeZone('UTC'));
        return $d ? $d->getTimestamp() : null;
    }

    /**
     * Verifies the request signature. Returns null for anonymous requests.
     *
     * @param callable(string):?array $lookup access key => key row (with secret_key) or null
     */
    public static function verify(Request $r, callable $lookup, int $skew): ?AuthResult
    {
        $auth = $r->header('authorization');
        if ($auth !== null && str_starts_with($auth, self::ALGO . ' ')) {
            return self::verifyHeader($r, $auth, $lookup, $skew);
        }
        if ($r->has('X-Amz-Algorithm')) {
            return self::verifyPresigned($r, $lookup, $skew);
        }
        if ($auth !== null && str_starts_with($auth, 'AWS ')) {
            throw new S3Error('InvalidRequest', 'Signature Version 2 is not supported. Use Signature Version 4.');
        }
        if ($r->has('Signature') && $r->has('AWSAccessKeyId')) {
            throw new S3Error('InvalidRequest', 'Signature Version 2 is not supported. Use Signature Version 4.');
        }
        return null;
    }

    /**
     * Like S3, refuse x-amz-* headers the signature does not cover. Otherwise anyone
     * holding a presigned PUT URL could add x-amz-copy-source or x-amz-acl to it.
     */
    private static function requireSigned(Request $r, array $signed): void
    {
        foreach (array_keys($r->headers) as $h) {
            if (str_starts_with($h, 'x-amz-') && !in_array($h, $signed, true) && $h !== 'x-amz-content-sha256') {
                throw new S3Error('AccessDenied', 'There were headers present in the request which were not signed: ' . $h);
            }
        }
    }

    private static function scope(string $credential): array
    {
        $parts = explode('/', $credential);
        if (count($parts) !== 5 || $parts[4] !== 'aws4_request' || $parts[3] !== 's3') {
            throw new S3Error('AuthorizationHeaderMalformed', 'The authorization header is malformed; the Credential is mal-formed.');
        }
        return $parts; // [ak, date, region, service, aws4_request]
    }

    private static function verifyHeader(Request $r, string $auth, callable $lookup, int $skew): AuthResult
    {
        $fields = [];
        foreach (preg_split('/\s*,\s*/', trim(substr($auth, strlen(self::ALGO)))) as $f) {
            $kv = explode('=', $f, 2);
            if (count($kv) === 2) {
                $fields[trim($kv[0])] = trim($kv[1]);
            }
        }
        if (!isset($fields['Credential'], $fields['SignedHeaders'], $fields['Signature'])) {
            throw new S3Error('AuthorizationHeaderMalformed', 'The authorization header is malformed.');
        }
        [$ak, $date, $region, $service] = self::scope($fields['Credential']);
        $key = $lookup($ak);
        if (!$key) {
            throw new S3Error('InvalidAccessKeyId', 'The Access Key Id you provided does not exist in our records.');
        }

        $amzDate = $r->header('x-amz-date');
        if ($amzDate === null && ($d = $r->header('date')) !== null && ($t = strtotime($d)) !== false) {
            $amzDate = gmdate('Ymd\THis\Z', $t);
        }
        $ts = $amzDate !== null ? self::parseAmzDate($amzDate) : null;
        if ($ts === null) {
            throw new S3Error('AccessDenied', 'AWS authentication requires a valid Date or x-amz-date header');
        }
        if (abs(time() - $ts) > $skew) {
            throw new S3Error('RequestTimeTooSkewed', 'The difference between the request time and the server\'s time is too large.');
        }
        if (substr($amzDate, 0, 8) !== $date) {
            throw new S3Error('SignatureDoesNotMatch', 'The credential date does not match the request date.');
        }

        $payload = $r->header('x-amz-content-sha256');
        if ($payload === null) {
            throw new S3Error('InvalidRequest', 'Missing required header for this request: x-amz-content-sha256');
        }
        if (!preg_match('/^([0-9a-f]{64}|UNSIGNED-PAYLOAD|STREAMING-[A-Z0-9-]+)$/', $payload)) {
            throw new S3Error('InvalidArgument', 'x-amz-content-sha256 must be UNSIGNED-PAYLOAD, a streaming mode, or a valid sha256 value.');
        }

        $signed = explode(';', strtolower($fields['SignedHeaders']));
        if (!in_array('host', $signed, true)) {
            throw new S3Error('AccessDenied', 'The host header must be signed.');
        }
        $scope = "$date/$region/$service/aws4_request";
        $sk = self::signingKey($key['secret_key'], $date, $region, $service);
        $cq = self::canonicalQuery($r->queryPairs);
        $ch = self::canonicalHeaders($r, $signed);
        foreach (self::uriCandidates($r) as $uri) {
            $creq = implode("\n", [$r->method, $uri, $cq, $ch, implode(';', $signed), $payload]);
            $sts = implode("\n", [self::ALGO, $amzDate, $scope, hash('sha256', $creq)]);
            if (hash_equals(hash_hmac('sha256', $sts, $sk), strtolower($fields['Signature']))) {
                self::requireSigned($r, $signed);
                return new AuthResult($key, $payload, strtolower($fields['Signature']), $sk, $amzDate, $scope);
            }
        }
        if (self::$debug) {
            error_log('[s3store] signature mismatch; canonical request was:' . "\n" . self::forLog($creq ?? ''));
        }
        throw new S3Error('SignatureDoesNotMatch', 'The request signature we calculated does not match the signature you provided. Check your key and signing method.');
    }

    private static function verifyPresigned(Request $r, callable $lookup, int $skew): AuthResult
    {
        if ($r->q('X-Amz-Algorithm') !== self::ALGO) {
            throw new S3Error('AuthorizationQueryParametersError', 'X-Amz-Algorithm only supports "AWS4-HMAC-SHA256"', 400);
        }
        foreach (['X-Amz-Credential', 'X-Amz-Date', 'X-Amz-Expires', 'X-Amz-SignedHeaders', 'X-Amz-Signature'] as $p) {
            if (!$r->has($p)) {
                throw new S3Error('AuthorizationQueryParametersError', "Query-string authentication requires the $p parameter", 400);
            }
        }
        [$ak, $date, $region, $service] = self::scope($r->q('X-Amz-Credential'));
        $key = $lookup($ak);
        if (!$key) {
            throw new S3Error('InvalidAccessKeyId', 'The Access Key Id you provided does not exist in our records.');
        }
        $amzDate = $r->q('X-Amz-Date');
        $ts = self::parseAmzDate($amzDate);
        $expires = (int) $r->q('X-Amz-Expires');
        if ($ts === null || $expires < 1 || $expires > 604800 || substr($amzDate, 0, 8) !== $date) {
            throw new S3Error('AuthorizationQueryParametersError', 'X-Amz-Date or X-Amz-Expires is invalid.', 400);
        }
        if ($ts > time() + $skew) {
            throw new S3Error('AccessDenied', 'Request is not valid yet');
        }
        if (time() > $ts + $expires) {
            throw new S3Error('AccessDenied', 'Request has expired');
        }
        $signed = explode(';', strtolower($r->q('X-Amz-SignedHeaders')));
        $payload = $r->q('X-Amz-Content-Sha256') ?? 'UNSIGNED-PAYLOAD';
        $scope = "$date/$region/$service/aws4_request";
        $sk = self::signingKey($key['secret_key'], $date, $region, $service);
        $cq = self::canonicalQuery($r->queryPairs, ['X-Amz-Signature']);
        $ch = self::canonicalHeaders($r, $signed);
        $sig = strtolower($r->q('X-Amz-Signature'));
        foreach (self::uriCandidates($r) as $uri) {
            $creq = implode("\n", [$r->method, $uri, $cq, $ch, implode(';', $signed), $payload]);
            $sts = implode("\n", [self::ALGO, $amzDate, $scope, hash('sha256', $creq)]);
            if (hash_equals(hash_hmac('sha256', $sts, $sk), $sig)) {
                self::requireSigned($r, $signed);
                return new AuthResult($key, $payload === 'UNSIGNED-PAYLOAD' ? 'UNSIGNED-PAYLOAD' : $payload, $sig, $sk, $amzDate, $scope);
            }
        }
        if (self::$debug) {
            error_log('[s3store] signature mismatch; canonical request was:' . "\n" . self::forLog($creq ?? ''));
        }
        throw new S3Error('SignatureDoesNotMatch', 'The request signature we calculated does not match the signature you provided. Check your key and signing method.');
    }

    /**
     * Builds a presigned URL.
     *
     * @param string $baseUrl scheme://host[:port][/install-folder]
     * @param string $path    decoded path below the base, e.g. "/bucket/key"
     */
    public static function presign(string $method, string $baseUrl, string $path, string $ak, #[\SensitiveParameter] string $secret, string $region, int $expires, array $extra = []): string
    {
        $u = parse_url($baseUrl);
        $host = $u['host'] . (isset($u['port']) ? ':' . $u['port'] : '');
        $encPath = self::uriEncodePath(($u['path'] ?? '') . $path);
        $now = time();
        $date = gmdate('Ymd', $now);
        $amzDate = gmdate('Ymd\THis\Z', $now);
        $params = array_merge($extra, [
            'X-Amz-Algorithm' => self::ALGO,
            'X-Amz-Credential' => "$ak/$date/$region/s3/aws4_request",
            'X-Amz-Date' => $amzDate,
            'X-Amz-Expires' => (string) $expires,
            'X-Amz-SignedHeaders' => 'host',
        ]);
        $pairs = [];
        foreach ($params as $k => $v) {
            $pairs[] = [(string) $k, (string) $v];
        }
        $cq = self::canonicalQuery($pairs);
        $creq = implode("\n", [$method, $encPath, $cq, "host:$host\n", 'host', 'UNSIGNED-PAYLOAD']);
        $sts = implode("\n", [self::ALGO, $amzDate, "$date/$region/s3/aws4_request", hash('sha256', $creq)]);
        $sig = hash_hmac('sha256', $sts, self::signingKey($secret, $date, $region, 's3'));
        return $u['scheme'] . '://' . $host . $encPath . '?' . $cq . '&X-Amz-Signature=' . $sig;
    }
}
