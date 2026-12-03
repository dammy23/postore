<?php
declare(strict_types=1);

/*
 * End-to-end tests for the fixes from the 2.1 technical review (version 2.2).
 *
 *   php tests/review_test.php ENDPOINT ADMIN_AK ADMIN_SK
 *
 * Run from tests/docker, so "docker compose exec" finds the stack. Environment:
 *   S3S_CLI      runs bin/s3store.php on the server (as for round3_test.php)
 *   S3S_EXEC     runs a shell command in the server container
 *   S3S_SERVICE  the compose service of the server under test (php, php-mariadb, php-mysql)
 *   S3S_DATA     the server's data_dir
 *   RO_AK/RO_SK  a read-only key on the same server
 * The master key file (tests/docker/s3store.key) is shared by the three test servers:
 * the key-rotation checks always leave every key it had at the start in it.
 *
 * Sections: bucket policies, audit log redaction, the object lock limit, sealed access-key
 * secrets, master key rotation, completing multipart uploads (keepalive and errors), scrub,
 * then the smaller fixes: event notifications, key policies, metrics, reverse proxies, logs,
 * replication of SSE-C objects, deleting buckets, concurrent completes, version listings.
 */

require __DIR__ . '/vendor/autoload.php';
require __DIR__ . '/../src/bootstrap.php'; // for unit checks of pure functions

use Aws\S3\Exception\S3Exception;
use Aws\S3\S3Client;
use S3Store\Crypto;

[$_, $endpoint, $ak, $sk] = $argv + array_fill(0, 4, null);
if (!$sk) {
    exit("usage: php review_test.php ENDPOINT AK SK\n");
}
$cli = getenv('S3S_CLI') ?: exit("S3S_CLI is required\n");
$exec = getenv('S3S_EXEC') ?: exit("S3S_EXEC is required\n");
$service = getenv('S3S_SERVICE') ?: exit("S3S_SERVICE is required\n");
$data = getenv('S3S_DATA') ?: '/data';
$keyFile = __DIR__ . '/docker/s3store.key';

$pass = 0;
$fail = 0;
function check(string $name, bool $ok, string $detail = ''): void
{
    global $pass, $fail;
    $ok ? $pass++ : $fail++;
    echo ($ok ? "  ok   " : "  FAIL ") . $name . ($ok || $detail === '' ? '' : "  -- $detail") . "\n";
}
function code(callable $fn): string
{
    try {
        $fn();
        return 'none';
    } catch (S3Exception $e) {
        return (string) ($e->getAwsErrorCode() ?? ('HTTP' . $e->getStatusCode()));
    }
}
function client(string $endpoint, string $ak, string $sk): S3Client
{
    return new S3Client([
        'version' => 'latest', 'region' => 'us-east-1', 'endpoint' => $endpoint,
        'use_path_style_endpoint' => true, 'credentials' => ['key' => $ak, 'secret' => $sk],
    ]);
}
function cli(string $args): string
{
    global $cli;
    return (string) shell_exec($cli . ' ' . $args . ' 2>&1');
}
/** Runs tests/docker/review_helper.php in the server container. */
function helper(string $args): string
{
    global $service;
    return (string) shell_exec("docker compose exec -T -u www-data $service php /app/tests/docker/review_helper.php $args 2>&1");
}
function sh(string $cmd): string
{
    global $exec;
    return (string) shell_exec($exec . ' sh -c ' . escapeshellarg($cmd) . ' 2>&1');
}
/** The secret of an access key as stored in the database. */
function storedSecret(string $key): string
{
    return (string) (json_decode(helper("sql \"SELECT secret_key FROM access_keys WHERE access_key = ?\" $key"), true)[0]['secret_key'] ?? '');
}
/** A sealed secret opened with one given master key, or null if that key does not open it. */
function openWith(string $sealed, string $masterKey): ?string
{
    $raw = (string) base64_decode(substr($sealed, 5), true);
    $p = openssl_decrypt(substr($raw, 12, -16), 'aes-256-gcm', $masterKey, OPENSSL_RAW_DATA, substr($raw, 0, 12), substr($raw, -16), 's3s-secret-v1');
    return $p === false ? null : $p;
}
/** Signs in to the console; returns the status of the sign-in POST (303 on success). */
function consoleLogin(string $endpoint, string $ak, string $sk): int
{
    $page = (string) @file_get_contents("$endpoint/_console/login", false, stream_context_create(['http' => ['ignore_errors' => true]]));
    $cookie = '';
    foreach ($http_response_header ?? [] as $h) {
        if (preg_match('/^Set-Cookie:\s*([^;]+)/i', $h, $m)) {
            $cookie = $m[1];
        }
    }
    preg_match('/name="_csrf" value="([^"]+)"/', $page, $t);
    @file_get_contents("$endpoint/_console/login", false, stream_context_create(['http' => [
        'method' => 'POST', 'ignore_errors' => true, 'follow_location' => 0,
        'header' => "Content-Type: application/x-www-form-urlencoded\r\nCookie: $cookie",
        'content' => http_build_query(['_csrf' => $t[1] ?? '', 'access_key' => $ak, 'secret_key' => $sk]),
    ]]));
    return isset($http_response_header[0]) && preg_match('#\s(\d{3})\s#', $http_response_header[0], $m) ? (int) $m[1] : 0;
}
function body(S3Client $s3, string $b, string $k, array $extra = []): string
{
    try {
        return (string) $s3->getObject(['Bucket' => $b, 'Key' => $k] + $extra)['Body'];
    } catch (S3Exception $e) {
        return 'error ' . $e->getAwsErrorCode();
    }
}
function nuke(S3Client $s3, string $b): void
{
    try {
        foreach ($s3->listObjectVersions(['Bucket' => $b])->search('[Versions, DeleteMarkers][]') ?? [] as $v) {
            if ($v) {
                $s3->deleteObject(['Bucket' => $b, 'Key' => $v['Key'], 'VersionId' => $v['VersionId'], 'BypassGovernanceRetention' => true]);
            }
        }
        $s3->deleteBucket(['Bucket' => $b]);
    } catch (\Throwable) {
    }
}
/** Runs a command with extra request headers (the SDK refuses SSE-C over plain HTTP). */
function withHeaders(S3Client $s3, string $op, array $args, array $headers)
{
    $cmd = $s3->getCommand($op, $args);
    $cmd->getHandlerList()->appendBuild(\Aws\Middleware::mapRequest(function ($req) use ($headers) {
        foreach ($headers as $k => $v) {
            $req = $req->withHeader($k, $v);
        }
        return $req;
    }), 'extra-headers');
    return $s3->execute($cmd);
}
function ssec(string $key): array
{
    $p = 'x-amz-server-side-encryption-customer-';
    return [$p . 'algorithm' => 'AES256', $p . 'key' => base64_encode($key), $p . 'key-MD5' => base64_encode(md5($key, true))];
}
/** The newest audit log entry that $match accepts, waiting briefly for it to be written. */
function auditEntry(callable $match): ?array
{
    global $data;
    for ($i = 0; $i < 10; $i++) {
        usleep($i ? 300000 : 0);
        $found = null;
        foreach (explode("\n", sh("tail -n 400 $data/audit.log")) as $l) {
            $e = json_decode($l, true);
            if (is_array($e) && $match($e)) {
                $found = $e;
            }
        }
        if ($found !== null) {
            return $found;
        }
    }
    return null;
}
/** Whether $text (letters, digits, - and _ only) appears in the audit log. */
function inAuditLog(string $text): bool
{
    global $data;
    return (int) trim(sh("grep -cF -e $text $data/audit.log")) > 0;
}
/** Signs in to the console; returns [session cookie, CSRF token] for later requests. */
function consoleSession(string $endpoint, string $ak, string $sk): array
{
    $cookie = '';
    $grab = static function (array $headers) use (&$cookie): void {
        foreach ($headers as $h) {
            if (preg_match('/^Set-Cookie:\s*(s3console=[^;]+)/i', $h, $m)) {
                $cookie = $m[1];
            }
        }
    };
    $page = (string) @file_get_contents("$endpoint/_console/login", false, stream_context_create(['http' => ['ignore_errors' => true]]));
    $grab($http_response_header ?? []);
    preg_match('/name="_csrf" value="([^"]+)"/', $page, $t);
    @file_get_contents("$endpoint/_console/login", false, stream_context_create(['http' => [
        'method' => 'POST', 'ignore_errors' => true, 'follow_location' => 0,
        'header' => "Content-Type: application/x-www-form-urlencoded\r\nCookie: $cookie",
        'content' => http_build_query(['_csrf' => $t[1] ?? '', 'access_key' => $ak, 'secret_key' => $sk]),
    ]]));
    $grab($http_response_header ?? []); // the session id changes at sign-in
    preg_match('/name="_csrf" value="([^"]+)"/', consoleGet($endpoint, $cookie, '/keys'), $t);
    return [$cookie, $t[1] ?? ''];
}
function consoleGet(string $endpoint, string $cookie, string $path): string
{
    return (string) @file_get_contents("$endpoint/_console$path", false, stream_context_create(['http' => ['ignore_errors' => true, 'header' => "Cookie: $cookie"]]));
}
/** Posts a console form; returns the HTTP status (303 when it redirects back). */
function consolePost(string $endpoint, array $session, string $path, array $fields): int
{
    [$cookie, $csrf] = $session;
    @file_get_contents("$endpoint/_console$path", false, stream_context_create(['http' => [
        'method' => 'POST', 'ignore_errors' => true, 'follow_location' => 0,
        'header' => "Content-Type: application/x-www-form-urlencoded\r\nCookie: $cookie",
        'content' => http_build_query(['_csrf' => $csrf] + $fields),
    ]]));
    return isset($http_response_header[0]) && preg_match('#\s(\d{3})\s#', $http_response_header[0], $m) ? (int) $m[1] : 0;
}
/** [status, body] of an unsigned request. */
function http(string $method, string $url, array $headers = [], string $body = ''): array
{
    $ctx = stream_context_create(['http' => ['method' => $method, 'ignore_errors' => true, 'header' => implode("\r\n", $headers), 'content' => $body]]);
    $resp = @file_get_contents($url, false, $ctx);
    $status = isset($http_response_header[0]) && preg_match('#\s(\d{3})\s#', $http_response_header[0], $m) ? (int) $m[1] : 0;
    return [$status, (string) $resp];
}

$s3 = client($endpoint, $ak, $sk);
$sfx = substr(bin2hex(random_bytes(3)), 0, 6);
$buckets = [];

// ---------------------------------------------------------------- bucket policies
echo "Bucket policies\n";
$canned = static function (array $statements, string $b = 'bkt'): string {
    try {
        return S3Store\Api::cannedPolicy(['Version' => '2012-10-17', 'Statement' => $statements], $b);
    } catch (S3Store\S3Error $e) {
        return $e->s3Code;
    }
};
$get = ['Effect' => 'Allow', 'Principal' => '*', 'Action' => 's3:GetObject', 'Resource' => 'arn:aws:s3:::bkt/*'];
$list = ['Effect' => 'Allow', 'Principal' => ['AWS' => ['*']], 'Action' => ['s3:GetBucketLocation', 's3:ListBucket'], 'Resource' => ['arn:aws:s3:::bkt']];
check('whole-bucket GetObject maps to download', $canned([$get]) === 'download');
check('GetObject plus ListBucket (mc download) maps to readonly', $canned([$list, $get]) === 'readonly');
check('a prefix is refused', $canned([['Resource' => 'arn:aws:s3:::bkt/photos/*'] + $get]) === 'NotImplemented');
check('a condition is refused', $canned([$get + ['Condition' => ['IpAddress' => ['aws:SourceIp' => '10.0.0.0/8']]]]) === 'NotImplemented');
check('a Deny statement is refused', $canned([$get, ['Effect' => 'Deny'] + $get]) === 'NotImplemented');
check('anonymous upload is refused', $canned([['Action' => ['s3:GetObject', 's3:PutObject']] + $get]) === 'NotImplemented');
check('s3:* is refused', $canned([['Action' => 's3:*'] + $get]) === 'NotImplemented');
check('another bucket is refused', $canned([['Resource' => 'arn:aws:s3:::other/*'] + $get]) === 'NotImplemented');
check('a named principal is refused', $canned([['Principal' => ['AWS' => ['arn:aws:iam::1:user/x']]] + $get]) === 'NotImplemented');
check('listing without GetObject is refused', $canned([$list]) === 'NotImplemented');
check('a policy without statements is malformed', $canned([]) === 'MalformedPolicy');

$pb = "rv-pol-$sfx";
$buckets[] = $pb;
$s3->createBucket(['Bucket' => $pb]);
$s3->putObject(['Bucket' => $pb, 'Key' => 'photos/a.txt', 'Body' => 'a']);
$s3->putObject(['Bucket' => $pb, 'Key' => 'secret/b.txt', 'Body' => 'b']);
$doc = static fn (array $st) => json_encode(['Version' => '2012-10-17', 'Statement' => $st]);
$mcPrefix = [ // what "mc anonymous set download alias/bucket/photos/" sends
    ['Effect' => 'Allow', 'Principal' => ['AWS' => ['*']], 'Action' => ['s3:GetBucketLocation'], 'Resource' => ["arn:aws:s3:::$pb"]],
    ['Effect' => 'Allow', 'Principal' => ['AWS' => ['*']], 'Action' => ['s3:ListBucket'], 'Resource' => ["arn:aws:s3:::$pb"], 'Condition' => ['StringEquals' => ['s3:prefix' => ['photos/']]]],
    ['Effect' => 'Allow', 'Principal' => ['AWS' => ['*']], 'Action' => ['s3:GetObject'], 'Resource' => ["arn:aws:s3:::$pb/photos/*"]],
];
check('a prefix-scoped policy is refused with NotImplemented', code(fn () => $s3->putBucketPolicy(['Bucket' => $pb, 'Policy' => $doc($mcPrefix)])) === 'NotImplemented');
check('a policy limited to an IP range is refused', code(fn () => $s3->putBucketPolicy(['Bucket' => $pb, 'Policy' => $doc([
    ['Effect' => 'Allow', 'Principal' => '*', 'Action' => 's3:GetObject', 'Resource' => "arn:aws:s3:::$pb/*", 'Condition' => ['IpAddress' => ['aws:SourceIp' => '10.0.0.0/8']]],
])])) === 'NotImplemented');
check('a policy with a Deny is refused', code(fn () => $s3->putBucketPolicy(['Bucket' => $pb, 'Policy' => $doc([
    ['Effect' => 'Allow', 'Principal' => '*', 'Action' => 's3:GetObject', 'Resource' => "arn:aws:s3:::$pb/*"],
    ['Effect' => 'Deny', 'Principal' => '*', 'Action' => 's3:GetObject', 'Resource' => "arn:aws:s3:::$pb/secret/*"],
])])) === 'NotImplemented');
check('an anonymous-upload policy is refused', code(fn () => $s3->putBucketPolicy(['Bucket' => $pb, 'Policy' => $doc([
    ['Effect' => 'Allow', 'Principal' => '*', 'Action' => ['s3:PutObject'], 'Resource' => "arn:aws:s3:::$pb/*"],
])])) === 'NotImplemented');
check('after the refusals the bucket is still private', http('GET', "$endpoint/$pb/secret/b.txt")[0] === 403 && http('GET', "$endpoint/$pb/photos/a.txt")[0] === 403);
$s3->putBucketPolicy(['Bucket' => $pb, 'Policy' => $doc([
    ['Effect' => 'Allow', 'Principal' => ['AWS' => ['*']], 'Action' => ['s3:GetBucketLocation', 's3:ListBucket'], 'Resource' => ["arn:aws:s3:::$pb"]],
    ['Effect' => 'Allow', 'Principal' => ['AWS' => ['*']], 'Action' => ['s3:GetObject'], 'Resource' => ["arn:aws:s3:::$pb/*"]],
])]);
check('the whole-bucket read-only policy allows anonymous GET and LIST', http('GET', "$endpoint/$pb/secret/b.txt")[0] === 200 && http('GET', "$endpoint/$pb?list-type=2")[0] === 200);
$s3->deleteBucketPolicy(['Bucket' => $pb]);
check('deleting the policy makes the bucket private again', http('GET', "$endpoint/$pb/photos/a.txt")[0] === 403);

// ------------------------------------------------------------------ audit log
echo "Audit log\n";
$url = (string) $s3->createPresignedRequest($s3->getCommand('GetObject', ['Bucket' => $pb, 'Key' => 'photos/a.txt']), '+10 minutes')->getUri();
preg_match('/X-Amz-Signature=([0-9a-f]{64})/', $url, $sig);
check('a presigned GET works', http('GET', $url) === [200, 'a']);
$entry = null;
for ($i = 0; $i < 10 && !$entry; $i++) {
    usleep($i ? 300000 : 0); // the entry may be written just after the response
    $log = sh("tail -n 300 $data/audit.log");
    foreach (array_filter(array_map(fn ($l) => json_decode($l, true), explode("\n", $log))) as $e) {
        if (($e['path'] ?? '') === "/$pb/photos/a.txt" && str_contains((string) ($e['query'] ?? ''), 'X-Amz-Credential')) {
            $entry = $e;
        }
    }
}
check('the audit log records the presigned request with its signature redacted', $entry !== null
    && str_contains((string) $entry['query'], 'X-Amz-Signature=REDACTED') && isset($sig[1]) && !str_contains($log, $sig[1]), json_encode($entry));
check('unit: redaction matches the parameter name in any case and encoding', S3Store\Audit::redactQuery('a=1&x-amz-signature=abc&X%2DAmz%2DSecurity%2DToken=t')
    === 'a=1&x-amz-signature=REDACTED&X%2DAmz%2DSecurity%2DToken=REDACTED');

// ---------------------------------------------------------- object lock limit
echo "Object lock limit\n";
$lb = "rv-lock-$sfx";
$buckets[] = $lb;
$s3->createBucket(['Bucket' => $lb, 'ObjectLockEnabledForBucket' => true]);
$far = gmdate('Y-m-d\TH:i:s\Z', time() + 3700 * 86400); // beyond the default limit of 3650 days
$soon = gmdate('Y-m-d\TH:i:s\Z', time() + 3600);
check('a retain-until date beyond object_lock_max_days is refused', code(fn () => $s3->putObject(['Bucket' => $lb, 'Key' => 'far.txt', 'Body' => 'x',
    'ObjectLockMode' => 'COMPLIANCE', 'ObjectLockRetainUntilDate' => $far])) === 'InvalidArgument');
check('... and nothing was stored', code(fn () => $s3->headObject(['Bucket' => $lb, 'Key' => 'far.txt'])) !== 'none');
check('the same date on a multipart upload is refused', code(fn () => $s3->createMultipartUpload(['Bucket' => $lb, 'Key' => 'far.bin',
    'ObjectLockMode' => 'COMPLIANCE', 'ObjectLockRetainUntilDate' => $far])) === 'InvalidArgument');
check('a date within the limit is accepted', code(fn () => $s3->putObject(['Bucket' => $lb, 'Key' => 'near.txt', 'Body' => 'x',
    'ObjectLockMode' => 'GOVERNANCE', 'ObjectLockRetainUntilDate' => $soon])) === 'none');
check('extending a retention beyond the limit is refused', code(fn () => $s3->putObjectRetention(['Bucket' => $lb, 'Key' => 'near.txt',
    'Retention' => ['Mode' => 'GOVERNANCE', 'RetainUntilDate' => $far]])) === 'InvalidArgument');
$out = cli('key:create --name=lock-test');
preg_match('/Access key: (\S+)/', $out, $m1);
preg_match('/Secret key: (\S+)/', $out, $m2);
file_put_contents(__DIR__ . "/docker/policy-lock-$sfx.json", json_encode(['Version' => '2012-10-17', 'Statement' => [
    ['Effect' => 'Allow', 'Action' => ['s3:PutObject', 's3:GetObject'], 'Resource' => ["arn:aws:s3:::$lb/*"]],
]]));
cli('key:policy ' . ($m1[1] ?? '') . " /app/tests/docker/policy-lock-$sfx.json");
@unlink(__DIR__ . "/docker/policy-lock-$sfx.json");
$lp = client($endpoint, $m1[1] ?? '', $m2[1] ?? '');
check('a key whose policy allows only PutObject can upload', code(fn () => $lp->putObject(['Bucket' => $lb, 'Key' => 'plain.txt', 'Body' => 'x'])) === 'none');
check('... but not set a retention (needs s3:PutObjectRetention)', code(fn () => $lp->putObject(['Bucket' => $lb, 'Key' => 'kept.txt', 'Body' => 'x',
    'ObjectLockMode' => 'GOVERNANCE', 'ObjectLockRetainUntilDate' => $soon])) === 'AccessDenied');
check('... nor a legal hold (needs s3:PutObjectLegalHold)', code(fn () => $lp->putObject(['Bucket' => $lb, 'Key' => 'held.txt', 'Body' => 'x',
    'ObjectLockLegalHoldStatus' => 'ON'])) === 'AccessDenied');
cli('key:delete ' . ($m1[1] ?? ''));
$rule = static fn (array $r) => ['Bucket' => $lb, 'ObjectLockConfiguration' => ['ObjectLockEnabled' => 'Enabled', 'Rule' => ['DefaultRetention' => ['Mode' => 'GOVERNANCE'] + $r]]];
check('a default retention beyond the limit is refused', code(fn () => $s3->putObjectLockConfiguration($rule(['Days' => 4000]))) === 'InvalidRetentionPeriod');
check('... also when given in years', code(fn () => $s3->putObjectLockConfiguration($rule(['Years' => 11]))) === 'InvalidRetentionPeriod');
check('a default retention within the limit is accepted', code(fn () => $s3->putObjectLockConfiguration($rule(['Days' => 1]))) === 'none');

// ----------------------------------------------------- sealed access-key secrets
echo "Sealed access-key secrets\n";
$out = cli('install');
$s0 = storedSecret($ak);
check('install seals access-key secrets with the master key', str_starts_with($s0, 'enc1:') && !str_contains($s0, $sk), trim($out));
check('a sealed key still signs requests', code(fn () => $s3->listBuckets()) === 'none');
$ro = client($endpoint, (string) getenv('RO_AK'), (string) getenv('RO_SK'));
$c = code(fn () => $ro->listObjectsV2(['Bucket' => 'alpha'])); // the read-only test key is limited to bucket alpha
check('... and so does a sealed read-only key', str_starts_with(storedSecret((string) getenv('RO_AK')), 'enc1:') && in_array($c, ['none', 'NoSuchBucket'], true), $c);
check('the console refuses a wrong secret', consoleLogin($endpoint, $ak, $sk . 'x') === 401);
check('... and signs in with the right one', consoleLogin($endpoint, $ak, $sk) === 303);
check('running install again changes nothing', !str_contains(cli('install'), 'Sealed') && storedSecret($ak) === $s0);
$out = cli('key:create --name=sealed-test');
preg_match('/Access key: (\S+)/', $out, $m1);
preg_match('/Secret key: (\S+)/', $out, $m2);
check('new keys are stored sealed', str_starts_with(storedSecret($m1[1] ?? ''), 'enc1:'));
check('... and work', code(fn () => client($endpoint, $m1[1] ?? '', $m2[1] ?? '')->listObjectsV2(['Bucket' => $pb])) === 'none');
cli('key:delete ' . ($m1[1] ?? ''));

// ------------------------------------------------------------ master key file
echo "Master key rotation\n";
$f0 = (string) file_get_contents($keyFile);
$k0 = Crypto::parseKeys($f0);
register_shutdown_function(static function () use ($keyFile, $k0): void {
    // Safety net for the shared key file: never leave it without a key it had at the start.
    $now = array_map('bin2hex', Crypto::parseKeys((string) @file_get_contents($keyFile)));
    if (array_diff(array_map('bin2hex', $k0), $now)) {
        file_put_contents($keyFile, implode("\n", array_unique(array_merge(array_map('bin2hex', $k0), $now))) . "\n");
        echo "  (put back keys that were missing from the key file)\n";
    }
});
$baks = static fn () => array_merge(glob($keyFile . '.bak-*') ?: [], glob($keyFile . '.old-*') ?: [], glob($keyFile . '.tmp-*') ?: []);
$extras0 = $baks();
$eb = "rv-enc-$sfx";
$buckets[] = $eb;
$s3->createBucket(['Bucket' => $eb]);
$s3->putObject(['Bucket' => $eb, 'Key' => 'e.txt', 'Body' => 'encrypted body', 'ServerSideEncryption' => 'AES256']);

$h0 = hash_file('sha256', $keyFile);
$out = helper('rotate-full-disk');
check('a key-file write that fails leaves the key file unchanged', hash_file('sha256', $keyFile) === $h0
    && str_contains($out, 'was not changed') && !str_contains($out, 'exit=0'), trim($out));
check('... and leaves no temporary or backup file behind', array_diff($baks(), $extras0) === []);
check('... and objects still read', body($s3, $eb, 'e.txt') === 'encrypted body');

helper("corrupt-key $eb e.txt");
$out = cli('key:rotate-master --drop-old');
check('--drop-old refuses while a data key cannot be opened', hash_file('sha256', $keyFile) === $h0 && str_contains($out, 'NOT removed'), trim($out));
helper("restore-key $eb e.txt");
check('... and the object reads again once its key is put back', body($s3, $eb, 'e.txt') === 'encrypted body');

$out = cli('key:rotate-master');
$k1 = Crypto::parseKeys((string) file_get_contents($keyFile));
$new = array_values(array_diff($baks(), $extras0));
check('rotation adds a key on top and keeps the old ones', count($k1) === count($k0) + 1 && array_slice($k1, 1) === $k0, trim($out));
check('rotation keeps a verified copy of the previous key file', count($new) === 1 && str_contains($new[0], '.bak-')
    && Crypto::parseKeys((string) file_get_contents($new[0])) === $k0);
check('encrypted objects read after rotation', body($s3, $eb, 'e.txt') === 'encrypted body');
check('rotation re-seals access-key secrets with the new key', openWith(storedSecret($ak), $k1[0]) === $sk && code(fn () => $s3->listBuckets()) === 'none');
// Put the shared key file back: re-wrap this server's keys with the original current key, then restore the file.
file_put_contents($keyFile, implode("\n", array_map('bin2hex', array_merge([$k0[0], $k1[0]], array_slice($k0, 1)))) . "\n");
$out = cli('key:rotate-master --rewrap');
file_put_contents($keyFile, $f0);
check('with the original key file back, encrypted objects still read', body($s3, $eb, 'e.txt') === 'encrypted body', trim($out));
check('... and access keys still work', openWith(storedSecret($ak), $k0[0]) === $sk && code(fn () => $s3->listBuckets()) === 'none');
foreach (array_diff($baks(), $extras0) as $f) {
    @unlink($f);
}

// ------------------------------------------------- completing multipart uploads
echo "Completing multipart uploads\n";
$raw = '';
$status = 0;
$default = \Aws\default_http_handler();
$cap = new S3Client([ // keeps the status and raw body of each response in $status and $raw
    'version' => 'latest', 'region' => 'us-east-1', 'endpoint' => $endpoint, 'use_path_style_endpoint' => true,
    'credentials' => ['key' => $ak, 'secret' => $sk], 'retries' => 0,
    'http_handler' => static function ($request, array $options) use ($default, &$raw, &$status) {
        $keep = static function ($response) use (&$raw, &$status): void {
            $status = $response ? $response->getStatusCode() : 0;
            $raw = $response ? (string) $response->getBody() : '';
            $response?->getBody()->rewind();
        };
        return $default($request, $options)->then(
            static function ($response) use ($keep) {
                $keep($response);
                return $response;
            },
            static function ($reason) use ($keep) { // error statuses arrive as a rejection
                $keep(is_array($reason) ? ($reason['response'] ?? null) : null);
                return new \GuzzleHttp\Promise\RejectedPromise($reason);
            }
        );
    },
]);
$parts = static fn (string $etag) => ['Parts' => [['PartNumber' => 1, 'ETag' => $etag]]];
$mb = "rv-mpu-$sfx";
$buckets[] = $mb;
$s3->createBucket(['Bucket' => $mb]);
$s3->putBucketVersioning(['Bucket' => $mb, 'VersioningConfiguration' => ['Status' => 'Enabled']]);
// The test servers start the keepalive after 1 second (complete_keepalive_seconds).
$up = $s3->createMultipartUpload(['Bucket' => $mb, 'Key' => 'quick.bin'])['UploadId'];
$e = $s3->uploadPart(['Bucket' => $mb, 'Key' => 'quick.bin', 'UploadId' => $up, 'PartNumber' => 1, 'Body' => str_repeat('q', 1000)])['ETag'];
$r = $cap->completeMultipartUpload(['Bucket' => $mb, 'Key' => 'quick.bin', 'UploadId' => $up, 'MultipartUpload' => $parts($e)]);
check('a quick complete gets an ordinary response, without keepalive whitespace', (bool) preg_match('/^<\?xml[^>]*\?>\s{0,2}<CompleteMultipartUploadResult/', $raw)
    && ($r['Key'] ?? '') === 'quick.bin', substr($raw, 0, 80));
$up = $s3->createMultipartUpload(['Bucket' => $mb, 'Key' => 'missing.bin'])['UploadId'];
$e = $s3->uploadPart(['Bucket' => $mb, 'Key' => 'missing.bin', 'UploadId' => $up, 'PartNumber' => 1, 'Body' => 'part one'])['ETag'];
helper("drop-part $up 1");
$c = code(fn () => $cap->completeMultipartUpload(['Bucket' => $mb, 'Key' => 'missing.bin', 'UploadId' => $up, 'MultipartUpload' => $parts($e)]));
check('a failure before the keepalive starts gets an ordinary error status', $c !== 'none' && $status >= 500, "$c $status");
check('a part list that does not match is refused before any response starts', code(fn () => $cap->completeMultipartUpload(['Bucket' => $mb, 'Key' => 'missing.bin',
    'UploadId' => $up, 'MultipartUpload' => $parts('"00000000000000000000000000000000"')])) === 'InvalidPart' && $status === 400);
$s3->abortMultipartUpload(['Bucket' => $mb, 'Key' => 'missing.bin', 'UploadId' => $up]);

$up = $s3->createMultipartUpload(['Bucket' => $mb, 'Key' => 'slow.bin'])['UploadId'];
$e = $s3->uploadPart(['Bucket' => $mb, 'Key' => 'slow.bin', 'UploadId' => $up, 'PartNumber' => 1, 'Body' => str_repeat('s', 100000)])['ETag'];
$out = helper("slow-part $up 1 3");
$t = microtime(true);
$r = $cap->completeMultipartUpload(['Bucket' => $mb, 'Key' => 'slow.bin', 'UploadId' => $up, 'MultipartUpload' => $parts($e)]);
check('a slow complete answers 200 at once and sends whitespace until the result', microtime(true) - $t >= 2 && $status === 200
    && (bool) preg_match('/^<\?xml[^>]*\?>\s{8192,}<CompleteMultipartUploadResult/', $raw), trim($out) . ' ' . substr($raw, 0, 60));
check('... which the SDK reads as the result', ($r['Key'] ?? '') === 'slow.bin' && str_ends_with((string) ($r['ETag'] ?? ''), '-1"'));
check('... with the version ID that was stored', ($r['VersionId'] ?? '') !== ''
    && $r['VersionId'] === ($s3->headObject(['Bucket' => $mb, 'Key' => 'slow.bin'])['VersionId'] ?? ''));
check('... and the object is whole', body($s3, $mb, 'slow.bin') === str_repeat('s', 100000));

$up = $s3->createMultipartUpload(['Bucket' => $mb, 'Key' => 'cut.bin'])['UploadId'];
$e = $s3->uploadPart(['Bucket' => $mb, 'Key' => 'cut.bin', 'UploadId' => $up, 'PartNumber' => 1, 'Body' => str_repeat('c', 100000)])['ETag'];
helper("slow-part $up 1 3 5");
$c = code(fn () => $cap->completeMultipartUpload(['Bucket' => $mb, 'Key' => 'cut.bin', 'UploadId' => $up, 'MultipartUpload' => $parts($e)]));
check('a failure after the keepalive started is an <Error> in the 200 body', $status === 200 && (bool) preg_match('/^<\?xml[^>]*\?>\s{8192,}<Error><Code>/', $raw),
    "$status " . substr(trim($raw), 0, 120));
check('... which the AWS SDK for PHP raises (it cannot parse the body)', $c !== 'none', $c);
check('... the body ends with </Error>, which is how the JavaScript SDK spots it', str_ends_with($raw, '</Error>'));
check('... and is not valid XML, so no SDK can mistake it for a result', @simplexml_load_string($raw) === false);
check('... no object was stored, and the upload is kept so a retry can complete it', code(fn () => $s3->headObject(['Bucket' => $mb, 'Key' => 'cut.bin'])) !== 'none'
    && code(fn () => $s3->listParts(['Bucket' => $mb, 'Key' => 'cut.bin', 'UploadId' => $up])) === 'none');
$s3->abortMultipartUpload(['Bucket' => $mb, 'Key' => 'cut.bin', 'UploadId' => $up]);

// ---------------------------------------------------------------------- scrub
echo "Scrub\n";
$sb = "0rv-scrub-$sfx"; // sorts before the other buckets, so the scan reaches it first
$buckets[] = $sb;
foreach ($s3->listBuckets()['Buckets'] ?? [] as $x) {
    if (str_starts_with($x['Name'], '0rv-scrub-')) {
        nuke($s3, $x['Name']); // left by an earlier run that stopped half way
    }
}
$s3->createBucket(['Bucket' => $sb]);
$cmds = [];
for ($i = 0; $i < 150; $i++) {
    $cmds[] = $s3->getCommand('PutObject', ['Bucket' => $sb, 'Key' => sprintf('k%03d', $i), 'Body' => "object $i"]);
}
$res = \Aws\CommandPool::batch($s3, $cmds, ['concurrency' => 5]);
check('150 objects stored for the scrub checks', count(array_filter($res, fn ($x) => $x instanceof \Aws\ResultInterface)) === 150);
$scrubTotal = static fn (array $r) => ($r['checked'] ?? 0) + ($r['skipped'] ?? 0) + ($r['changed'] ?? 0) + count($r['missing'] ?? []) + count($r['corrupt'] ?? []);
$out = cli('scrub --restart');
$full = json_decode(sh("cat $data/scrub.json"), true) ?: [];
check('a full pass finds nothing wrong in the new bucket', !str_contains($out, "$sb/") && ($full['complete'] ?? false) === true, trim($out));
$slow = json_decode(trim(helper('scrub-slow')), true) ?: [];
check('a pass stopped by its time limit saves where it stopped', ($slow['complete'] ?? true) === false && isset($slow['cursor']['table']), json_encode($slow));
$out = cli('scrub');
$rest = json_decode(sh("cat $data/scrub.json"), true) ?: [];
check('the next run carries on from there and completes the pass', str_contains($out, 'in this pass') && ($rest['complete'] ?? false) === true
    && ($rest['pass_started_at'] ?? 0) === ($slow['pass_started_at'] ?? -1), trim($out));
check('... having looked at every file exactly once', $scrubTotal($rest) === $scrubTotal($full) && $scrubTotal($slow) < $scrubTotal($full),
    $scrubTotal($slow) . ' + rest = ' . $scrubTotal($rest) . ', full pass ' . $scrubTotal($full));
helper("drop-blob $sb k010");
$out = cli('scrub --restart');
check('a file lost from disk is reported as missing', str_contains($out, "MISSING  $sb/k010"), trim($out));
$raceOut = helper("scrub-race $sb k120");
$race = json_decode(trim((string) strrchr("\n" . trim($raceOut), "\n")), true) ?: []; // the last line: logged lines come first
$missing = array_map(fn ($x) => $x['bucket'] . '/' . $x['key'], $race['missing'] ?? []);
check('an object deleted while the scan runs is not reported (and does not crash the scan)', ($race['changed'] ?? 0) >= 1 && !in_array("$sb/k120", $missing, true)
    && ($race['complete'] ?? false) === true, $race ? json_encode(array_intersect_key($race, ['changed' => 1, 'missing' => 1, 'complete' => 1])) : substr(trim($raceOut), 0, 400));
check('... while the lost file still is', in_array("$sb/k010", $missing, true));
helper("sql-run \"UPDATE objects SET content_hash = 'missing' WHERE bucket = ? AND object_key = ?\" $sb k020");
helper("sql-run \"UPDATE objects SET content_hash = '' WHERE bucket = ? AND object_key = ?\" $sb k010");
$out = cli('scrub --backfill --restart');
$hash = static fn (string $k) => (string) (json_decode(helper("sql \"SELECT content_hash FROM objects WHERE bucket = ? AND object_key = ?\" $sb $k"), true)[0]['content_hash'] ?? '?');
check('backfill gives a checksum back to a file an older version marked missing', !in_array($hash('k020'), ['', 'missing', '?'], true) && str_contains($hash('k020'), ':'), trim($out));
check('backfill leaves a file that is really missing without a checksum', $hash('k010') === '' && str_contains($out, "MISSING  $sb/k010"));

// ------------------------------------------------------------ event notifications
echo "Event notifications\n";
$vb = "rv-ev-$sfx";
$buckets[] = $vb;
$s3->createBucket(['Bucket' => $vb]);
$out = cli("notify:target-add --endpoint=http://127.0.0.1:9/never --token=rv-token-$sfx");
preg_match('/ID: (\S+)/', $out, $tm);
preg_match('/(arn:s3store:sqs::\S+:webhook)/', $out, $am);
$tid = $tm[1] ?? '';
$s3->putBucketNotificationConfiguration(['Bucket' => $vb, 'NotificationConfiguration' => ['QueueConfigurations' => [[
    'Id' => 'get', 'QueueArn' => $am[1] ?? '', 'Events' => ['s3:ObjectAccessed:*'],
]]]]);
$etag = (string) $s3->putObject(['Bucket' => $vb, 'Key' => 'e.txt', 'Body' => 'event body'])['ETag'];
$queued = static fn (): int => (int) (json_decode(helper("sql \"SELECT COUNT(*) AS n FROM event_queue WHERE target = ?\" $tid"), true)[0]['n'] ?? -1);
$s3->getObject(['Bucket' => $vb, 'Key' => 'e.txt']);
$n = $queued();
check('a download queues an ObjectAccessed event', $n === 1, "queued: $n");
$c = code(fn () => $s3->getObject(['Bucket' => $vb, 'Key' => 'e.txt', 'IfNoneMatch' => $etag]));
check('a 304 answer to If-None-Match queues none', $queued() === 1, $c);
code(fn () => $s3->getObject(['Bucket' => $vb, 'Key' => 'e.txt', 'IfMatch' => '"00000000000000000000000000000000"']));
code(fn () => $s3->getObject(['Bucket' => $vb, 'Key' => 'e.txt', 'Range' => 'bytes=500-600']));
check('... nor do a 412 and a 416', $queued() === 1);
$out = cli('notify:target-add --endpoint=http://127.0.0.1:9/' . str_repeat('a', 520));
check('a webhook URL over 512 characters is refused with a clear message', str_contains($out, 'at most 512 characters') && !str_contains($out, 'ID:'), trim($out));
$entry = auditEntry(fn ($e) => ($e['source'] ?? '') === 'cli' && ($e['api'] ?? '') === 'notify:target-add' && ($e['error'] ?? '') === '');
check('admin commands are in the audit log, without their token or URL', $entry !== null && ($entry['options']['token'] ?? '') === 'REDACTED'
    && ($entry['options']['endpoint'] ?? '') === 'REDACTED' && !inAuditLog("rv-token-$sfx"), json_encode($entry));
check('... and so are refused ones, with the reason', auditEntry(fn ($e) => ($e['source'] ?? '') === 'cli' && ($e['api'] ?? '') === 'notify:target-add'
    && str_contains((string) ($e['error'] ?? ''), '512')) !== null);
cli("notify:target-delete $tid");

// --------------------------------------------------------------- key policies
echo "Key policies\n";
$t = microtime(true);
$g1 = S3Store\Policy::glob(str_repeat('*a', 30) . '*b', str_repeat('a', 5000) . 'b');
$g2 = S3Store\Policy::glob(str_repeat('*a', 30) . '*b', str_repeat('a', 5000));
check('unit: many wildcards against a long key give the right answer, quickly', $g1 && !$g2 && microtime(true) - $t < 2, sprintf('%.2fs', microtime(true) - $t));
check('unit: * is any run, ? one byte, case matters unless asked not to', S3Store\Policy::glob('a?c*', 'abcdef') && !S3Store\Policy::glob('a?c', 'ac')
    && S3Store\Policy::glob('*', '') && S3Store\Policy::glob('a*', 'a') && !S3Store\Policy::glob('a*b', 'ab c')
    && !S3Store\Policy::glob('photos/*', 'Photos/x') && S3Store\Policy::glob('s3:get*', 's3:GetObject', true));
$norm = static function (array $extra): string {
    try {
        S3Store\Policy::normalise((string) json_encode(['Version' => '2012-10-17', 'Statement' => [$extra + ['Effect' => 'Allow', 'Action' => 's3:GetObject', 'Resource' => 'arn:aws:s3:::b/*']]]));
        return 'ok';
    } catch (\InvalidArgumentException $e) {
        return $e->getMessage();
    }
};
check('a CIDR range that is not valid is refused when the policy is saved', str_contains($norm(['Condition' => ['IpAddress' => ['aws:SourceIp' => ['10.0.0.0/33']]]]), 'not an IP address'));
check('... and so is a value that is not an address at all', str_contains($norm(['Condition' => ['NotIpAddress' => ['aws:SourceIp' => 'office']]]), 'not an IP address'));
check('IPv4 and IPv6 addresses and ranges are accepted', $norm(['Condition' => ['IpAddress' => ['aws:SourceIp' => ['10.0.0.0/8', '192.0.2.7', '2001:db8::/32']]]]) === 'ok');
check('an unsupported policy variable is refused', str_contains($norm(['Resource' => 'arn:aws:s3:::b/${aws:PrincipalTag/team}/*']), 'not supported'));
check('${aws:username} is accepted', $norm(['Resource' => 'arn:aws:s3:::b/home/${aws:username}/*']) === 'ok');

$kb = "rv-kp-$sfx";
$buckets[] = $kb;
$s3->createBucket(['Bucket' => $kb]);
$s3->putBucketVersioning(['Bucket' => $kb, 'VersioningConfiguration' => ['Status' => 'Enabled']]);
$out = cli('key:create --name=policy-test');
preg_match('/Access key: (\S+)/', $out, $m1);
preg_match('/Secret key: (\S+)/', $out, $m2);
$pak = $m1[1] ?? '';
$pc = client($endpoint, $pak, $m2[1] ?? '');
$policyFile = static function (string $name, array $statements) use ($sfx): string {
    file_put_contents(__DIR__ . "/docker/$name-$sfx.json", json_encode(['Version' => '2012-10-17', 'Statement' => $statements], JSON_UNESCAPED_SLASHES));
    return "/app/tests/docker/$name-$sfx.json";
};
$deep = str_repeat('x*', 20) . 'y';
$pol = $policyFile('policy-kp', [
    ['Effect' => 'Allow', 'Action' => ['s3:GetObject', 's3:GetObjectVersion', 's3:PutObject', 's3:PutObjectTagging'], 'Resource' => "arn:aws:s3:::$kb/home/\${aws:username}/*"],
    ['Effect' => 'Allow', 'Action' => 's3:ListBucket', 'Resource' => "arn:aws:s3:::$kb", 'Condition' => ['StringLike' => ['s3:prefix' => 'home/${aws:username}/*']]],
    ['Effect' => 'Deny', 'Action' => 's3:GetObject', 'Resource' => "arn:aws:s3:::$kb/home/*$deep"],
    ['Effect' => 'Deny', 'Action' => 's3:PutObjectTagging', 'Resource' => "arn:aws:s3:::$kb/*", 'Condition' => ['StringEquals' => ['s3:RequestObjectTag/class' => 'secret']]],
    ['Effect' => 'Deny', 'Action' => 's3:GetObject*', 'Resource' => "arn:aws:s3:::$kb/*", 'Condition' => ['StringEquals' => ['s3:ExistingObjectTag/class' => 'secret']]],
]);
$out = cli("key:policy $pak $pol");
check('a policy with variables, wildcards and tag conditions is saved', str_contains($out, 'Policy set'), trim($out));
check('${aws:username}: the key may write under its own home folder', code(fn () => $pc->putObject(['Bucket' => $kb, 'Key' => "home/$pak/a.txt", 'Body' => 'mine'])) === 'none');
check('... but not under another one', code(fn () => $pc->putObject(['Bucket' => $kb, 'Key' => 'home/someone/a.txt', 'Body' => 'x'])) === 'AccessDenied');
check('... and may list its own folder only', code(fn () => $pc->listObjectsV2(['Bucket' => $kb, 'Prefix' => "home/$pak/"])) === 'none'
    && code(fn () => $pc->listObjectsV2(['Bucket' => $kb, 'Prefix' => 'home/'])) === 'AccessDenied');
$long = "home/$pak/" . str_repeat('x', 900) . 'y';
$s3->putObject(['Bucket' => $kb, 'Key' => $long, 'Body' => 'deep']);
check('a Deny with many wildcards still applies to a long key', code(fn () => $pc->getObject(['Bucket' => $kb, 'Key' => $long])) === 'AccessDenied');
check('... while the key reads its other objects', body($pc, $kb, "home/$pak/a.txt") === 'mine');
$tag = static fn (string $v) => ['TagSet' => [['Key' => 'class', 'Value' => $v]]];
check('s3:RequestObjectTag is checked against the tags in a PutObjectTagging body', code(fn () => $pc->putObjectTagging(['Bucket' => $kb, 'Key' => "home/$pak/a.txt", 'Tagging' => $tag('secret')])) === 'AccessDenied');
check('... so other tags are allowed', code(fn () => $pc->putObjectTagging(['Bucket' => $kb, 'Key' => "home/$pak/a.txt", 'Tagging' => $tag('public')])) === 'none');
$v1 = (string) $s3->putObject(['Bucket' => $kb, 'Key' => "home/$pak/v.txt", 'Body' => 'old secret', 'Tagging' => 'class=secret'])['VersionId'];
$s3->putObject(['Bucket' => $kb, 'Key' => "home/$pak/v.txt", 'Body' => 'new public', 'Tagging' => 'class=public']);
check('s3:ExistingObjectTag looks at the version asked for: the current one reads', body($pc, $kb, "home/$pak/v.txt") === 'new public');
check('... and the older, secret-tagged version does not', code(fn () => $pc->getObject(['Bucket' => $kb, 'Key' => "home/$pak/v.txt", 'VersionId' => $v1])) === 'AccessDenied');
$bad = $policyFile('policy-bad', [['Effect' => 'Allow', 'Action' => 's3:GetObject', 'Resource' => "arn:aws:s3:::$kb/*", 'Condition' => ['IpAddress' => ['aws:SourceIp' => '10.0.0.0/33']]]]);
$out = cli("key:policy $pak $bad");
check('key:policy refuses a bad CIDR and keeps the policy the key had', str_contains($out, 'not an IP address or CIDR range')
    && code(fn () => $pc->putObject(['Bucket' => $kb, 'Key' => "home/$pak/b.txt", 'Body' => 'x'])) === 'none', trim($out));
$adminPolicy = static function () use ($ak): string { // '' when none: keys made before policies existed hold NULL
    $row = json_decode(helper("sql \"SELECT policy FROM access_keys WHERE access_key = ?\" $ak"), true)[0] ?? null;
    return $row === null ? '?' : (string) $row['policy'];
};
$out = cli("key:policy $ak $pol");
check('a policy on an admin key is refused (CLI)', str_contains($out, 'Admin keys have full access') && $adminPolicy() === '', trim($out));
$session = consoleSession($endpoint, $ak, $sk);
$st = consolePost($endpoint, $session, '/keys/policy', ['ak' => $ak, 'policy' => (string) file_get_contents(__DIR__ . "/docker/policy-kp-$sfx.json")]);
$page = consoleGet($endpoint, $session[0], '/keys');
check('... and in the console', in_array($st, [302, 303], true) && str_contains($page, 'Admin keys have full access and take no policy') && $adminPolicy() === '', "status $st");
$entry = auditEntry(fn ($e) => ($e['source'] ?? '') === 'console' && ($e['api'] ?? '') === 'console/keys/policy');
check('console actions are in the audit log with their outcome, without the policy text', $entry !== null && ($entry['error'] ?? '') === 'InvalidArgument'
    && ($entry['accessKey'] ?? '') === $ak && ($entry['fields']['ak'] ?? '') === $ak && !isset($entry['fields']['policy']), json_encode($entry));
cli("key:delete $pak");
@unlink(__DIR__ . "/docker/policy-kp-$sfx.json");
@unlink(__DIR__ . "/docker/policy-bad-$sfx.json");

// -------------------------------------------------------------------- metrics
echo "Metrics\n";
$mt = ['Authorization: Bearer test-metrics-token'];
$st = http('BREW', "$endpoint/$kb")[0];
[, $m] = http('GET', "$endpoint/minio/v2/metrics/cluster", $mt);
check('a request with a made-up method is counted as OTHER', str_contains($m, 's3store_requests_total{method="OTHER"') && !str_contains($m, 'BREW'), "status $st");
helper('metrics-cache 0 4242');
[, $m] = http('GET', "$endpoint/minio/v2/metrics/cluster", $mt);
check('the database figures come from the cache while it is fresh', str_contains($m, "\ns3store_buckets_total 4242\n"), substr($m, 0, 200));
helper('metrics-cache 600 4242');
[, $m] = http('GET', "$endpoint/minio/v2/metrics/cluster", $mt);
check('... and are counted again once it is older than metrics_cache_seconds', !str_contains($m, 's3store_buckets_total 4242')
    && (bool) preg_match('/\ns3store_buckets_total [1-9]\d*\n/', $m) && (bool) preg_match('/\ns3store_metrics_cache_age_seconds [01]\n/', $m));

// ------------------------------------------------------------- reverse proxies
echo "Reverse proxies\n";
$saved = $_SERVER;
$_SERVER = ['REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/', 'SCRIPT_NAME' => '/index.php', 'HTTP_HOST' => 'example.test', 'REMOTE_ADDR' => '10.0.0.5',
    'HTTP_X_FORWARDED_FOR' => '198.51.100.1, 203.0.113.9, 10.0.0.7', 'HTTP_X_FORWARDED_PROTO' => 'https'];
$r1 = S3Store\Request::fromGlobals(false, null, ['10.0.0.0/8']);
$r2 = S3Store\Request::fromGlobals(false, null, []);
$_SERVER['REMOTE_ADDR'] = '192.0.2.50';
$r3 = S3Store\Request::fromGlobals(false, null, ['10.0.0.0/8']);
$_SERVER = $saved;
check('unit: behind a trusted proxy, the client is the right-most address that is not a proxy', $r1->clientIp === '203.0.113.9' && $r1->scheme === 'https', "$r1->clientIp $r1->scheme");
check('unit: without trusted_proxies, X-Forwarded-For and -Proto are ignored', $r2->clientIp === '10.0.0.5' && $r2->scheme === 'http');
check('unit: a request from elsewhere cannot claim an address or HTTPS', $r3->clientIp === '192.0.2.50' && $r3->scheme === 'http');

// ----------------------------------------------------------------------- logs
echo "Logs\n";
$ck = random_bytes(32);
$wrong = client($endpoint, $ak, $sk . 'x');
$c = code(fn () => withHeaders($wrong, 'PutObject', ['Bucket' => $kb, 'Key' => 'sig.txt', 'Body' => 'x'], ssec($ck)));
$logs = '';
for ($i = 0; $i < 10 && !str_contains($logs, 'customer-key:'); $i++) {
    usleep(300000);
    $logs = (string) shell_exec('docker compose logs --since 2m 2>&1');
}
check('with debug_signatures on, a mismatch is logged with the SSE-C key blanked out', $c === 'SignatureDoesNotMatch'
    && str_contains($logs, 'x-amz-server-side-encryption-customer-key:REDACTED') && !str_contains($logs, base64_encode($ck)), $c);

// -------------------------------------------------- replication of SSE-C objects
echo "Replication of SSE-C objects\n";
$rb = "rv-repl-$sfx";
$buckets[] = $rb;
$s3->createBucket(['Bucket' => $rb]);
$s3->putBucketVersioning(['Bucket' => $rb, 'VersioningConfiguration' => ['Status' => 'Enabled']]);
$out = cli("replicate:target-add --endpoint=http://127.0.0.1:9 --bucket=nowhere --access-key=RVTEST --secret-key=rv-secret-$sfx");
preg_match('/target (\w+)\./', $out, $rt);
$rtid = $rt[1] ?? '';
cli("replicate:rule-add $rb $rtid");
$s3->putObject(['Bucket' => $rb, 'Key' => 'plain.txt', 'Body' => 'plain']);
withHeaders($s3, 'PutObject', ['Bucket' => $rb, 'Key' => 'sealed.bin', 'Body' => 'customer encrypted'], ssec($ck));
$repl = static fn (string $k): string => (string) (json_decode(helper("sql \"SELECT repl_status AS s FROM objects WHERE bucket = ? AND object_key = ?\" $rb $k"), true)[0]['s'] ?? '?');
$inQueue = static fn (string $k): int => (int) (json_decode(helper("sql \"SELECT COUNT(*) AS n FROM repl_queue WHERE bucket = ? AND object_key = ?\" $rb $k"), true)[0]['n'] ?? -1);
check('a plain object is queued for replication', $repl('plain.txt') === 'PENDING' && $inQueue('plain.txt') === 1, $repl('plain.txt'));
check('an SSE-C object is not (the server cannot read it without the key)', $repl('sealed.bin') === '' && $inQueue('sealed.bin') === 0, $repl('sealed.bin'));
$out = cli("batch:replicate $rb");
check('batch:replicate skips SSE-C objects and says so', str_contains($out, 'Queued 1 object') && str_contains($out, 'Skipped 1 object') && $inQueue('sealed.bin') === 0, trim($out));
cli("replicate:rule-delete $rb");
cli("replicate:target-delete $rtid");
// The console's "copy existing objects" option uses the same code: pages, SSE-C skipped.
helper("sql-run \"DELETE FROM repl_queue WHERE bucket = ?\" $rb");
$st = consolePost($endpoint, $session, '/settings/replication/add', ['b' => $rb, 'endpoint' => 'http://127.0.0.1:9', 'bucket' => 'nowhere',
    'target_ak' => 'RVTEST2', 'target_sk' => "rv-secret2-$sfx", 'region' => '', 'prefix' => '', 'existing' => '1']);
$page = consoleGet($endpoint, $session[0], '/settings?b=' . $rb);
check('the console queues existing objects but skips SSE-C ones, and says so', $st === 303 && $inQueue('plain.txt') === 1 && $inQueue('sealed.bin') === 0
    && str_contains($page, '1 existing object queued') && str_contains($page, 'Skipped 1 object'), "status $st, queued " . $inQueue('plain.txt') . '/' . $inQueue('sealed.bin'));
cli("replicate:rule-delete $rb");
foreach (json_decode(helper("sql \"SELECT id FROM replication_targets WHERE access_key = ?\" RVTEST2"), true) ?: [] as $row) {
    cli('replicate:target-delete ' . $row['id']);
}
helper("sql-run \"DELETE FROM repl_queue WHERE bucket = ?\" $rb");
check("the target's secret key is not in the audit log", !inAuditLog("rv-secret-$sfx") && !inAuditLog("rv-secret2-$sfx"));

// ------------------------------------------------------- keys and deleting buckets
echo "Object keys and deleting buckets\n";
check('a key that is not valid UTF-8 is refused', code(fn () => $s3->putObject(['Bucket' => $kb, 'Key' => "bad-\xFF\xFE.txt", 'Body' => 'x'])) === 'InvalidArgument');
$dbk = "rv-del-$sfx";
$s3->createBucket(['Bucket' => $dbk]);
$u = (string) $s3->createMultipartUpload(['Bucket' => $dbk, 'Key' => 'open.bin'])['UploadId'];
$s3->uploadPart(['Bucket' => $dbk, 'Key' => 'open.bin', 'UploadId' => $u, 'PartNumber' => 1, 'Body' => 'part']);
$s3->putObject(['Bucket' => $dbk, 'Key' => 'x.txt', 'Body' => 'x']);
check('a bucket with an object in it is not deleted', code(fn () => $s3->deleteBucket(['Bucket' => $dbk])) === 'BucketNotEmpty');
$s3->deleteObject(['Bucket' => $dbk, 'Key' => 'x.txt']);
$count = static fn (string $sql, string $arg): int => (int) (json_decode(helper("sql \"$sql\" $arg"), true)[0]['n'] ?? -1);
check('an empty bucket is deleted with its unfinished upload and parts', code(fn () => $s3->deleteBucket(['Bucket' => $dbk])) === 'none'
    && $count('SELECT COUNT(*) AS n FROM uploads WHERE id = ?', $u) === 0 && $count('SELECT COUNT(*) AS n FROM parts WHERE upload_id = ?', $u) === 0);

// ----------------------------------------------------- completing an upload twice
echo "Completing an upload twice at once\n";
$nr = new S3Client(['version' => 'latest', 'region' => 'us-east-1', 'endpoint' => $endpoint, 'use_path_style_endpoint' => true,
    'credentials' => ['key' => $ak, 'secret' => $sk], 'retries' => 0]);
$up = (string) $s3->createMultipartUpload(['Bucket' => $mb, 'Key' => 'twice.bin'])['UploadId'];
$e = (string) $s3->uploadPart(['Bucket' => $mb, 'Key' => 'twice.bin', 'UploadId' => $up, 'PartNumber' => 1, 'Body' => str_repeat('t', 100000)])['ETag'];
helper("slow-part $up 1 3");
$args = ['Bucket' => $mb, 'Key' => 'twice.bin', 'UploadId' => $up, 'MultipartUpload' => $parts($e)];
$res = \GuzzleHttp\Promise\Utils::settle([$nr->completeMultipartUploadAsync($args), $nr->completeMultipartUploadAsync($args)])->wait();
$states = array_map(static fn ($r) => $r['state'] === 'fulfilled' ? 'ok'
    : ($r['reason'] instanceof S3Exception ? (string) $r['reason']->getAwsErrorCode() : get_class($r['reason'])), $res);
sort($states);
check('one request assembles the object, the other is told another complete is under way', $states === ['OperationAborted', 'ok'], json_encode($states));
$vers = $s3->listObjectVersions(['Bucket' => $mb, 'Prefix' => 'twice.bin'])['Versions'] ?? [];
check('... so one version is stored, and it is whole', count($vers) === 1 && body($s3, $mb, 'twice.bin') === str_repeat('t', 100000), (string) count($vers));
check('a complete after that finds no upload', code(fn () => $nr->completeMultipartUpload($args)) === 'NoSuchUpload');

// ------------------------------------------------------------- version listings
echo "Listing versions\n";
$lv = "rv-lv-$sfx";
$buckets[] = $lv;
$s3->createBucket(['Bucket' => $lv]);
$s3->putBucketVersioning(['Bucket' => $lv, 'VersioningConfiguration' => ['Status' => 'Enabled']]);
foreach ([1, 2] as $round) {
    $cmds = [];
    foreach (array_merge(array_map(fn ($i) => sprintf('f%03d', $i), range(0, 119)), ['d/1', 'd/2', 'd/3']) as $k) {
        $cmds[] = $s3->getCommand('PutObject', ['Bucket' => $lv, 'Key' => $k, 'Body' => "v$round"]);
    }
    \Aws\CommandPool::batch($s3, $cmds, ['concurrency' => 5]);
}
$s3->deleteObject(['Bucket' => $lv, 'Key' => 'f005']); // a delete marker on top
$collect = static function (array $args) use ($s3, $lv): array {
    $items = [];
    foreach ($s3->getPaginator('ListObjectVersions', ['Bucket' => $lv] + $args) as $page) {
        foreach (array_merge($page['Versions'] ?? [], $page['DeleteMarkers'] ?? []) as $v) {
            $items[] = $v['Key'] . '@' . $v['VersionId'] . ($v['IsLatest'] ? '*' : '');
        }
        foreach ($page['CommonPrefixes'] ?? [] as $p) {
            $items[] = 'prefix:' . $p['Prefix'];
        }
    }
    sort($items);
    return $items;
};
$all = $collect([]);
check('123 keys: two versions each, a delete marker, one latest per key', count($all) === 247 && count(array_filter($all, fn ($x) => str_ends_with($x, '*'))) === 123, (string) count($all));
check('... the same when read in pages of 7', $collect(['MaxKeys' => 7]) === $all);
$delim = $collect(['Delimiter' => '/']);
check('with a delimiter, the d/ keys roll up into one common prefix', in_array('prefix:d/', $delim, true) && count($delim) === 242, (string) count($delim));
check('... the same in pages of 7', $collect(['Delimiter' => '/', 'MaxKeys' => 7]) === $delim);
$one = $s3->listObjectVersions(['Bucket' => $lv, 'Prefix' => 'f010'])['Versions'] ?? [];
check('versions of a key are listed newest first', count($one) === 2 && $one[0]['IsLatest'] && !$one[1]['IsLatest']
    && $one[0]['VersionId'] === ($s3->headObject(['Bucket' => $lv, 'Key' => 'f010'])['VersionId'] ?? ''));

// ------------------------------------------------------------------- cleanup
foreach ($buckets as $b) {
    nuke($s3, $b);
}
cli('scrub --restart'); // leave a report without this run's deliberately lost file
echo "\n$pass passed, $fail failed\n";
exit($fail ? 1 : 0);
