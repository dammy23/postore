<?php
declare(strict_types=1);

/*
 * End-to-end tests for tagging, key policies, SSE-C, event notifications, bitrot
 * scrub, health/metrics/audit and batch jobs.
 *
 *   php tests/round3_test.php ENDPOINT ADMIN_AK ADMIN_SK
 *
 * Environment:
 *   S3S_CLI    runs bin/s3store.php on the server, e.g.
 *              "docker compose exec -T -u www-data php-mysql php /app/bin/s3store.php"
 *   S3S_EXEC   runs a shell command in the server container, e.g. "docker compose exec -T php-mysql"
 *   S3S_DATA   the server's data_dir (e.g. /data-mysql)
 *   HOOK_URL   a webhook receiver the server can reach (tests/docker/hook.php, e.g. http://php:9099)
 *   HOOK_EXEC  runs a command where the receiver writes /tmp/hooks.jsonl, e.g. "docker compose exec -T php"
 * The server config must set ssec_allow_http => true, metrics_token => 'test-metrics-token',
 * audit_log => DATA/audit.log and notify_after_request => false (see tests/docker/config.php).
 */

require __DIR__ . '/vendor/autoload.php';

use Aws\S3\Exception\S3Exception;
use Aws\S3\S3Client;

[$_, $endpoint, $ak, $sk] = $argv + array_fill(0, 4, null);
if (!$sk) {
    exit("usage: php round3_test.php ENDPOINT AK SK\n");
}
$cli = getenv('S3S_CLI') ?: exit("S3S_CLI is required\n");
$exec = getenv('S3S_EXEC') ?: exit("S3S_EXEC is required\n");
$data = getenv('S3S_DATA') ?: '/data';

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
function sh(string $cmd): string
{
    global $exec;
    return (string) shell_exec($exec . ' sh -c ' . escapeshellarg($cmd) . ' 2>&1');
}
function body(S3Client $s3, string $b, string $k, array $extra = []): string
{
    return (string) $s3->getObject(['Bucket' => $b, 'Key' => $k] + $extra)['Body'];
}
function nuke(S3Client $s3, string $b): void
{
    try {
        foreach ($s3->listObjectVersions(['Bucket' => $b])->search('[Versions, DeleteMarkers][]') ?? [] as $v) {
            if ($v) {
                $s3->deleteObject(['Bucket' => $b, 'Key' => $v['Key'], 'VersionId' => $v['VersionId']]);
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
function ssec(string $key, string $prefix = 'x-amz-server-side-encryption-customer-'): array
{
    return [$prefix . 'algorithm' => 'AES256', $prefix . 'key' => base64_encode($key), $prefix . 'key-MD5' => base64_encode(md5($key, true))];
}
function http(string $url, array $headers = []): array
{
    $ctx = stream_context_create(['http' => ['ignore_errors' => true, 'header' => implode("\r\n", $headers)]]);
    $body = @file_get_contents($url, false, $ctx);
    $status = isset($http_response_header[0]) && preg_match('#\s(\d{3})\s#', $http_response_header[0], $m) ? (int) $m[1] : 0;
    return [$status, (string) $body];
}

$s3 = client($endpoint, $ak, $sk);
$sfx = substr(bin2hex(random_bytes(3)), 0, 6);

// ------------------------------------------------------------------ tagging
echo "Tagging\n";
$tb = "tags-$sfx";
$s3->createBucket(['Bucket' => $tb]);
$s3->putObject(['Bucket' => $tb, 'Key' => 'a.txt', 'Body' => 'a', 'Tagging' => 'project=blue&team=data%20ops']);
$t = $s3->getObjectTagging(['Bucket' => $tb, 'Key' => 'a.txt'])['TagSet'];
check('x-amz-tagging on PUT stored', count($t) === 2 && in_array(['Key' => 'team', 'Value' => 'data ops'], $t, true));
check('HEAD reports tag count', (int) ($s3->headObject(['Bucket' => $tb, 'Key' => 'a.txt'])['TagCount'] ?? 0) === 2
    || (int) ($s3->getObject(['Bucket' => $tb, 'Key' => 'a.txt'])['TagCount'] ?? 0) === 2);
$s3->putObjectTagging(['Bucket' => $tb, 'Key' => 'a.txt', 'Tagging' => ['TagSet' => [['Key' => 'x', 'Value' => '1']]]]);
check('PutObjectTagging replaces tags', $s3->getObjectTagging(['Bucket' => $tb, 'Key' => 'a.txt'])['TagSet'] === [['Key' => 'x', 'Value' => '1']]);
check('11 tags refused', code(fn () => $s3->putObjectTagging(['Bucket' => $tb, 'Key' => 'a.txt', 'Tagging' => ['TagSet' => array_map(fn ($i) => ['Key' => "k$i", 'Value' => 'v'], range(1, 11))]])) === 'BadRequest');
check('aws: prefix refused', code(fn () => $s3->putObjectTagging(['Bucket' => $tb, 'Key' => 'a.txt', 'Tagging' => ['TagSet' => [['Key' => 'aws:x', 'Value' => 'v']]]])) === 'InvalidTag');
$s3->copyObject(['Bucket' => $tb, 'Key' => 'copy.txt', 'CopySource' => "$tb/a.txt"]);
check('copy keeps tags by default', $s3->getObjectTagging(['Bucket' => $tb, 'Key' => 'copy.txt'])['TagSet'] === [['Key' => 'x', 'Value' => '1']]);
$s3->copyObject(['Bucket' => $tb, 'Key' => 'copy2.txt', 'CopySource' => "$tb/a.txt", 'TaggingDirective' => 'REPLACE', 'Tagging' => 'y=2']);
check('copy with REPLACE uses new tags', $s3->getObjectTagging(['Bucket' => $tb, 'Key' => 'copy2.txt'])['TagSet'] === [['Key' => 'y', 'Value' => '2']]);
$mp = $s3->createMultipartUpload(['Bucket' => $tb, 'Key' => 'mp.bin', 'Tagging' => 'mp=yes']);
$pt = $s3->uploadPart(['Bucket' => $tb, 'Key' => 'mp.bin', 'UploadId' => $mp['UploadId'], 'PartNumber' => 1, 'Body' => 'abc']);
$s3->completeMultipartUpload(['Bucket' => $tb, 'Key' => 'mp.bin', 'UploadId' => $mp['UploadId'], 'MultipartUpload' => ['Parts' => [['PartNumber' => 1, 'ETag' => $pt['ETag']]]]]);
check('multipart upload keeps tags', $s3->getObjectTagging(['Bucket' => $tb, 'Key' => 'mp.bin'])['TagSet'] === [['Key' => 'mp', 'Value' => 'yes']]);
$s3->deleteObjectTagging(['Bucket' => $tb, 'Key' => 'a.txt']);
check('DeleteObjectTagging clears tags', $s3->getObjectTagging(['Bucket' => $tb, 'Key' => 'a.txt'])['TagSet'] === []);
$s3->putBucketVersioning(['Bucket' => $tb, 'VersioningConfiguration' => ['Status' => 'Enabled']]);
$v1 = $s3->putObject(['Bucket' => $tb, 'Key' => 'v.txt', 'Body' => '1', 'Tagging' => 'gen=1'])['VersionId'];
$s3->putObject(['Bucket' => $tb, 'Key' => 'v.txt', 'Body' => '2', 'Tagging' => 'gen=2']);
check('tags are per version', $s3->getObjectTagging(['Bucket' => $tb, 'Key' => 'v.txt', 'VersionId' => $v1])['TagSet'] === [['Key' => 'gen', 'Value' => '1']]
    && $s3->getObjectTagging(['Bucket' => $tb, 'Key' => 'v.txt'])['TagSet'] === [['Key' => 'gen', 'Value' => '2']]);
check('no bucket tags yet', code(fn () => $s3->getBucketTagging(['Bucket' => $tb])) === 'NoSuchTagSet');
$s3->putBucketTagging(['Bucket' => $tb, 'Tagging' => ['TagSet' => [['Key' => 'cost-centre', 'Value' => '42']]]]);
check('bucket tags stored', $s3->getBucketTagging(['Bucket' => $tb])['TagSet'] === [['Key' => 'cost-centre', 'Value' => '42']]);
$s3->deleteBucketTagging(['Bucket' => $tb]);
check('bucket tags removed', code(fn () => $s3->getBucketTagging(['Bucket' => $tb])) === 'NoSuchTagSet');

echo "Lifecycle tag filter\n";
$lb = "ltag-$sfx";
$s3->createBucket(['Bucket' => $lb]);
$s3->putObject(['Bucket' => $lb, 'Key' => 'keep.txt', 'Body' => 'k']);
$s3->putObject(['Bucket' => $lb, 'Key' => 'temp.txt', 'Body' => 't', 'Tagging' => 'class=temp']);
$s3->putBucketLifecycleConfiguration(['Bucket' => $lb, 'LifecycleConfiguration' => ['Rules' => [
    ['ID' => 'temp', 'Status' => 'Enabled', 'Filter' => ['Tag' => ['Key' => 'class', 'Value' => 'temp']], 'Expiration' => ['Days' => 1]]]]]);
$rule = $s3->getBucketLifecycleConfiguration(['Bucket' => $lb])['Rules'][0];
check('tag filter round-trips', ($rule['Filter']['Tag']['Key'] ?? $rule['Filter']['And']['Tags'][0]['Key'] ?? '') === 'class', json_encode($rule['Filter']));
cli('lifecycle --days-ahead=2');
check('tagged object expired, untagged kept', in_array(code(fn () => $s3->headObject(['Bucket' => $lb, 'Key' => 'temp.txt'])), ['NotFound', 'HTTP404', 'NoSuchKey'], true)
    && code(fn () => $s3->headObject(['Bucket' => $lb, 'Key' => 'keep.txt'])) === 'none');

// ------------------------------------------------------------------ policies
echo "Key policies\n";
$pb = "pol-$sfx";
$s3->createBucket(['Bucket' => $pb]);
$s3->putObject(['Bucket' => $pb, 'Key' => 'other/x.txt', 'Body' => 'x']);
$out = cli('key:create --name=policy-test');
preg_match('/Access key: (\S+)/', $out, $m1);
preg_match('/Secret key: (\S+)/', $out, $m2);
$pak = $m1[1] ?? '';
$policy = ['Version' => '2012-10-17', 'Statement' => [
    ['Effect' => 'Allow', 'Action' => ['s3:GetObject', 's3:PutObject'], 'Resource' => ["arn:aws:s3:::$pb/allowed/*"]],
    ['Effect' => 'Allow', 'Action' => 's3:ListBucket', 'Resource' => "arn:aws:s3:::$pb", 'Condition' => ['StringLike' => ['s3:prefix' => ['allowed/*']]]],
    ['Effect' => 'Allow', 'Action' => 's3:DeleteObject', 'Resource' => "arn:aws:s3:::$pb/allowed/*"],
    ['Effect' => 'Deny', 'Action' => 's3:DeleteObject', 'Resource' => "arn:aws:s3:::$pb/allowed/keep/*"],
]];
file_put_contents(__DIR__ . "/docker/policy-$sfx.json", json_encode($policy));
$out = cli("key:policy $pak /app/tests/docker/policy-$sfx.json");
@unlink(__DIR__ . "/docker/policy-$sfx.json");
check('policy set from the command line', str_contains($out, 'Policy set'), trim($out));
$p = client($endpoint, $pak, $m2[1] ?? '');
check('allowed: put under allowed/', code(fn () => $p->putObject(['Bucket' => $pb, 'Key' => 'allowed/a.txt', 'Body' => 'a'])) === 'none');
check('allowed: get under allowed/', code(fn () => $p->getObject(['Bucket' => $pb, 'Key' => 'allowed/a.txt'])) === 'none');
check('denied: put elsewhere', code(fn () => $p->putObject(['Bucket' => $pb, 'Key' => 'other/b.txt', 'Body' => 'b'])) === 'AccessDenied');
check('denied: get elsewhere', code(fn () => $p->getObject(['Bucket' => $pb, 'Key' => 'other/x.txt'])) === 'AccessDenied');
check('allowed: list with prefix allowed/', code(fn () => $p->listObjectsV2(['Bucket' => $pb, 'Prefix' => 'allowed/'])) === 'none');
check('denied: list without prefix', code(fn () => $p->listObjectsV2(['Bucket' => $pb])) === 'AccessDenied');
check('denied: list buckets', code(fn () => $p->listBuckets()) === 'AccessDenied');
check('denied: bucket settings', code(fn () => $p->getBucketVersioning(['Bucket' => $pb])) === 'AccessDenied');
$p->putObject(['Bucket' => $pb, 'Key' => 'allowed/keep/k.txt', 'Body' => 'k']);
check('explicit Deny wins over Allow', code(fn () => $p->deleteObject(['Bucket' => $pb, 'Key' => 'allowed/keep/k.txt'])) === 'AccessDenied');
$r = $p->deleteObjects(['Bucket' => $pb, 'Delete' => ['Objects' => [['Key' => 'allowed/a.txt'], ['Key' => 'other/x.txt']]]]);
check('multi-delete checks each key', count($r['Deleted'] ?? []) === 1 && ($r['Errors'][0]['Code'] ?? '') === 'AccessDenied');
check('copy needs read on the source', code(fn () => $p->copyObject(['Bucket' => $pb, 'Key' => 'allowed/c.txt', 'CopySource' => "$pb/other/x.txt"])) === 'AccessDenied');
cli("key:policy $pak --clear");
check('without the policy the key is back to its plain permissions', code(fn () => $p->getObject(['Bucket' => $pb, 'Key' => 'other/x.txt'])) === 'none');
cli("key:delete $pak");

// ------------------------------------------------------------------ SSE-C
echo "SSE-C\n";
$cb = "ssec-$sfx";
$s3->createBucket(['Bucket' => $cb]);
$key1 = random_bytes(32);
$key2 = random_bytes(32);
$secret = 'SSEC-PLAINTEXT-' . $sfx . str_repeat('.', 70000);
$res = withHeaders($s3, 'PutObject', ['Bucket' => $cb, 'Key' => 'c.bin', 'Body' => $secret], ssec($key1));
check('PUT with a customer key', ($res['SSECustomerKeyMD5'] ?? '') === base64_encode(md5($key1, true)));
check('GET without the key refused', code(fn () => $s3->getObject(['Bucket' => $cb, 'Key' => 'c.bin'])) === 'InvalidRequest');
check('GET with the wrong key refused', code(fn () => withHeaders($s3, 'GetObject', ['Bucket' => $cb, 'Key' => 'c.bin'], ssec($key2))) === 'AccessDenied');
check('GET with the key returns the data', (string) withHeaders($s3, 'GetObject', ['Bucket' => $cb, 'Key' => 'c.bin'], ssec($key1))['Body'] === $secret);
check('ranged GET with the key', (string) withHeaders($s3, 'GetObject', ['Bucket' => $cb, 'Key' => 'c.bin', 'Range' => 'bytes=0-14'], ssec($key1))['Body'] === 'SSEC-PLAINTEXT-');
check('HEAD with the key', (withHeaders($s3, 'HeadObject', ['Bucket' => $cb, 'Key' => 'c.bin'], ssec($key1))['SSECustomerAlgorithm'] ?? '') === 'AES256');
check('bad key MD5 refused', code(fn () => withHeaders($s3, 'PutObject', ['Bucket' => $cb, 'Key' => 'd', 'Body' => 'x'],
    ['x-amz-server-side-encryption-customer-key-MD5' => base64_encode(md5('nope', true))] + ssec($key1))) === 'InvalidArgument');
withHeaders($s3, 'CopyObject', ['Bucket' => $cb, 'Key' => 'plain-copy.bin', 'CopySource' => "$cb/c.bin"], ssec($key1, 'x-amz-copy-source-server-side-encryption-customer-'));
check('copy SSE-C source to a plain object', body($s3, $cb, 'plain-copy.bin') === $secret);
withHeaders($s3, 'CopyObject', ['Bucket' => $cb, 'Key' => 'rekeyed.bin', 'CopySource' => "$cb/c.bin"],
    ssec($key1, 'x-amz-copy-source-server-side-encryption-customer-') + ssec($key2));
check('copy with a new customer key', (string) withHeaders($s3, 'GetObject', ['Bucket' => $cb, 'Key' => 'rekeyed.bin'], ssec($key2))['Body'] === $secret);
$mp = withHeaders($s3, 'CreateMultipartUpload', ['Bucket' => $cb, 'Key' => 'mp.bin'], ssec($key1));
$part1 = str_repeat('A', 5 * 1024 * 1024);
$e1 = withHeaders($s3, 'UploadPart', ['Bucket' => $cb, 'Key' => 'mp.bin', 'UploadId' => $mp['UploadId'], 'PartNumber' => 1, 'Body' => $part1], ssec($key1))['ETag'];
check('part without the key refused', code(fn () => $s3->uploadPart(['Bucket' => $cb, 'Key' => 'mp.bin', 'UploadId' => $mp['UploadId'], 'PartNumber' => 2, 'Body' => 'x'])) === 'InvalidRequest');
$e2 = withHeaders($s3, 'UploadPart', ['Bucket' => $cb, 'Key' => 'mp.bin', 'UploadId' => $mp['UploadId'], 'PartNumber' => 2, 'Body' => 'tail'], ssec($key1))['ETag'];
withHeaders($s3, 'CompleteMultipartUpload', ['Bucket' => $cb, 'Key' => 'mp.bin', 'UploadId' => $mp['UploadId'],
    'MultipartUpload' => ['Parts' => [['PartNumber' => 1, 'ETag' => $e1], ['PartNumber' => 2, 'ETag' => $e2]]]], ssec($key1));
check('multipart SSE-C object reads back with the key', (string) withHeaders($s3, 'GetObject', ['Bucket' => $cb, 'Key' => 'mp.bin'], ssec($key1))['Body'] === $part1 . 'tail');
check('multipart SSE-C object refused without the key', code(fn () => $s3->getObject(['Bucket' => $cb, 'Key' => 'mp.bin'])) === 'InvalidRequest');
$found = trim(sh("grep -rl -- SSEC-PLAINTEXT-$sfx $data/blobs"));
$plainCopy = $found !== '' && count(explode("\n", $found)) === 1; // only the deliberate plain copy
check('SSE-C plaintext is not on disk (except the plain copy)', $plainCopy, $found);

// ------------------------------------------------------------------ notifications
echo "Event notifications\n";
if (($hook = getenv('HOOK_URL')) && ($hookExec = getenv('HOOK_EXEC'))) {
    $nb = "evt-$sfx";
    $s3->createBucket(['Bucket' => $nb]);
    shell_exec($hookExec . ' sh -c ' . escapeshellarg('rm -f /tmp/hooks.jsonl'));
    $out = cli("notify:target-add --endpoint=$hook/s3-events --token=hook-secret");
    preg_match('/(arn:s3store:sqs::\S+:webhook)/', $out, $am);
    $arn = $am[1] ?? '';
    check('webhook target added', $arn !== '', trim($out));
    check('unknown ARN refused', code(fn () => $s3->putBucketNotificationConfiguration(['Bucket' => $nb, 'NotificationConfiguration' => [
        'QueueConfigurations' => [['QueueArn' => 'arn:s3store:sqs::nope:webhook', 'Events' => ['s3:ObjectCreated:*']]]]])) === 'InvalidArgument');
    $s3->putBucketNotificationConfiguration(['Bucket' => $nb, 'NotificationConfiguration' => ['QueueConfigurations' => [[
        'Id' => 'jpg', 'QueueArn' => $arn, 'Events' => ['s3:ObjectCreated:*', 's3:ObjectRemoved:Delete'],
        'Filter' => ['Key' => ['FilterRules' => [['Name' => 'suffix', 'Value' => '.jpg']]]],
    ]]]]);
    $cfg = $s3->getBucketNotificationConfiguration(['Bucket' => $nb]);
    check('notification configuration round-trips', ($cfg['QueueConfigurations'][0]['QueueArn'] ?? '') === $arn);
    $s3->putObject(['Bucket' => $nb, 'Key' => 'photos/cat.jpg', 'Body' => 'meow']);
    $s3->putObject(['Bucket' => $nb, 'Key' => 'notes.txt', 'Body' => 'skip me']);
    $s3->copyObject(['Bucket' => $nb, 'Key' => 'photos/cat2.jpg', 'CopySource' => "$nb/photos/cat.jpg"]);
    $s3->deleteObject(['Bucket' => $nb, 'Key' => 'photos/cat.jpg']);
    $out = cli('notify');
    check('notify sent 3 events', str_contains($out, 'Sent 3,'), trim($out));
    $lines = array_values(array_filter(array_map(fn ($l) => json_decode($l, true), explode("\n", (string) shell_exec($hookExec . ' cat /tmp/hooks.jsonl')))));
    $events = array_map(fn ($l) => json_decode($l['body'], true)['Records'][0]['eventName'] ?? '', $lines);
    check('events in order: Put, Copy, Delete', $events === ['ObjectCreated:Put', 'ObjectCreated:Copy', 'ObjectRemoved:Delete'], json_encode($events));
    $first = $lines[0] ?? ['headers' => [], 'body' => ''];
    $h = array_change_key_case($first['headers'], CASE_LOWER);
    check('S3 event format', (json_decode($first['body'], true)['Records'][0]['s3']['object']['key'] ?? '') === 'photos%2Fcat.jpg'
        && (json_decode($first['body'], true)['Records'][0]['s3']['bucket']['name'] ?? '') === $nb);
    check('bearer token and HMAC signature', ($h['authorization'] ?? '') === 'Bearer hook-secret'
        && ($h['x-s3s-signature'] ?? '') === 'sha256=' . hash_hmac('sha256', $first['body'], 'hook-secret'));
    // a failing receiver is retried later, not lost
    $out = cli("notify:target-add --endpoint=$hook/fail");
    preg_match('/(arn:s3store:sqs::\S+:webhook)/', $out, $am);
    $s3->putBucketNotificationConfiguration(['Bucket' => $nb, 'NotificationConfiguration' => ['QueueConfigurations' => [[
        'QueueArn' => $am[1], 'Events' => ['s3:ObjectCreated:Put']]]]]);
    $s3->putObject(['Bucket' => $nb, 'Key' => 'retry.bin', 'Body' => 'r']);
    cli('notify');
    check('failed delivery stays queued with its error', str_contains(cli('notify:status'), 'HTTP 500'));
    foreach (explode("\n", cli('notify:target-list')) as $line) {
        if (preg_match('/^(\S+)\s+' . preg_quote($hook, '/') . '/', $line, $tm)) {
            cli('notify:target-delete ' . $tm[1]);
        }
    }
    $s3->putBucketNotificationConfiguration(['Bucket' => $nb, 'NotificationConfiguration' => []]);
    nuke($s3, $nb);
} else {
    echo "  (HOOK_URL / HOOK_EXEC not set: skipping)\n";
}

// ------------------------------------------------------------------ bitrot
echo "Bitrot scrub\n";
$out = cli('scrub --backfill');
check('scrub runs clean', str_contains($out, 'Corrupt: 0. Missing: 0'), trim($out));
$bb = "rot-$sfx";
$s3->createBucket(['Bucket' => $bb]);
$s3->putObject(['Bucket' => $bb, 'Key' => 'victim.txt', 'Body' => "ROT-CANARY-$sfx"]);
$file = trim(sh("grep -rl -- ROT-CANARY-$sfx $data/blobs | head -1"));
check('found the stored file', $file !== '');
sh("printf X | dd of=$file bs=1 seek=3 conv=notrunc 2>/dev/null");
$out = cli('scrub');
check('scrub finds the flipped byte', str_contains($out, 'Corrupt: 1') && str_contains($out, "$bb/victim.txt"), trim($out));
check('scrub report saved for the console', str_contains(sh("cat $data/scrub.json"), 'victim.txt'));
$s3->deleteObject(['Bucket' => $bb, 'Key' => 'victim.txt']);
check('clean again after the object is replaced', str_contains(cli('scrub'), 'Corrupt: 0'));

// ------------------------------------------------------------------ observability
echo "Health, metrics, audit\n";
check('liveness', http("$endpoint/minio/health/live")[0] === 200);
check('readiness', http("$endpoint/minio/health/ready")[0] === 200);
check('metrics need the token', http("$endpoint/minio/v2/metrics/cluster")[0] === 403);
[$st, $metrics] = http("$endpoint/minio/v2/metrics/cluster", ['Authorization: Bearer test-metrics-token']);
check('Prometheus metrics', $st === 200 && str_contains($metrics, 's3store_buckets_total ') && str_contains($metrics, "s3store_bucket_objects_total{bucket=\"$tb\"}")
    && str_contains($metrics, 's3store_requests_total{method="PUT",status="200"}') && str_contains($metrics, 's3store_scrub_checked_total'), substr($metrics, 0, 300));
$audit = array_filter(array_map(fn ($l) => json_decode($l, true), explode("\n", sh("tail -n 400 $data/audit.log"))));
$hit = array_filter($audit, fn ($e) => ($e['path'] ?? '') === "/$tb/a.txt" && ($e['api'] ?? '') === 's3:PutObject');
$denied = array_filter($audit, fn ($e) => ($e['error'] ?? '') === 'AccessDenied' && ($e['status'] ?? 0) === 403);
check('audit log records requests with their action', (bool) $hit);
check('audit log records denials', (bool) $denied);
check('audit log has no secrets', !str_contains(sh("cat $data/audit.log"), $sk));

// ------------------------------------------------------------------ batch jobs
echo "Batch jobs\n";
$jb = "batch-$sfx";
$s3->createBucket(['Bucket' => $jb]);
foreach (['logs/1', 'logs/2', 'logs/3', 'keep/1'] as $k) {
    $s3->putObject(['Bucket' => $jb, 'Key' => $k, 'Body' => 'x']);
}
$out = cli("batch:expire $jb --prefix=logs/ --dry-run");
check('dry run lists what would go', str_contains($out, 'Would delete 3') && count($s3->listObjectsV2(['Bucket' => $jb])['Contents'] ?? []) === 4, trim($out));
check('older-than spares new objects', str_contains(cli("batch:expire $jb --prefix=logs/ --older-than=1"), 'Deleted 0'));
cli("batch:expire $jb --prefix=logs/");
$left = array_column($s3->listObjectsV2(['Bucket' => $jb])['Contents'] ?? [], 'Key');
check('batch expire deleted the prefix only', $left === ['keep/1'], json_encode($left));
check('batch replicate needs rules', str_contains(cli("batch:replicate $jb"), 'no enabled replication rules'));

echo "Master key rotation\n";
$eb = "rot-key-$sfx";
$s3->createBucket(['Bucket' => $eb]);
$s3->putObject(['Bucket' => $eb, 'Key' => 'before.txt', 'Body' => 'old key data', 'ServerSideEncryption' => 'AES256']);
$baks0 = glob(__DIR__ . '/docker/s3store.key.bak-*') ?: [];
$out = cli('key:rotate-master');
foreach (array_diff(glob(__DIR__ . '/docker/s3store.key.bak-*') ?: [], $baks0) as $f) {
    @unlink($f); // the copy of the previous key file that rotation keeps
}
check('rotation re-wraps data keys', (bool) preg_match('/Re-wrapped [1-9]\d* data key/', $out), trim($out));
check('object written before rotation still reads', body($s3, $eb, 'before.txt') === 'old key data');
$s3->putObject(['Bucket' => $eb, 'Key' => 'after.txt', 'Body' => 'new key data', 'ServerSideEncryption' => 'AES256']);
check('object written after rotation reads', body($s3, $eb, 'after.txt') === 'new key data');
check('SSE-C object untouched by rotation', (string) withHeaders($s3, 'GetObject', ['Bucket' => $cb, 'Key' => 'c.bin'], ssec($key1))['Body'] === $secret);

foreach ([$tb, $lb, $pb, $cb, $bb, $jb, $eb] as $b) {
    nuke($s3, $b);
}
echo "\n$pass passed, $fail failed\n";
exit($fail ? 1 : 0);
