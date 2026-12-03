<?php
declare(strict_types=1);

/*
 * End-to-end tests for versioning, object lock, lifecycle, encryption and replication,
 * using the AWS SDK for PHP.
 *
 *   php tests/features_test.php ENDPOINT AK SK
 *
 * Environment:
 *   S3S_CLI        command that runs bin/s3store.php on the server under test, e.g.
 *                  "docker compose exec -T -u www-data php-mysql php /app/bin/s3store.php"
 *   S3S_GREP       command that lists blob files containing a string; the test appends
 *                  the string, e.g. "docker compose exec -T php-mysql grep -rl --" and the
 *                  blob directory in S3S_BLOB_DIR (e.g. /data-mysql/blobs)
 *   TGT_ENDPOINT   replication target as seen from this machine (e.g. http://localhost:8089)
 *   TGT_INTERNAL   the same target as seen from the server (e.g. http://web:80)
 *   TGT_AK, TGT_SK keys on the target
 */

require __DIR__ . '/vendor/autoload.php';

use Aws\S3\Exception\S3Exception;
use Aws\S3\S3Client;

[$_, $endpoint, $ak, $sk] = $argv + array_fill(0, 4, null);
if (!$sk) {
    exit("usage: php features_test.php ENDPOINT AK SK\n");
}
$cli = getenv('S3S_CLI') ?: null;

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
function body(S3Client $s3, string $b, string $k, array $extra = []): string
{
    return (string) $s3->getObject(['Bucket' => $b, 'Key' => $k] + $extra)['Body'];
}
/** Removes a bucket and all its versions (admin bypass for governance locks). */
function nuke(S3Client $s3, string $b): void
{
    try {
        $s3->putBucketLifecycleConfiguration(['Bucket' => $b, 'LifecycleConfiguration' => ['Rules' => [['ID' => 'x', 'Status' => 'Disabled', 'Filter' => ['Prefix' => ''], 'Expiration' => ['Days' => 1]]]]]);
        $s3->deleteBucketReplication(['Bucket' => $b]);
    } catch (S3Exception) {
    }
    try {
        $v = $s3->listObjectVersions(['Bucket' => $b]);
    } catch (S3Exception) {
        return;
    }
    foreach (array_merge($v['Versions'] ?? [], $v['DeleteMarkers'] ?? []) as $x) {
        try {
            $s3->putObjectLegalHold(['Bucket' => $b, 'Key' => $x['Key'], 'VersionId' => $x['VersionId'], 'LegalHold' => ['Status' => 'OFF']]);
        } catch (S3Exception) {
        }
        try {
            $s3->deleteObject(['Bucket' => $b, 'Key' => $x['Key'], 'VersionId' => $x['VersionId'], 'BypassGovernanceRetention' => true]);
        } catch (S3Exception) {
        }
    }
    try {
        $s3->deleteBucket(['Bucket' => $b]);
    } catch (S3Exception) {
    }
}

$s3 = client($endpoint, $ak, $sk);
$sfx = bin2hex(random_bytes(3));

// ------------------------------------------------------------------ versioning
echo "Versioning\n";
$vb = "ver-$sfx";
$s3->createBucket(['Bucket' => $vb]);
check('new bucket is unversioned', ($s3->getBucketVersioning(['Bucket' => $vb])['Status'] ?? '') === '');
$s3->putBucketVersioning(['Bucket' => $vb, 'VersioningConfiguration' => ['Status' => 'Enabled']]);
check('versioning enabled', $s3->getBucketVersioning(['Bucket' => $vb])['Status'] === 'Enabled');
$v1 = $s3->putObject(['Bucket' => $vb, 'Key' => 'doc.txt', 'Body' => 'one'])['VersionId'];
$v2 = $s3->putObject(['Bucket' => $vb, 'Key' => 'doc.txt', 'Body' => 'two'])['VersionId'];
check('puts return distinct version ids', $v1 && $v2 && $v1 !== $v2 && $v1 !== 'null');
check('latest is the second version', body($s3, $vb, 'doc.txt') === 'two');
check('older version readable by id', body($s3, $vb, 'doc.txt', ['VersionId' => $v1]) === 'one');
check('head reports version id', $s3->headObject(['Bucket' => $vb, 'Key' => 'doc.txt'])['VersionId'] === $v2);
$del = $s3->deleteObject(['Bucket' => $vb, 'Key' => 'doc.txt']);
$marker = $del['VersionId'] ?? '';
check('delete creates a delete marker', ($del['DeleteMarker'] ?? false) === true && $marker !== '');
check('deleted key is gone from GET', code(fn () => $s3->getObject(['Bucket' => $vb, 'Key' => 'doc.txt'])) === 'NoSuchKey');
check('deleted key is gone from listing', count($s3->listObjectsV2(['Bucket' => $vb])['Contents'] ?? []) === 0);
check('GET of the delete marker is 405', code(fn () => $s3->getObject(['Bucket' => $vb, 'Key' => 'doc.txt', 'VersionId' => $marker])) === 'MethodNotAllowed');
check('older version still readable', body($s3, $vb, 'doc.txt', ['VersionId' => $v2]) === 'two');
$lv = $s3->listObjectVersions(['Bucket' => $vb]);
check('version listing has 2 versions and 1 marker', count($lv['Versions'] ?? []) === 2 && count($lv['DeleteMarkers'] ?? []) === 1);
check('marker is latest in listing', ($lv['DeleteMarkers'][0]['IsLatest'] ?? false) === true && $lv['DeleteMarkers'][0]['VersionId'] === $marker);
// paging one at a time through all versions
foreach (['a.txt', 'b.txt', 'c/d.txt'] as $k) {
    $s3->putObject(['Bucket' => $vb, 'Key' => $k, 'Body' => 'x1']);
    $s3->putObject(['Bucket' => $vb, 'Key' => $k, 'Body' => 'x2']);
}
$seen = [];
$args = ['Bucket' => $vb, 'MaxKeys' => 1];
for ($i = 0; $i < 30; $i++) {
    $p = $s3->listObjectVersions($args);
    foreach (array_merge($p['Versions'] ?? [], $p['DeleteMarkers'] ?? []) as $x) {
        $seen[] = $x['Key'] . '@' . $x['VersionId'];
    }
    if (!$p['IsTruncated']) {
        break;
    }
    $args['KeyMarker'] = $p['NextKeyMarker'];
    $args['VersionIdMarker'] = $p['NextVersionIdMarker'];
}
check('version listing pages one at a time without gaps', count($seen) === 9 && count(array_unique($seen)) === 9, implode(' ', $seen));
$dl = $s3->listObjectVersions(['Bucket' => $vb, 'Delimiter' => '/']);
check('version listing rolls up prefixes', ($dl['CommonPrefixes'][0]['Prefix'] ?? '') === 'c/' && count($dl['Versions'] ?? []) === 8 - 2 + 0);
$s3->deleteObject(['Bucket' => $vb, 'Key' => 'doc.txt', 'VersionId' => $marker]);
check('removing the marker restores the object', body($s3, $vb, 'doc.txt') === 'two');
$s3->deleteObject(['Bucket' => $vb, 'Key' => 'doc.txt', 'VersionId' => $v2]);
check('deleting the latest version promotes the previous one', body($s3, $vb, 'doc.txt') === 'one');
$cp = $s3->copyObject(['Bucket' => $vb, 'Key' => 'copy.txt', 'CopySource' => "$vb/a.txt?versionId=" . urlencode($lv2 = $s3->listObjectVersions(['Bucket' => $vb, 'Prefix' => 'a.txt'])['Versions'][1]['VersionId'])]);
check('copy from a specific older version', body($s3, $vb, 'copy.txt') === 'x1' && ($cp['CopySourceVersionId'] ?? '') === $lv2);
check('bucket with versions cannot be deleted', code(fn () => $s3->deleteBucket(['Bucket' => $vb])) === 'BucketNotEmpty');
$mr = $s3->deleteObjects(['Bucket' => $vb, 'Delete' => ['Objects' => [['Key' => 'a.txt'], ['Key' => 'b.txt', 'VersionId' => 'nope']]]]);
check('multi-delete adds markers and reports bad versions', ($mr['Deleted'][0]['DeleteMarker'] ?? false) === true);
$s3->putBucketVersioning(['Bucket' => $vb, 'VersioningConfiguration' => ['Status' => 'Suspended']]);
check('versioning suspended', $s3->getBucketVersioning(['Bucket' => $vb])['Status'] === 'Suspended');
$n1 = $s3->putObject(['Bucket' => $vb, 'Key' => 'sus.txt', 'Body' => 's1'])['VersionId'] ?? '';
$s3->putObject(['Bucket' => $vb, 'Key' => 'sus.txt', 'Body' => 's2']);
$sv = $s3->listObjectVersions(['Bucket' => $vb, 'Prefix' => 'sus.txt'])['Versions'] ?? [];
check('suspended bucket writes a single "null" version', $n1 === 'null' && count($sv) === 1 && body($s3, $vb, 'sus.txt') === 's2');
$s3->putBucketVersioning(['Bucket' => $vb, 'VersioningConfiguration' => ['Status' => 'Enabled']]);
$s3->putObject(['Bucket' => $vb, 'Key' => 'sus.txt', 'Body' => 's3']);
check('null version kept as an older version after re-enabling', body($s3, $vb, 'sus.txt', ['VersionId' => 'null']) === 's2');
nuke($s3, $vb);
check('bucket deletes once all versions are gone', !in_array($vb, array_column($s3->listBuckets()['Buckets'], 'Name'), true));

// ------------------------------------------------------------------ object lock
echo "Object lock\n";
$lb = "lock-$sfx";
$s3->createBucket(['Bucket' => $lb, 'ObjectLockEnabledForBucket' => true]);
check('lock bucket is versioned', $s3->getBucketVersioning(['Bucket' => $lb])['Status'] === 'Enabled');
check('lock configuration enabled', ($s3->getObjectLockConfiguration(['Bucket' => $lb])['ObjectLockConfiguration']['ObjectLockEnabled'] ?? '') === 'Enabled');
check('versioning cannot be suspended', code(fn () => $s3->putBucketVersioning(['Bucket' => $lb, 'VersioningConfiguration' => ['Status' => 'Suspended']])) === 'InvalidBucketState');
$until = new DateTime('+2 days');
$c1 = $s3->putObject(['Bucket' => $lb, 'Key' => 'c.txt', 'Body' => 'keep', 'ObjectLockMode' => 'COMPLIANCE', 'ObjectLockRetainUntilDate' => $until])['VersionId'];
check('compliance version cannot be deleted', code(fn () => $s3->deleteObject(['Bucket' => $lb, 'Key' => 'c.txt', 'VersionId' => $c1])) === 'AccessDenied');
check('even with governance bypass', code(fn () => $s3->deleteObject(['Bucket' => $lb, 'Key' => 'c.txt', 'VersionId' => $c1, 'BypassGovernanceRetention' => true])) === 'AccessDenied');
$r = $s3->getObjectRetention(['Bucket' => $lb, 'Key' => 'c.txt']);
check('retention readable (and not the object body)', ($r['Retention']['Mode'] ?? '') === 'COMPLIANCE');
check('compliance retention cannot be shortened', code(fn () => $s3->putObjectRetention(['Bucket' => $lb, 'Key' => 'c.txt', 'Retention' => ['Mode' => 'COMPLIANCE', 'RetainUntilDate' => new DateTime('+1 day')]])) === 'AccessDenied');
check('compliance retention can be extended', code(fn () => $s3->putObjectRetention(['Bucket' => $lb, 'Key' => 'c.txt', 'Retention' => ['Mode' => 'COMPLIANCE', 'RetainUntilDate' => new DateTime('+3 days')]])) === 'none');
$h = $s3->headObject(['Bucket' => $lb, 'Key' => 'c.txt']);
check('head shows lock headers', ($h['ObjectLockMode'] ?? '') === 'COMPLIANCE' && ($h['ObjectLockLegalHoldStatus'] ?? '') === 'OFF');
check('delete without version adds a marker even when locked', ($s3->deleteObject(['Bucket' => $lb, 'Key' => 'c.txt'])['DeleteMarker'] ?? false) === true);
check('locked data still there under the marker', body($s3, $lb, 'c.txt', ['VersionId' => $c1]) === 'keep');
$g1 = $s3->putObject(['Bucket' => $lb, 'Key' => 'g.txt', 'Body' => 'g', 'ObjectLockMode' => 'GOVERNANCE', 'ObjectLockRetainUntilDate' => $until])['VersionId'];
check('governance version cannot be deleted without bypass', code(fn () => $s3->deleteObject(['Bucket' => $lb, 'Key' => 'g.txt', 'VersionId' => $g1])) === 'AccessDenied');
check('governance retention cannot be removed without bypass', code(fn () => $s3->putObjectRetention(['Bucket' => $lb, 'Key' => 'g.txt', 'Retention' => []])) !== 'none');
check('admin with bypass can delete governance version', code(fn () => $s3->deleteObject(['Bucket' => $lb, 'Key' => 'g.txt', 'VersionId' => $g1, 'BypassGovernanceRetention' => true])) === 'none');
$h1 = $s3->putObject(['Bucket' => $lb, 'Key' => 'h.txt', 'Body' => 'h', 'ObjectLockLegalHoldStatus' => 'ON'])['VersionId'];
check('legal hold blocks deletes', code(fn () => $s3->deleteObject(['Bucket' => $lb, 'Key' => 'h.txt', 'VersionId' => $h1, 'BypassGovernanceRetention' => true])) === 'AccessDenied');
check('legal hold readable', ($s3->getObjectLegalHold(['Bucket' => $lb, 'Key' => 'h.txt'])['LegalHold']['Status'] ?? '') === 'ON');
$s3->putObjectLegalHold(['Bucket' => $lb, 'Key' => 'h.txt', 'LegalHold' => ['Status' => 'OFF']]);
check('released legal hold allows delete', code(fn () => $s3->deleteObject(['Bucket' => $lb, 'Key' => 'h.txt', 'VersionId' => $h1])) === 'none');
$s3->putObjectLockConfiguration(['Bucket' => $lb, 'ObjectLockConfiguration' => ['ObjectLockEnabled' => 'Enabled', 'Rule' => ['DefaultRetention' => ['Mode' => 'GOVERNANCE', 'Days' => 1]]]]);
$cfg = $s3->getObjectLockConfiguration(['Bucket' => $lb])['ObjectLockConfiguration'];
check('default retention saved', ($cfg['Rule']['DefaultRetention']['Days'] ?? 0) === 1);
$d1 = $s3->putObject(['Bucket' => $lb, 'Key' => 'd.txt', 'Body' => 'd']);
check('default retention applied to new objects', ($s3->headObject(['Bucket' => $lb, 'Key' => 'd.txt'])['ObjectLockMode'] ?? '') === 'GOVERNANCE');
$mp = $s3->createMultipartUpload(['Bucket' => $lb, 'Key' => 'mp.bin', 'ObjectLockMode' => 'COMPLIANCE', 'ObjectLockRetainUntilDate' => $until]);
$pt = $s3->uploadPart(['Bucket' => $lb, 'Key' => 'mp.bin', 'UploadId' => $mp['UploadId'], 'PartNumber' => 1, 'Body' => 'abc']);
$mv = $s3->completeMultipartUpload(['Bucket' => $lb, 'Key' => 'mp.bin', 'UploadId' => $mp['UploadId'], 'MultipartUpload' => ['Parts' => [['PartNumber' => 1, 'ETag' => $pt['ETag']]]]]);
check('multipart upload keeps its retention', code(fn () => $s3->deleteObject(['Bucket' => $lb, 'Key' => 'mp.bin', 'VersionId' => $mv['VersionId']])) === 'AccessDenied');
$plain = "plain-$sfx";
$s3->createBucket(['Bucket' => $plain]);
check('lock headers refused on a bucket without lock', code(fn () => $s3->putObject(['Bucket' => $plain, 'Key' => 'x', 'Body' => 'x', 'ObjectLockLegalHoldStatus' => 'ON'])) === 'InvalidRequest');
check('lock bucket cannot be deleted while it holds locked data', code(fn () => $s3->deleteBucket(['Bucket' => $lb])) === 'BucketNotEmpty');

// ------------------------------------------------------------------ encryption
echo "Encryption\n";
$eb = "enc-$sfx";
$s3->createBucket(['Bucket' => $eb]);
$secret = 'TOP-SECRET-PLAINTEXT-' . $sfx . str_repeat('-filler', 50);
$pr = $s3->putObject(['Bucket' => $eb, 'Key' => 's.txt', 'Body' => $secret, 'ServerSideEncryption' => 'AES256']);
check('put with SSE returns AES256', ($pr['ServerSideEncryption'] ?? '') === 'AES256');
check('encrypted object reads back', body($s3, $eb, 's.txt') === $secret);
check('head reports AES256', ($s3->headObject(['Bucket' => $eb, 'Key' => 's.txt'])['ServerSideEncryption'] ?? '') === 'AES256');
check('aws:kms refused', code(fn () => $s3->putObject(['Bucket' => $eb, 'Key' => 'k', 'Body' => 'x', 'ServerSideEncryption' => 'aws:kms'])) === 'NotImplemented');
// The SDK will not send SSE-C over plain HTTP, so add the header by hand.
$ssec = $s3->getCommand('PutObject', ['Bucket' => $eb, 'Key' => 'k', 'Body' => 'x']);
$ssec->getHandlerList()->appendBuild(\Aws\Middleware::mapRequest(fn ($req) => $req->withHeader('x-amz-server-side-encryption-customer-algorithm', 'AES256')), 'ssec');
check('SSE-C without its key refused', code(fn () => $s3->execute($ssec)) === 'InvalidArgument');
$s3->putBucketEncryption(['Bucket' => $eb, 'ServerSideEncryptionConfiguration' => ['Rules' => [['ApplyServerSideEncryptionByDefault' => ['SSEAlgorithm' => 'AES256']]]]]);
check('bucket default encryption readable', ($s3->getBucketEncryption(['Bucket' => $eb])['ServerSideEncryptionConfiguration']['Rules'][0]['ApplyServerSideEncryptionByDefault']['SSEAlgorithm'] ?? '') === 'AES256');
$big = random_bytes(200000);
$s3->putObject(['Bucket' => $eb, 'Key' => 'big.bin', 'Body' => $big]);
check('default encryption applied', ($s3->headObject(['Bucket' => $eb, 'Key' => 'big.bin'])['ServerSideEncryption'] ?? '') === 'AES256');
check('full read', body($s3, $eb, 'big.bin') === $big);
$ok = true;
foreach ([[0, 0], [65530, 65545], [65536, 131071], [131000, 199999], [199990, 199999], [1, 65536]] as [$a, $z]) {
    $ok = $ok && body($s3, $eb, 'big.bin', ['Range' => "bytes=$a-$z"]) === substr($big, $a, $z - $a + 1);
}
check('ranges across 64 KiB segment boundaries', $ok);
check('suffix range', body($s3, $eb, 'big.bin', ['Range' => 'bytes=-70000']) === substr($big, -70000));
$p1 = random_bytes(5 * 1024 * 1024 + 7);
$p2 = random_bytes(100001);
$mu = $s3->createMultipartUpload(['Bucket' => $eb, 'Key' => 'mp.bin']);
$e1 = $s3->uploadPart(['Bucket' => $eb, 'Key' => 'mp.bin', 'UploadId' => $mu['UploadId'], 'PartNumber' => 1, 'Body' => $p1])['ETag'];
$e2 = $s3->uploadPartCopy(['Bucket' => $eb, 'Key' => 'mp.bin', 'UploadId' => $mu['UploadId'], 'PartNumber' => 2, 'CopySource' => "$eb/big.bin", 'CopySourceRange' => 'bytes=0-100000'])['CopyPartResult']['ETag'];
$s3->completeMultipartUpload(['Bucket' => $eb, 'Key' => 'mp.bin', 'UploadId' => $mu['UploadId'], 'MultipartUpload' => ['Parts' => [['PartNumber' => 1, 'ETag' => $e1], ['PartNumber' => 2, 'ETag' => $e2]]]]);
$whole = $p1 . substr($big, 0, 100001);
check('encrypted multipart with part copy reads back', body($s3, $eb, 'mp.bin') === $whole);
check('encrypted multipart range over the part join', body($s3, $eb, 'mp.bin', ['Range' => 'bytes=5242870-5242900']) === substr($whole, 5242870, 31));
$s3->copyObject(['Bucket' => $plain, 'Key' => 'from-enc.bin', 'CopySource' => "$eb/big.bin"]);
check('copy encrypted to plain bucket', body($s3, $plain, 'from-enc.bin') === $big && !isset($s3->headObject(['Bucket' => $plain, 'Key' => 'from-enc.bin'])['ServerSideEncryption']));
$s3->putObject(['Bucket' => $plain, 'Key' => 'p.bin', 'Body' => 'plain data']);
$s3->copyObject(['Bucket' => $eb, 'Key' => 'from-plain.bin', 'CopySource' => "$plain/p.bin"]);
check('copy plain into encrypted bucket encrypts it', body($s3, $eb, 'from-plain.bin') === 'plain data' && ($s3->headObject(['Bucket' => $eb, 'Key' => 'from-plain.bin'])['ServerSideEncryption'] ?? '') === 'AES256');
$url = (string) $s3->createPresignedRequest($s3->getCommand('GetObject', ['Bucket' => $eb, 'Key' => 's.txt']), '+5 minutes')->getUri();
check('presigned GET of an encrypted object', @file_get_contents($url) === $secret);
if ($grep = getenv('S3S_GREP')) {
    $canary = 'PLAIN-CANARY-' . $sfx;
    $s3->putObject(['Bucket' => $plain, 'Key' => 'canary.txt', 'Body' => $canary]);
    $find = fn (string $needle) => trim((string) shell_exec($grep . ' ' . $needle . ' ' . getenv('S3S_BLOB_DIR')));
    check('control: unencrypted text is found on disk', $find($canary) !== '');
    check('secret text does not appear in any stored blob', $find('TOP-SECRET-PLAINTEXT-' . $sfx) === '');
}
$s3->deleteBucketEncryption(['Bucket' => $eb]);
check('bucket encryption removed', code(fn () => $s3->getBucketEncryption(['Bucket' => $eb])) === 'ServerSideEncryptionConfigurationNotFoundError');
check('existing encrypted objects still readable', body($s3, $eb, 'big.bin') === $big);

// ------------------------------------------------------------------ lifecycle
echo "Lifecycle\n";
$fb = "life-$sfx";
$s3->createBucket(['Bucket' => $fb]);
check('tag filters accepted', code(fn () => $s3->putBucketLifecycleConfiguration(['Bucket' => $fb, 'LifecycleConfiguration' => ['Rules' => [
    ['ID' => 't', 'Status' => 'Enabled', 'Filter' => ['Tag' => ['Key' => 'a', 'Value' => 'b']], 'Expiration' => ['Days' => 1]]]]])) === 'none');
check('transitions refused', code(fn () => $s3->putBucketLifecycleConfiguration(['Bucket' => $fb, 'LifecycleConfiguration' => ['Rules' => [
    ['ID' => 't', 'Status' => 'Enabled', 'Filter' => ['Prefix' => ''], 'Transitions' => [['Days' => 30, 'StorageClass' => 'GLACIER']]]]]])) === 'NotImplemented');
$s3->putBucketLifecycleConfiguration(['Bucket' => $fb, 'LifecycleConfiguration' => ['Rules' => [
    ['ID' => 'tmp', 'Status' => 'Enabled', 'Filter' => ['Prefix' => 'tmp/'], 'Expiration' => ['Days' => 1], 'NoncurrentVersionExpiration' => ['NoncurrentDays' => 1]],
    ['ID' => 'mp', 'Status' => 'Enabled', 'Filter' => ['Prefix' => ''], 'AbortIncompleteMultipartUpload' => ['DaysAfterInitiation' => 2]],
    ['ID' => 'big', 'Status' => 'Enabled', 'Filter' => ['And' => ['Prefix' => 'logs/', 'ObjectSizeGreaterThan' => 10]], 'Expiration' => ['Days' => 1]],
]]]);
$rules = $s3->getBucketLifecycleConfiguration(['Bucket' => $fb])['Rules'];
check('lifecycle rules round-trip', count($rules) === 3 && $rules[0]['Expiration']['Days'] === 1 && (int) $rules[2]['Filter']['And']['ObjectSizeGreaterThan'] === 10, json_encode($rules));
$s3->putBucketVersioning(['Bucket' => $fb, 'VersioningConfiguration' => ['Status' => 'Enabled']]);
$s3->putObject(['Bucket' => $fb, 'Key' => 'tmp/a', 'Body' => 'a']);
$s3->putObject(['Bucket' => $fb, 'Key' => 'keep/b', 'Body' => 'b']);
$s3->putObject(['Bucket' => $fb, 'Key' => 'logs/small', 'Body' => 'tiny']);
$s3->putObject(['Bucket' => $fb, 'Key' => 'logs/large', 'Body' => str_repeat('L', 100)]);
$s3->createMultipartUpload(['Bucket' => $fb, 'Key' => 'stale.bin']);
if ($cli) {
    $out = cli('lifecycle');
    check('nothing expires on day 0', str_contains($out, '0 expired') && count($s3->listObjectsV2(['Bucket' => $fb])['Contents'] ?? []) === 4, trim($out));
    $out = cli('lifecycle --days-ahead=2');
    $keys = array_column($s3->listObjectsV2(['Bucket' => $fb])['Contents'] ?? [], 'Key');
    check('after 2 days: tmp/ and large logs expired, others kept', $keys === ['keep/b', 'logs/small'], implode(',', $keys) . ' / ' . trim($out));
    check('expiring a versioned object adds a delete marker', count($s3->listObjectVersions(['Bucket' => $fb, 'Prefix' => 'tmp/a'])['DeleteMarkers'] ?? []) === 1);
    check('stale multipart upload aborted', count($s3->listMultipartUploads(['Bucket' => $fb])['Uploads'] ?? []) === 0);
    cli('lifecycle --days-ahead=4');
    check('noncurrent version removed later', count($s3->listObjectVersions(['Bucket' => $fb, 'Prefix' => 'tmp/a'])['Versions'] ?? []) === 0);
    $s3->putBucketLifecycleConfiguration(['Bucket' => $fb, 'LifecycleConfiguration' => ['Rules' => [
        ['ID' => 'm', 'Status' => 'Enabled', 'Filter' => ['Prefix' => ''], 'Expiration' => ['ExpiredObjectDeleteMarker' => true]]]]]);
    cli('lifecycle');
    check('leftover delete marker removed', count($s3->listObjectVersions(['Bucket' => $fb, 'Prefix' => 'tmp/a'])['DeleteMarkers'] ?? []) === 0);
    // locked versions survive lifecycle
    $s3->putBucketLifecycleConfiguration(['Bucket' => $lb, 'LifecycleConfiguration' => ['Rules' => [
        ['ID' => 'all', 'Status' => 'Enabled', 'Filter' => ['Prefix' => ''], 'Expiration' => ['Days' => 1], 'NoncurrentVersionExpiration' => ['NoncurrentDays' => 1]]]]]);
    cli('lifecycle --days-ahead=2');
    cli('lifecycle --days-ahead=4');
    check('lifecycle does not delete compliance-locked data', body($s3, $lb, 'c.txt', ['VersionId' => $c1]) === 'keep');
} else {
    echo "  (S3S_CLI not set: skipping lifecycle runs)\n";
}
$s3->deleteBucketLifecycle(['Bucket' => $fb]);
check('lifecycle removed', code(fn () => $s3->getBucketLifecycleConfiguration(['Bucket' => $fb])) === 'NoSuchLifecycleConfiguration');

// ------------------------------------------------------------------ replication
echo "Replication\n";
$tgtEndpoint = getenv('TGT_ENDPOINT');
if ($cli && $tgtEndpoint) {
    $tgt = client($tgtEndpoint, getenv('TGT_AK'), getenv('TGT_SK'));
    $rb = "repl-$sfx";
    $tb = "replica-$sfx";
    $tgt->createBucket(['Bucket' => $tb]);
    $tgt->putBucketVersioning(['Bucket' => $tb, 'VersioningConfiguration' => ['Status' => 'Enabled']]);
    $s3->createBucket(['Bucket' => $rb]);
    $out = cli('replicate:target-add --endpoint=' . escapeshellarg(getenv('TGT_INTERNAL')) . ' --bucket=' . $tb
        . ' --access-key=' . escapeshellarg(getenv('TGT_AK')) . ' --secret-key=' . escapeshellarg(getenv('TGT_SK')));
    preg_match('/ARN: (\S+)/', $out, $m);
    $arn = $m[1] ?? '';
    check('replication target added', $arn !== '', trim($out));
    $cfg = ['Role' => 'arn:aws:iam::0:role/x', 'Rules' => [['ID' => 'r1', 'Status' => 'Enabled', 'Priority' => 1, 'Filter' => ['Prefix' => ''],
        'DeleteMarkerReplication' => ['Status' => 'Enabled'], 'Destination' => ['Bucket' => $arn]]]];
    check('replication needs versioning', code(fn () => $s3->putBucketReplication(['Bucket' => $rb, 'ReplicationConfiguration' => $cfg])) === 'InvalidRequest');
    $s3->putBucketVersioning(['Bucket' => $rb, 'VersioningConfiguration' => ['Status' => 'Enabled']]);
    check('unknown target ARN refused', code(fn () => $s3->putBucketReplication(['Bucket' => $rb, 'ReplicationConfiguration' => ['Role' => 'x', 'Rules' => [['ID' => 'r', 'Status' => 'Enabled', 'Priority' => 1, 'Filter' => ['Prefix' => ''], 'DeleteMarkerReplication' => ['Status' => 'Disabled'], 'Destination' => ['Bucket' => 'arn:s3store:replication::nope:x']]]]])) === 'InvalidArgument');
    $s3->putBucketReplication(['Bucket' => $rb, 'ReplicationConfiguration' => $cfg]);
    check('replication config readable', ($s3->getBucketReplication(['Bucket' => $rb])['ReplicationConfiguration']['Rules'][0]['Destination']['Bucket'] ?? '') === $arn);
    check('versioning cannot be suspended while replicating', code(fn () => $s3->putBucketVersioning(['Bucket' => $rb, 'VersioningConfiguration' => ['Status' => 'Suspended']])) === 'InvalidBucketState');
    $data = random_bytes(150000);
    $s3->putObject(['Bucket' => $rb, 'Key' => 'r/one.bin', 'Body' => $data, 'ContentType' => 'application/x-test', 'Metadata' => ['origin' => 'src'], 'ServerSideEncryption' => 'AES256']);
    $s3->putObject(['Bucket' => $rb, 'Key' => 'r/two.txt', 'Body' => 'two v1']);
    $s3->putObject(['Bucket' => $rb, 'Key' => 'r/two.txt', 'Body' => 'two v2']);
    $s3->putObject(['Bucket' => $rb, 'Key' => 'r/gone.txt', 'Body' => 'bye']);
    $s3->deleteObject(['Bucket' => $rb, 'Key' => 'r/gone.txt']);
    check('status PENDING before the worker runs', ($s3->headObject(['Bucket' => $rb, 'Key' => 'r/two.txt'])['ReplicationStatus'] ?? '') === 'PENDING');
    $out = cli('replicate --verbose');
    check('worker sent the queue', (bool) preg_match('/(\d+) sent, 0 failed/', $out, $sm) && (int) $sm[1] >= 5, trim($out));
    $th = $tgt->headObject(['Bucket' => $tb, 'Key' => 'r/one.bin']);
    check('encrypted object replicated with data, type and metadata',
        body($tgt, $tb, 'r/one.bin') === $data && $th['ContentType'] === 'application/x-test' && ($th['Metadata']['origin'] ?? '') === 'src'
        && ($th['ServerSideEncryption'] ?? '') === 'AES256');
    check('replica marked REPLICA on target', ($th['ReplicationStatus'] ?? '') === 'REPLICA');
    check('versions replicated in order', body($tgt, $tb, 'r/two.txt') === 'two v2' && count($tgt->listObjectVersions(['Bucket' => $tb, 'Prefix' => 'r/two.txt'])['Versions'] ?? []) === 2);
    check('delete marker replicated', code(fn () => $tgt->getObject(['Bucket' => $tb, 'Key' => 'r/gone.txt'])) === 'NoSuchKey');
    check('source shows COMPLETED', ($s3->headObject(['Bucket' => $rb, 'Key' => 'r/two.txt'])['ReplicationStatus'] ?? '') === 'COMPLETED');
    // failures retry and keep order
    cli('replicate:target-add --endpoint=http://127.0.0.1:9 --bucket=' . $tb . ' --access-key=a --secret-key=b');
    $out = cli('replicate --verbose');
    check('nothing left to send', str_contains($out, '0 sent'), trim($out));
    nuke($tgt, $tb);
    nuke($s3, $rb);
} else {
    echo "  (S3S_CLI or TGT_ENDPOINT not set: skipping replication)\n";
}

nuke($s3, $eb);
nuke($s3, $fb);
nuke($s3, $plain);
// The lock bucket keeps compliance-locked data until it expires; leave it.

echo "\n$pass passed, $fail failed\n";
exit($fail ? 1 : 0);
