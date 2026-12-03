<?php
declare(strict_types=1);

/*
 * End-to-end tests against a running server, using the official AWS SDK for PHP
 * and the Flysystem S3 adapter that Laravel uses.
 *
 *   php tests/sdk_test.php http://localhost:8089 ADMIN_AK ADMIN_SK READONLY_AK READONLY_SK
 */

require __DIR__ . '/vendor/autoload.php';

use Aws\S3\Exception\S3Exception;
use Aws\S3\MultipartUploader;
use Aws\S3\S3Client;
use GuzzleHttp\Client as Http;
use League\Flysystem\AwsS3V3\AwsS3V3Adapter;
use League\Flysystem\Filesystem;
use League\Flysystem\Visibility;

[$_, $endpoint, $ak, $sk, $roAk, $roSk] = $argv + array_fill(0, 6, null);
if (!$roSk) {
    exit("usage: php sdk_test.php ENDPOINT AK SK READONLY_AK READONLY_SK\n");
}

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
function client(string $endpoint, string $ak, string $sk, array $extra = []): S3Client
{
    return new S3Client($extra + [
        'version' => 'latest',
        'region' => 'us-east-1',
        'endpoint' => $endpoint,
        'use_path_style_endpoint' => true,
        'credentials' => ['key' => $ak, 'secret' => $sk],
    ]);
}

$s3 = client($endpoint, $ak, $sk);
$http = new Http(['http_errors' => false]);
$bA = 'alpha';
$bB = 'beta-' . bin2hex(random_bytes(3));

echo "Buckets\n";
if (!in_array($bA, array_column($s3->listBuckets()['Buckets'] ?? [], 'Name'), true)) {
    $s3->createBucket(['Bucket' => $bA]);
}
$s3->createBucket(['Bucket' => $bB]);
$names = array_column($s3->listBuckets()['Buckets'], 'Name');
check('create and list buckets', in_array($bA, $names, true) && in_array($bB, $names, true));
check('duplicate create is BucketAlreadyOwnedByYou', code(fn () => $s3->createBucket(['Bucket' => $bB])) === 'BucketAlreadyOwnedByYou');
check('invalid name is InvalidBucketName', code(fn () => $s3->createBucket(['Bucket' => 'Bad_Name'])) === 'InvalidBucketName');
check('headBucket', $s3->headBucket(['Bucket' => $bB])['@metadata']['statusCode'] === 200);
check('headBucket on missing bucket is 404', code(fn () => $s3->headBucket(['Bucket' => 'missing-bucket-x'])) === 'NotFound' || code(fn () => $s3->headBucket(['Bucket' => 'missing-bucket-x'])) === 'HTTP404');
check('getBucketLocation', in_array($s3->getBucketLocation(['Bucket' => $bB])['LocationConstraint'], ['', 'us-east-1'], true));

echo "Objects\n";
$keys = ['plain.txt', 'dir/a b+c ü.txt', 'dir/sub/x?y#z&=.txt', 'emoji 😀.bin', 'pct%2Fname', 'a//double', "tilde~star*'(paren)"];
foreach ($keys as $k) {
    $body = "content of $k";
    $s3->putObject(['Bucket' => $bB, 'Key' => $k, 'Body' => $body, 'ContentType' => 'text/plain', 'Metadata' => ['owner' => 'tester', 'n' => '1']]);
    $got = $s3->getObject(['Bucket' => $bB, 'Key' => $k]);
    check("put/get " . json_encode($k, JSON_UNESCAPED_UNICODE), (string) $got['Body'] === $body && $got['Metadata']['owner'] === 'tester');
}
$head = $s3->headObject(['Bucket' => $bB, 'Key' => 'plain.txt']);
check('headObject size, type and ETag', (int) $head['ContentLength'] === strlen('content of plain.txt') && $head['ContentType'] === 'text/plain' && trim($head['ETag'], '"') === md5('content of plain.txt'),
    json_encode([$head['ContentLength'], $head['ContentType'], $head['ETag']]));
check('missing key is NoSuchKey', code(fn () => $s3->getObject(['Bucket' => $bB, 'Key' => 'nope'])) === 'NoSuchKey');
check('headObject on missing key is 404', in_array(code(fn () => $s3->headObject(['Bucket' => $bB, 'Key' => 'nope'])), ['NotFound', 'HTTP404', 'NoSuchKey'], true));
$r = $s3->getObject(['Bucket' => $bB, 'Key' => 'plain.txt', 'Range' => 'bytes=0-6']);
check('range bytes=0-6', (string) $r['Body'] === 'content' && $r['ContentRange'] === 'bytes 0-6/20', (string) $r['ContentRange']);
$r = $s3->getObject(['Bucket' => $bB, 'Key' => 'plain.txt', 'Range' => 'bytes=-4']);
check('suffix range bytes=-4', (string) $r['Body'] === '.txt');
check('unsatisfiable range is InvalidRange', code(fn () => $s3->getObject(['Bucket' => $bB, 'Key' => 'plain.txt', 'Range' => 'bytes=500-'])) === 'InvalidRange');
$etag = $head['ETag'];
$nm = $http->get($s3->createPresignedRequest($s3->getCommand('GetObject', ['Bucket' => $bB, 'Key' => 'plain.txt']), '+5 minutes')->getUri(), ['headers' => ['If-None-Match' => $etag]]);
check('If-None-Match current ETag gives 304', $nm->getStatusCode() === 304, (string) $nm->getStatusCode());
check('If-Match wrong ETag gives 412', code(fn () => $s3->getObject(['Bucket' => $bB, 'Key' => 'plain.txt', 'IfMatch' => '"abc"'])) === 'PreconditionFailed');
check('If-None-Match * on existing key refuses overwrite', code(fn () => $s3->putObject(['Bucket' => $bB, 'Key' => 'plain.txt', 'Body' => 'x', 'IfNoneMatch' => '*'])) === 'PreconditionFailed');
$empty = $s3->putObject(['Bucket' => $bB, 'Key' => 'empty', 'Body' => '']);
check('empty object', (string) $s3->getObject(['Bucket' => $bB, 'Key' => 'empty'])['Body'] === '' && trim($empty['ETag'], '"') === md5(''));

echo "Checksums\n";
// CRC32C needs the AWS CRT extension in the PHP SDK, so it is not tested here.
foreach (['CRC32', 'SHA1', 'SHA256'] as $alg) {
    $k = "checksum-$alg";
    $c = code(fn () => $s3->putObject(['Bucket' => $bB, 'Key' => $k, 'Body' => str_repeat("abc$alg", 5000), 'ChecksumAlgorithm' => $alg]));
    check("putObject with $alg checksum", $c === 'none' && (string) $s3->getObject(['Bucket' => $bB, 'Key' => $k])['Body'] === str_repeat("abc$alg", 5000), $c);
}
$c = code(fn () => $s3->putObject(['Bucket' => $bB, 'Key' => 'bad-md5', 'Body' => 'hello', 'ContentMD5' => base64_encode(md5('other', true))]));
check('wrong Content-MD5 is BadDigest', $c === 'BadDigest', $c);
// aws-chunked uploads are covered by the aws-cli and mc runs instead.
$s3->putObject(['Bucket' => $bB, 'Key' => 'nonseek', 'Body' => str_repeat('stream-data-', 20000)]);

echo "Listing\n";
$all = [];
$token = null;
$pages = 0;
do {
    $res = $s3->listObjectsV2(['Bucket' => $bB, 'MaxKeys' => 3] + ($token ? ['ContinuationToken' => $token] : []));
    foreach ($res['Contents'] ?? [] as $o) {
        $all[] = $o['Key'];
    }
    $token = $res['NextContinuationToken'] ?? null;
    $pages++;
} while ($res['IsTruncated']);
$expect = $s3->listObjectsV2(['Bucket' => $bB])['Contents'];
check('V2 paging with MaxKeys=3 returns every key once', count($all) === count($expect) && count(array_unique($all)) === count($all) && $pages > 2, count($all) . ' vs ' . count($expect));
$sorted = $all;
usort($sorted, 'strcmp');
check('V2 keys in byte order', $sorted === $all);
$res = $s3->listObjectsV2(['Bucket' => $bB, 'Delimiter' => '/']);
$prefixes = array_column($res['CommonPrefixes'] ?? [], 'Prefix');
check('delimiter rolls up dir/ and a/', $prefixes === ['a/', 'dir/'], json_encode($prefixes));
$res = $s3->listObjectsV2(['Bucket' => $bB, 'Prefix' => 'dir/', 'Delimiter' => '/']);
check('prefix dir/ lists file and sub/ prefix',
    array_column($res['Contents'] ?? [], 'Key') === ['dir/a b+c ü.txt'] && array_column($res['CommonPrefixes'] ?? [], 'Prefix') === ['dir/sub/']);
$v1 = [];
$marker = '';
do {
    $res = $s3->listObjects(['Bucket' => $bB, 'MaxKeys' => 4, 'Marker' => $marker]);
    foreach ($res['Contents'] ?? [] as $o) {
        $v1[] = $o['Key'];
    }
    $marker = $res['NextMarker'] ?? end($v1);
} while ($res['IsTruncated']);
check('V1 marker paging', $v1 === $all);
$res = $s3->listObjectsV2(['Bucket' => $bB, 'Delimiter' => '/', 'MaxKeys' => 1]);
$seen = [];
$token = null;
do {
    $res = $s3->listObjectsV2(['Bucket' => $bB, 'Delimiter' => '/', 'MaxKeys' => 1] + ($token ? ['ContinuationToken' => $token] : []));
    foreach ($res['Contents'] ?? [] as $o) {
        $seen[] = $o['Key'];
    }
    foreach ($res['CommonPrefixes'] ?? [] as $p) {
        $seen[] = $p['Prefix'];
    }
    $token = $res['NextContinuationToken'] ?? null;
} while ($res['IsTruncated']);
check('paging one at a time across common prefixes', count($seen) === count(array_unique($seen)) && in_array('dir/', $seen, true) && in_array('plain.txt', $seen, true), json_encode($seen, JSON_UNESCAPED_UNICODE));
$enc = $s3->listObjectsV2(['Bucket' => $bB, 'Prefix' => 'dir/', 'EncodingType' => 'url']);
check('encoding-type=url round-trips keys', in_array('dir/a b+c ü.txt', array_map('urldecode', array_column($enc['Contents'] ?? [], 'Key')), true), json_encode(array_column($enc['Contents'] ?? [], 'Key'), JSON_UNESCAPED_UNICODE));

echo "Copy and delete\n";
$s3->copyObject(['Bucket' => $bB, 'Key' => 'copy.txt', 'CopySource' => $bB . '/' . rawurlencode('dir/a b+c ü.txt')]);
$g = $s3->getObject(['Bucket' => $bB, 'Key' => 'copy.txt']);
check('copyObject keeps body and metadata', (string) $g['Body'] === 'content of dir/a b+c ü.txt' && ($g['Metadata']['owner'] ?? '') === 'tester');
$s3->copyObject(['Bucket' => $bB, 'Key' => 'copy.txt', 'CopySource' => "$bB/copy.txt", 'MetadataDirective' => 'REPLACE', 'Metadata' => ['fresh' => 'yes'], 'ContentType' => 'text/markdown']);
$h = $s3->headObject(['Bucket' => $bB, 'Key' => 'copy.txt']);
check('copyObject REPLACE metadata', ($h['Metadata']['fresh'] ?? '') === 'yes' && !isset($h['Metadata']['owner']) && $h['ContentType'] === 'text/markdown');
$del = $s3->deleteObjects(['Bucket' => $bB, 'Delete' => ['Objects' => [['Key' => 'copy.txt'], ['Key' => 'empty'], ['Key' => 'does-not-exist']]]]);
check('deleteObjects', count($del['Deleted'] ?? []) === 3 && code(fn () => $s3->headObject(['Bucket' => $bB, 'Key' => 'empty'])) !== 'none');
$s3->deleteObject(['Bucket' => $bB, 'Key' => 'plain.txt']);
check('deleteObject', code(fn () => $s3->getObject(['Bucket' => $bB, 'Key' => 'plain.txt'])) === 'NoSuchKey');
check('deleteObject on a missing key still succeeds', code(fn () => $s3->deleteObject(['Bucket' => $bB, 'Key' => 'never-existed'])) === 'none');

echo "Multipart\n";
$file = sys_get_temp_dir() . '/s3store-mp.bin';
$fh = fopen($file, 'wb');
for ($i = 0; $i < 22; $i++) {
    fwrite($fh, random_bytes(1024 * 1024));
}
fwrite($fh, random_bytes(12345));
fclose($fh);
$up = new MultipartUploader($s3, $file, ['bucket' => $bB, 'key' => 'big/multipart.bin', 'part_size' => 5 * 1024 * 1024, 'concurrency' => 3]);
$result = $up->upload();
$etagMp = trim((string) $result['ETag'], '"');
$dl = sys_get_temp_dir() . '/s3store-mp-dl.bin';
$s3->getObject(['Bucket' => $bB, 'Key' => 'big/multipart.bin', 'SaveAs' => $dl]);
check('22 MB multipart round-trip by sha256', hash_file('sha256', $file) === hash_file('sha256', $dl));
check('multipart ETag is md5-of-md5s-5', (bool) preg_match('/^[0-9a-f]{32}-5$/', $etagMp), $etagMp);
$r = $s3->getObject(['Bucket' => $bB, 'Key' => 'big/multipart.bin', 'Range' => 'bytes=10485750-10485769']);
$orig = file_get_contents($file, false, null, 10485750, 20);
check('range across a part boundary', (string) $r['Body'] === $orig);
$init = $s3->createMultipartUpload(['Bucket' => $bB, 'Key' => 'abort-me']);
$s3->uploadPart(['Bucket' => $bB, 'Key' => 'abort-me', 'UploadId' => $init['UploadId'], 'PartNumber' => 1, 'Body' => 'tiny']);
$parts = $s3->listParts(['Bucket' => $bB, 'Key' => 'abort-me', 'UploadId' => $init['UploadId']]);
check('listParts', count($parts['Parts']) === 1 && (int) $parts['Parts'][0]['Size'] === 4);
$uploads = $s3->listMultipartUploads(['Bucket' => $bB]);
check('listMultipartUploads', in_array($init['UploadId'], array_column($uploads['Uploads'] ?? [], 'UploadId'), true));
$s3->abortMultipartUpload(['Bucket' => $bB, 'Key' => 'abort-me', 'UploadId' => $init['UploadId']]);
check('abort then listParts is NoSuchUpload', code(fn () => $s3->listParts(['Bucket' => $bB, 'Key' => 'abort-me', 'UploadId' => $init['UploadId']])) === 'NoSuchUpload');
$init = $s3->createMultipartUpload(['Bucket' => $bB, 'Key' => 'small-parts']);
$p1 = $s3->uploadPart(['Bucket' => $bB, 'Key' => 'small-parts', 'UploadId' => $init['UploadId'], 'PartNumber' => 1, 'Body' => 'a']);
$p2 = $s3->uploadPart(['Bucket' => $bB, 'Key' => 'small-parts', 'UploadId' => $init['UploadId'], 'PartNumber' => 2, 'Body' => 'b']);
check('parts under 5 MiB are EntityTooSmall', code(fn () => $s3->completeMultipartUpload(['Bucket' => $bB, 'Key' => 'small-parts', 'UploadId' => $init['UploadId'],
    'MultipartUpload' => ['Parts' => [['PartNumber' => 1, 'ETag' => $p1['ETag']], ['PartNumber' => 2, 'ETag' => $p2['ETag']]]]])) === 'EntityTooSmall');
check('wrong part ETag is InvalidPart', code(fn () => $s3->completeMultipartUpload(['Bucket' => $bB, 'Key' => 'small-parts', 'UploadId' => $init['UploadId'],
    'MultipartUpload' => ['Parts' => [['PartNumber' => 1, 'ETag' => '"0123"']]]])) === 'InvalidPart');
$s3->abortMultipartUpload(['Bucket' => $bB, 'Key' => 'small-parts', 'UploadId' => $init['UploadId']]);
// UploadPartCopy: assemble a copy of the big object from two ranges.
$init = $s3->createMultipartUpload(['Bucket' => $bB, 'Key' => 'big/copy.bin']);
$size = filesize($file);
$half = 11 * 1024 * 1024;
$c1 = $s3->uploadPartCopy(['Bucket' => $bB, 'Key' => 'big/copy.bin', 'UploadId' => $init['UploadId'], 'PartNumber' => 1, 'CopySource' => "$bB/big/multipart.bin", 'CopySourceRange' => 'bytes=0-' . ($half - 1)]);
$c2 = $s3->uploadPartCopy(['Bucket' => $bB, 'Key' => 'big/copy.bin', 'UploadId' => $init['UploadId'], 'PartNumber' => 2, 'CopySource' => "$bB/big/multipart.bin", 'CopySourceRange' => "bytes=$half-" . ($size - 1)]);
$s3->completeMultipartUpload(['Bucket' => $bB, 'Key' => 'big/copy.bin', 'UploadId' => $init['UploadId'],
    'MultipartUpload' => ['Parts' => [['PartNumber' => 1, 'ETag' => $c1['CopyPartResult']['ETag']], ['PartNumber' => 2, 'ETag' => $c2['CopyPartResult']['ETag']]]]]);
$s3->getObject(['Bucket' => $bB, 'Key' => 'big/copy.bin', 'SaveAs' => $dl]);
check('uploadPartCopy with ranges', hash_file('sha256', $file) === hash_file('sha256', $dl));
@unlink($dl);

echo "Signatures and permissions\n";
$url = (string) $s3->createPresignedRequest($s3->getCommand('GetObject', ['Bucket' => $bB, 'Key' => 'dir/a b+c ü.txt']), '+10 minutes')->getUri();
$resp = $http->get($url);
check('presigned GET works without credentials', $resp->getStatusCode() === 200 && (string) $resp->getBody() === 'content of dir/a b+c ü.txt', (string) $resp->getStatusCode());
$resp = $http->get(str_replace('X-Amz-Signature=', 'X-Amz-Signature=0', $url));
check('tampered presigned URL is rejected', $resp->getStatusCode() === 403);
$putUrl = (string) $s3->createPresignedRequest($s3->getCommand('PutObject', ['Bucket' => $bB, 'Key' => 'presigned-put.txt']), '+10 minutes')->getUri();
$resp = $http->put($putUrl, ['body' => 'via presigned put']);
check('presigned PUT', $resp->getStatusCode() === 200 && (string) $s3->getObject(['Bucket' => $bB, 'Key' => 'presigned-put.txt'])['Body'] === 'via presigned put', (string) $resp->getStatusCode());
$s3->putObject(['Bucket' => $bA, 'Key' => 'secret.txt', 'Body' => 'top secret']);
$resp = $http->put($putUrl, ['body' => '', 'headers' => ['x-amz-copy-source' => "$bA/secret.txt"]]);
check('presigned PUT cannot be turned into a copy with an unsigned header', $resp->getStatusCode() === 403
    && (string) $s3->getObject(['Bucket' => $bB, 'Key' => 'presigned-put.txt'])['Body'] === 'via presigned put', (string) $resp->getStatusCode());
check('presigned PUT cannot add an unsigned public ACL', $http->put($putUrl, ['body' => 'x', 'headers' => ['x-amz-acl' => 'public-read']])->getStatusCode() === 403);
$s3->deleteObject(['Bucket' => $bA, 'Key' => 'secret.txt']);
$expired = (string) client($endpoint, $ak, $sk)->createPresignedRequest($s3->getCommand('GetObject', ['Bucket' => $bB, 'Key' => 'nonseek']), '+1 second')->getUri();
sleep(2);
check('expired presigned URL is refused', $http->get($expired)->getStatusCode() === 403);
$bad = client($endpoint, $ak, $sk . 'x');
check('wrong secret is SignatureDoesNotMatch', code(fn () => $bad->listBuckets()) === 'SignatureDoesNotMatch');
$unknown = client($endpoint, 'NOPE0000000000000000', $sk);
check('unknown key is InvalidAccessKeyId', code(fn () => $unknown->listBuckets()) === 'InvalidAccessKeyId');
check('anonymous GET of a private object is 403', $http->get("$endpoint/$bB/nonseek")->getStatusCode() === 403);
check('anonymous ListBuckets is 403', $http->get("$endpoint/")->getStatusCode() === 403);

$ro = client($endpoint, $roAk, $roSk);
$s3->putObject(['Bucket' => $bB, 'Key' => 'nonseek', 'Body' => str_repeat('stream-data-', 20000)]);
$s3->putObject(['Bucket' => $bA, 'Key' => 'hello.txt', 'Body' => 'hi']);
check('read-only key can read its bucket', (string) $ro->getObject(['Bucket' => $bA, 'Key' => 'hello.txt'])['Body'] === 'hi');
check('read-only key cannot write', code(fn () => $ro->putObject(['Bucket' => $bA, 'Key' => 'x', 'Body' => 'x'])) === 'AccessDenied');
check('read-only key cannot delete', code(fn () => $ro->deleteObject(['Bucket' => $bA, 'Key' => 'hello.txt'])) === 'AccessDenied');
check('scoped key cannot read another bucket', code(fn () => $ro->listObjectsV2(['Bucket' => $bB])) === 'AccessDenied');
check('scoped key cannot create buckets', code(fn () => $ro->createBucket(['Bucket' => 'made-by-ro'])) === 'AccessDenied');
check('scoped key sees only its buckets', array_column($ro->listBuckets()['Buckets'], 'Name') === [$bA]);

echo "Public access\n";
$s3->putObjectAcl(['Bucket' => $bB, 'Key' => 'nonseek', 'ACL' => 'public-read']);
check('object ACL public-read allows anonymous GET', $http->get("$endpoint/$bB/nonseek")->getStatusCode() === 200);
$grants = $s3->getObjectAcl(['Bucket' => $bB, 'Key' => 'nonseek'])['Grants'];
check('getObjectAcl reports AllUsers READ', in_array('http://acs.amazonaws.com/groups/global/AllUsers', array_map(fn ($g) => $g['Grantee']['URI'] ?? '', $grants), true));
$s3->putObjectAcl(['Bucket' => $bB, 'Key' => 'nonseek', 'ACL' => 'private']);
check('object ACL private blocks anonymous GET again', $http->get("$endpoint/$bB/nonseek")->getStatusCode() === 403);
$s3->putBucketPolicy(['Bucket' => $bB, 'Policy' => json_encode(['Version' => '2012-10-17', 'Statement' => [[
    'Effect' => 'Allow', 'Principal' => '*', 'Action' => ['s3:GetObject'], 'Resource' => ["arn:aws:s3:::$bB/*"],
]]])]);
check('download policy allows anonymous GET', $http->get("$endpoint/$bB/nonseek")->getStatusCode() === 200);
$anonHtml = $http->get("$endpoint/$bB/nonseek?response-content-type=text/html");
check('anonymous requests cannot override Content-Type', $anonHtml->getHeaderLine('Content-Type') !== 'text/html', $anonHtml->getHeaderLine('Content-Type'));
check('download policy does not allow anonymous list', $http->get("$endpoint/$bB")->getStatusCode() === 403);
check('getBucketPolicy', str_contains((string) $s3->getBucketPolicy(['Bucket' => $bB])['Policy'], 's3:GetObject'));
check('anonymous PUT is still refused', $http->put("$endpoint/$bB/anon.txt", ['body' => 'x'])->getStatusCode() === 403);
$s3->deleteBucketPolicy(['Bucket' => $bB]);
check('deleteBucketPolicy makes it private', $http->get("$endpoint/$bB/nonseek")->getStatusCode() === 403);
$resp = $http->get($url);
check('objects are served with a sandbox CSP', $resp->getHeaderLine('Content-Security-Policy') === 'sandbox');

echo "Flysystem (Laravel's s3 disk)\n";
$fs = new Filesystem(new AwsS3V3Adapter($s3, $bB, 'fly'));
$fs->write('docs/report.pdf', '%PDF-1.4 test', ['visibility' => Visibility::PRIVATE, 'mimetype' => 'application/pdf']);
check('write and read', $fs->read('docs/report.pdf') === '%PDF-1.4 test');
check('fileExists / directoryExists', $fs->fileExists('docs/report.pdf') && !$fs->fileExists('docs/missing.pdf') && $fs->directoryExists('docs'));
check('mimeType, fileSize, lastModified', $fs->mimeType('docs/report.pdf') === 'application/pdf' && $fs->fileSize('docs/report.pdf') === 13 && abs($fs->lastModified('docs/report.pdf') - time()) < 120);
check('visibility defaults to private', $fs->visibility('docs/report.pdf') === Visibility::PRIVATE);
$fs->setVisibility('docs/report.pdf', Visibility::PUBLIC);
check('setVisibility public', $fs->visibility('docs/report.pdf') === Visibility::PUBLIC && $http->get("$endpoint/$bB/fly/docs/report.pdf")->getStatusCode() === 200);
$fs->setVisibility('docs/report.pdf', Visibility::PRIVATE);
$fs->writeStream('docs/stream.txt', GuzzleHttp\Psr7\StreamWrapper::getResource(GuzzleHttp\Psr7\Utils::streamFor('streamed')));
check('writeStream / readStream', stream_get_contents($fs->readStream('docs/stream.txt')) === 'streamed');
$fs->copy('docs/report.pdf', 'docs/copy.pdf');
$fs->move('docs/copy.pdf', 'archive/moved.pdf');
check('copy and move', $fs->fileExists('archive/moved.pdf') && !$fs->fileExists('docs/copy.pdf'));
$listing = array_map(fn ($i) => $i->path(), $fs->listContents('', true)->toArray());
sort($listing);
check('deep listContents', in_array('docs/report.pdf', $listing, true) && in_array('archive/moved.pdf', $listing, true), json_encode($listing));
$fs->deleteDirectory('docs');
check('deleteDirectory', !$fs->fileExists('docs/report.pdf') && !$fs->fileExists('docs/stream.txt') && $fs->fileExists('archive/moved.pdf'));
$tmpUrl = $s3->createPresignedRequest($s3->getCommand('GetObject', ['Bucket' => $bB, 'Key' => 'fly/archive/moved.pdf']), '+5 minutes')->getUri();
check('temporaryUrl-style presigned link', (string) $http->get((string) $tmpUrl)->getBody() === '%PDF-1.4 test');

echo "Cleanup\n";
check('deleting a non-empty bucket is BucketNotEmpty', code(fn () => $s3->deleteBucket(['Bucket' => $bB])) === 'BucketNotEmpty');
$batch = Aws\S3\BatchDelete::fromListObjects($s3, ['Bucket' => $bB]);
$batch->delete();
$s3->deleteBucket(['Bucket' => $bB]);
check('empty bucket deleted', !in_array($bB, array_column($s3->listBuckets()['Buckets'], 'Name'), true));
@unlink($file);

echo "\n$pass passed, $fail failed\n";
exit($fail ? 1 : 0);
