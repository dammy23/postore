<?php
declare(strict_types=1);

namespace S3Store;

/** The S3 REST API: routes a request to a bucket or object operation. */
final class Api
{
    private const STORED_HEADERS = ['content-disposition', 'content-encoding', 'content-language', 'cache-control', 'expires'];
    private const ALL_USERS = 'http://acs.amazonaws.com/groups/global/AllUsers';

    private ?AuthResult $auth = null;
    private string $requestId;
    private ?string $apiName = null;
    private string $errorCode = '';
    /** True once a 200 response has started early (CompleteMultipartUpload keepalive). */
    private bool $streaming = false;

    public function __construct(private Store $store, private array $config, private Request $r)
    {
        $this->requestId = strtoupper(bin2hex(random_bytes(8)));
    }

    public function handle(): void
    {
        $started = microtime(true);
        header('x-amz-request-id: ' . $this->requestId);
        header('x-amz-id-2: ' . base64_encode(random_bytes(24)));
        try {
            $this->cors();
            if ($this->r->method === 'OPTIONS') {
                $this->send(200);
                return;
            }
            $this->auth = SigV4::verify(
                $this->r,
                fn (string $ak) => $this->store->accessKey($ak),
                (int) $this->config['clock_skew']
            );
            Notifier::$context = ['region' => $this->config['region'], 'access_key' => $this->auth?->accessKey() ?? '',
                'ip' => $this->r->clientIp, 'request_id' => $this->requestId];
            $this->route();
        } catch (S3Error $e) {
            $this->error($e, true);
        } catch (\Throwable $e) {
            error_log('[s3store] ' . $e);
            $this->error(new S3Error('InternalError', 'We encountered an internal error. Please try again.'), true);
        }
        Audit::log($this->config, [
            'time' => gmdate('Y-m-d\\TH:i:s\\Z'), 'requestId' => $this->requestId, 'api' => $this->apiName ?? '',
            'method' => $this->r->method, 'path' => $this->r->rawPath, 'query' => Audit::redactQuery($this->r->rawQuery),
            'status' => http_response_code() ?: 200, 'error' => $this->errorCode,
            'accessKey' => $this->auth?->accessKey() ?? '', 'remoteHost' => $this->r->clientIp,
            'userAgent' => (string) $this->r->header('user-agent'),
            'durationMs' => (int) round((microtime(true) - $started) * 1000),
        ]);
        Metrics::request($this->config, $this->r->method, http_response_code() ?: 200);
    }

    // ------------------------------------------------------------- routing

    /** @return array{0:?string,1:?string} bucket, key (decoded) */
    private function target(): array
    {
        $path = $this->r->rawPath;
        $vhost = $this->config['virtual_host_domain'];
        if ($vhost) {
            $host = strtolower((string) preg_replace('/:\d+$/', '', $this->r->host));
            $suffix = '.' . strtolower($vhost);
            if (str_ends_with($host, $suffix)) {
                $bucket = substr($host, 0, -strlen($suffix));
                $key = rawurldecode(substr($path, 1));
                return [$bucket, $key === '' ? null : $key];
            }
        }
        $trimmed = substr($path, 1);
        if ($trimmed === '') {
            return [null, null];
        }
        $slash = strpos($trimmed, '/');
        if ($slash === false) {
            return [rawurldecode($trimmed), null];
        }
        $bucket = rawurldecode(substr($trimmed, 0, $slash));
        $key = rawurldecode(substr($trimmed, $slash + 1));
        return [$bucket, $key === '' ? null : $key];
    }

    private function route(): void
    {
        [$bucket, $key] = $this->target();
        $m = $this->r->method;
        $this->apiName = $this->actionFor($m, $bucket, $key);
        // Multi-object delete is checked per key, in deleteObjects; PutObjectTagging once
        // its body is read, since the tags it sets (s3:RequestObjectTag) are in the body.
        $later = ($m === 'POST' && $key === null && $this->r->has('delete')) || ($m === 'PUT' && $key !== null && $this->r->has('tagging'));
        if ($this->auth !== null && !$later) {
            $this->checkPolicy($this->apiName, $bucket, $key, null, $key !== null ? ($this->r->q('versionId') ?: null) : null);
        }
        if ($bucket === null) {
            if ($m !== 'GET') {
                throw new S3Error('MethodNotAllowed', 'The specified method is not allowed against this resource.');
            }
            $this->listBuckets();
            return;
        }
        if ($key === null) {
            $this->bucketOp($m, $bucket);
            return;
        }
        if (strlen($key) > 1024) {
            throw new S3Error('KeyTooLongError', 'Your key is too long');
        }
        // Keys are UTF-8, and a listing's prefix range ends at the byte 0xFF, which UTF-8
        // never uses. Only new keys are refused: one stored earlier can still be read or deleted.
        if (($m === 'PUT' || $m === 'POST') && preg_match('//u', $key) !== 1) {
            throw new S3Error('InvalidArgument', 'Object keys must be valid UTF-8.');
        }
        $this->objectOp($m, $bucket, $key);
    }

    private function bucketOp(string $m, string $bucket): void
    {
        $r = $this->r;
        if ($m === 'PUT' && !$this->hasSubresource()) {
            $this->requireAuth();
            $this->requireBucketAdmin();
            BodyReader::readAll($r, $this->auth); // optional CreateBucketConfiguration; region is ignored
            $lock = strtolower((string) $r->header('x-amz-bucket-object-lock-enabled')) === 'true';
            $this->store->createBucket($bucket, $lock);
            $this->send(200, ['Location' => '/' . $bucket]);
            return;
        }
        if ($m === 'DELETE' && !$this->hasSubresource()) {
            $this->requireAuth();
            $this->requireBucketAdmin();
            $this->store->deleteBucket($bucket);
            $this->send(204);
            return;
        }

        $b = $this->store->bucket($bucket);
        $anonList = $b && $b['policy'] === 'readonly';
        if ($m === 'HEAD') {
            if ($this->auth === null && !$anonList) {
                throw new S3Error('AccessDenied', 'Access Denied');
            }
            if ($this->auth) {
                $this->allow($bucket, 'read');
            }
            if (!$b) {
                throw new S3Error('NoSuchBucket', 'The specified bucket does not exist.');
            }
            $this->send(200, ['x-amz-bucket-region' => $this->config['region']]);
            return;
        }

        $listParams = ['list-type', 'prefix', 'delimiter', 'marker', 'max-keys', 'continuation-token', 'start-after', 'encoding-type', 'fetch-owner'];
        if ($m === 'GET' && !$this->hasSubresource($listParams)) {
            if ($this->auth === null) {
                if (!$anonList) {
                    throw new S3Error('AccessDenied', 'Access Denied');
                }
            } else {
                $this->allow($bucket, 'read');
            }
            if (!$b) {
                throw new S3Error('NoSuchBucket', 'The specified bucket does not exist.');
            }
            $r->q('list-type') === '2' ? $this->listObjectsV2($bucket) : $this->listObjectsV1($bucket);
            return;
        }

        $this->requireAuth();
        $this->allow($bucket, $m === 'GET' ? 'read' : 'write');
        $b = $this->store->requireBucket($bucket);

        // Bucket settings: anyone who can read the bucket may read them; only
        // bucket administrators may change them.
        $settings = ['versioning', 'object-lock', 'lifecycle', 'encryption', 'replication', 'policy', 'acl', 'tagging', 'notification'];
        foreach ($settings as $sub) {
            if ($r->has($sub) && $m !== 'GET') {
                $this->requireBucketAdmin();
            }
        }

        if ($m === 'GET' && $r->has('location')) {
            $region = $this->config['region'] === 'us-east-1' ? '' : $this->config['region'];
            $this->xml(200, Xml::doc('LocationConstraint', Xml::e($region)));
            return;
        }
        if ($r->has('versioning')) {
            $this->versioningConfig($m, $bucket, $b);
            return;
        }
        if ($r->has('object-lock')) {
            $this->objectLockConfig($m, $bucket, $b);
            return;
        }
        if ($r->has('lifecycle')) {
            $this->lifecycleConfig($m, $bucket, $b);
            return;
        }
        if ($r->has('encryption')) {
            $this->encryptionConfig($m, $bucket, $b);
            return;
        }
        if ($r->has('replication')) {
            $this->replicationConfig($m, $bucket, $b);
            return;
        }
        if ($r->has('tagging')) {
            $this->bucketTagging($m, $bucket, $b);
            return;
        }
        if ($r->has('notification')) {
            $this->notificationConfig($m, $bucket, $b);
            return;
        }
        if ($m === 'GET' && $r->has('uploads')) {
            $this->listUploads($bucket);
            return;
        }
        if ($m === 'GET' && $r->has('versions')) {
            $this->listVersions($bucket);
            return;
        }
        if ($m === 'GET' && $r->has('acl')) {
            $this->xml(200, $this->aclDoc($b['policy'] !== 'none'));
            return;
        }
        if ($r->has('policy')) {
            $this->bucketPolicy($m, $bucket, $b);
            return;
        }
        if ($m === 'POST' && $r->has('delete')) {
            $this->deleteObjects($bucket);
            return;
        }
        if ($m === 'PUT' && $r->has('acl')) {
            BodyReader::readAll($r, $this->auth);
            $acl = $r->header('x-amz-acl') ?? 'private';
            $this->store->setPolicy($bucket, in_array($acl, ['public-read', 'public-read-write'], true) ? 'readonly' : 'none');
            $this->send(200);
            return;
        }
        if ($m === 'GET') {
            $missing = [
                'cors' => 'NoSuchCORSConfiguration', 'website' => 'NoSuchWebsiteConfiguration',
            ];
            foreach ($missing as $sub => $code) {
                if ($r->has($sub)) {
                    throw new S3Error($code, 'The configuration does not exist.');
                }
            }
            if ($r->has('logging')) {
                $this->xml(200, Xml::doc('BucketLoggingStatus', ''));
                return;
            }
            if ($r->has('requestPayment')) {
                $this->xml(200, Xml::doc('RequestPaymentConfiguration', '<Payer>BucketOwner</Payer>'));
                return;
            }
        }
        if ($m === 'DELETE' && ($r->has('cors') || $r->has('website'))) {
            $this->send(204);
            return;
        }
        throw new S3Error('NotImplemented', 'This bucket operation is not supported by this server.');
    }

    // ------------------------------------------------------ bucket settings

    private function versioningConfig(string $m, string $bucket, array $b): void
    {
        if ($m === 'GET') {
            $this->xml(200, Xml::doc('VersioningConfiguration', $b['versioning'] !== '' ? Xml::el('Status', $b['versioning']) : ''));
            return;
        }
        if ($m !== 'PUT') {
            throw new S3Error('MethodNotAllowed', 'The specified method is not allowed against this resource.');
        }
        $root = Xml::parse(BodyReader::readAll($this->r, $this->auth));
        if (Xml::text($root, 'MfaDelete') === 'Enabled') {
            throw new S3Error('NotImplemented', 'MFA delete is not supported by this server.');
        }
        $this->store->setVersioning($bucket, trim((string) Xml::text($root, 'Status')));
        $this->send(200);
    }

    private function objectLockConfig(string $m, string $bucket, array $b): void
    {
        if ($m === 'GET') {
            if ((int) $b['lock_enabled'] !== 1) {
                throw new S3Error('ObjectLockConfigurationNotFoundError', 'Object Lock configuration does not exist for this bucket');
            }
            $inner = '<ObjectLockEnabled>Enabled</ObjectLockEnabled>';
            $cfg = json_decode((string) $b['lock_config'], true);
            if (is_array($cfg) && isset($cfg['mode'])) {
                $inner .= '<Rule><DefaultRetention>' . Xml::el('Mode', $cfg['mode'])
                    . (isset($cfg['years']) ? Xml::el('Years', $cfg['years']) : Xml::el('Days', $cfg['days']))
                    . '</DefaultRetention></Rule>';
            }
            $this->xml(200, Xml::doc('ObjectLockConfiguration', $inner));
            return;
        }
        if ($m !== 'PUT') {
            throw new S3Error('MethodNotAllowed', 'The specified method is not allowed against this resource.');
        }
        $root = Xml::parse(BodyReader::readAll($this->r, $this->auth));
        if (trim((string) Xml::text($root, 'ObjectLockEnabled')) !== 'Enabled') {
            throw new S3Error('MalformedXML', 'ObjectLockEnabled must be Enabled.');
        }
        $cfg = '';
        $rule = Xml::children($root, 'Rule');
        if ($rule) {
            $dr = Xml::children($rule[0], 'DefaultRetention');
            if (!$dr) {
                throw new S3Error('MalformedXML', 'Rule must contain DefaultRetention.');
            }
            $mode = trim((string) Xml::text($dr[0], 'Mode'));
            $days = Xml::text($dr[0], 'Days');
            $years = Xml::text($dr[0], 'Years');
            if (!in_array($mode, Store::LOCK_MODES, true) || (($days === null) === ($years === null))) {
                throw new S3Error('MalformedXML', 'DefaultRetention needs a Mode and either Days or Years.');
            }
            $n = (int) ($days ?? $years);
            if ($n < 1 || $n > ($days !== null ? 36500 : 100)) {
                throw new S3Error('InvalidRetentionPeriod', 'The default retention period must be a positive number of days or years.');
            }
            $max = $this->store->maxLockDays();
            if ($max > 0 && ($days !== null ? $n : $n * 365) > $max) {
                throw new S3Error('InvalidRetentionPeriod', "The default retention period can be at most $max days on this server (object_lock_max_days).");
            }
            $cfg = (string) json_encode($days !== null ? ['mode' => $mode, 'days' => $n] : ['mode' => $mode, 'years' => $n]);
        }
        $this->store->enableObjectLock($bucket);
        $this->store->setBucketSetting($bucket, 'lock_config', $cfg);
        $this->send(200);
    }

    private function lifecycleConfig(string $m, string $bucket, array $b): void
    {
        if ($m === 'GET') {
            $rules = json_decode((string) ($b['lifecycle'] ?? ''), true);
            if (!$rules) {
                throw new S3Error('NoSuchLifecycleConfiguration', 'The lifecycle configuration does not exist');
            }
            $this->xml(200, Lifecycle::toXml($rules));
            return;
        }
        if ($m === 'DELETE') {
            $this->store->setBucketSetting($bucket, 'lifecycle', null);
            $this->send(204);
            return;
        }
        $rules = Lifecycle::parse(Xml::parse(BodyReader::readAll($this->r, $this->auth)));
        $this->store->setBucketSetting($bucket, 'lifecycle', (string) json_encode($rules));
        $this->send(200);
    }

    private function encryptionConfig(string $m, string $bucket, array $b): void
    {
        if ($m === 'GET') {
            if ($b['encryption'] === '') {
                throw new S3Error('ServerSideEncryptionConfigurationNotFoundError', 'The server side encryption configuration was not found');
            }
            $this->xml(200, Xml::doc('ServerSideEncryptionConfiguration',
                '<Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule>'));
            return;
        }
        if ($m === 'DELETE') {
            $this->store->setBucketSetting($bucket, 'encryption', null);
            $this->send(204);
            return;
        }
        $root = Xml::parse(BodyReader::readAll($this->r, $this->auth));
        $algo = '';
        foreach (Xml::children($root, 'Rule') as $rule) {
            foreach (Xml::children($rule, 'ApplyServerSideEncryptionByDefault') as $d) {
                $algo = trim((string) Xml::text($d, 'SSEAlgorithm'));
            }
        }
        if ($algo !== 'AES256') {
            throw new S3Error($algo === '' ? 'MalformedXML' : 'NotImplemented',
                $algo === '' ? 'SSEAlgorithm is required.' : 'Only SSE-S3 (AES256) is supported; KMS is not available on this server.');
        }
        Crypto::masterKey(); // fail now, not on the first upload, if the key file is missing
        $this->store->setBucketSetting($bucket, 'encryption', 'AES256');
        $this->send(200);
    }

    private function replicationConfig(string $m, string $bucket, array $b): void
    {
        if ($m === 'GET') {
            $cfg = json_decode((string) ($b['replication'] ?? ''), true);
            if (!$cfg || empty($cfg['rules'])) {
                throw new S3Error('ReplicationConfigurationNotFoundError', 'The replication configuration was not found');
            }
            $this->xml(200, Replicator::toXml($cfg, $this->store));
            return;
        }
        if ($m === 'DELETE') {
            $this->store->setBucketSetting($bucket, 'replication', null);
            $this->send(204);
            return;
        }
        if ($b['versioning'] !== 'Enabled') {
            throw new S3Error('InvalidRequest', 'Versioning must be enabled on the bucket to use replication.');
        }
        $cfg = Replicator::parse(Xml::parse(BodyReader::readAll($this->r, $this->auth)), $this->store);
        $this->store->setBucketSetting($bucket, 'replication', (string) json_encode($cfg));
        $this->send(200);
    }

    private function bucketTagging(string $m, string $bucket, array $b): void
    {
        if ($m === 'GET') {
            $tags = Tags::decode($b['tags'] ?? null);
            if (!$tags) {
                throw new S3Error('NoSuchTagSet', 'The TagSet does not exist');
            }
            $this->xml(200, Tags::toXml($tags));
            return;
        }
        if ($m === 'DELETE') {
            $this->store->setBucketSetting($bucket, 'tags', null);
            $this->send(204);
            return;
        }
        if ($m !== 'PUT') {
            throw new S3Error('MethodNotAllowed', 'The specified method is not allowed against this resource.');
        }
        $tags = Tags::fromXml(BodyReader::readAll($this->r, $this->auth), 50);
        $this->store->setBucketSetting($bucket, 'tags', Tags::encode($tags));
        $this->send(204);
    }

    private function notificationConfig(string $m, string $bucket, array $b): void
    {
        if ($m === 'GET') {
            $this->xml(200, Notifier::toXml(json_decode((string) ($b['notification'] ?? ''), true) ?: []));
            return;
        }
        if ($m !== 'PUT') {
            throw new S3Error('MethodNotAllowed', 'The specified method is not allowed against this resource.');
        }
        $cfg = Notifier::parse(Xml::parse(BodyReader::readAll($this->r, $this->auth)), $this->store);
        $this->store->setBucketSetting($bucket, 'notification', $cfg['rules'] ? (string) json_encode($cfg) : null);
        $this->send(200);
    }

    private function objectOp(string $m, string $bucket, string $key): void
    {
        $r = $this->r;
        $vid = $r->q('versionId');
        if ($vid === '') {
            $vid = null;
        }
        if (($m === 'GET' || $m === 'HEAD') && !$r->has('acl') && !$r->has('uploadId') && !$r->has('tagging')
            && !$r->has('retention') && !$r->has('legal-hold')) {
            $this->getObject($bucket, $key, $m === 'HEAD', $vid);
            return;
        }
        $this->requireAuth();
        $this->allow($bucket, 'read');
        $b = $this->store->requireBucket($bucket);

        if ($r->has('retention') || $r->has('legal-hold')) {
            if ($m !== 'GET') {
                $this->allow($bucket, 'write');
            }
            $r->has('retention') ? $this->retention($m, $b, $key, $vid) : $this->legalHold($m, $b, $key, $vid);
            return;
        }
        if ($m === 'PUT' && $r->has('partNumber') && $r->has('uploadId')) {
            $this->allow($bucket, 'write');
            $r->header('x-amz-copy-source') !== null ? $this->uploadPartCopy($bucket, $key) : $this->uploadPart($bucket, $key);
            return;
        }
        if ($m === 'PUT' && $r->has('acl')) {
            $this->allow($bucket, 'write');
            $this->putObjectAcl($bucket, $key, $vid);
            return;
        }
        if ($m === 'PUT' && $r->has('tagging')) {
            $this->allow($bucket, 'write');
            $tags = Tags::fromXml(BodyReader::readAll($r, $this->auth));
            // The tags being set come in the body: check s3:RequestObjectTag conditions on them.
            $this->checkPolicy($this->apiName, $bucket, $key, $tags, $vid);
            $o = $this->requireVersion($bucket, $key, $vid);
            $this->store->setTags($bucket, $key, $o['version_id'], $tags);
            $this->send(200, $b['versioning'] !== '' ? ['x-amz-version-id' => $o['version_id']] : []);
            return;
        }
        if ($m === 'PUT' && $this->hasSubresource()) {
            throw new S3Error('NotImplemented', 'This object operation is not supported by this server.');
        }
        if ($m === 'PUT') {
            $this->allow($bucket, 'write');
            $r->header('x-amz-copy-source') !== null ? $this->copyObject($b, $key) : $this->putObject($b, $key);
            return;
        }
        if ($m === 'GET' && $r->has('acl')) {
            $o = $this->requireVersion($bucket, $key, $vid);
            $this->xml(200, $this->aclDoc($o['acl'] === 'public-read'));
            return;
        }
        if ($m === 'GET' && $r->has('tagging')) {
            $o = $this->requireVersion($bucket, $key, $vid);
            if ($b['versioning'] !== '') {
                header('x-amz-version-id: ' . $o['version_id']);
            }
            $this->xml(200, Tags::toXml(Tags::decode($o['tags'] ?? null)));
            return;
        }
        if ($m === 'GET' && $r->has('uploadId')) {
            $this->listParts($bucket, $key);
            return;
        }
        if ($m === 'POST' && $r->has('uploads')) {
            $this->allow($bucket, 'write');
            $this->createUpload($b, $key);
            return;
        }
        if ($m === 'POST' && $r->has('uploadId')) {
            $this->allow($bucket, 'write');
            $this->completeUpload($b, $key);
            return;
        }
        if ($m === 'DELETE' && $r->has('uploadId')) {
            $this->allow($bucket, 'write');
            $this->store->upload((string) $r->q('uploadId'), $bucket, $key);
            $this->store->abortUpload((string) $r->q('uploadId'));
            $this->send(204);
            return;
        }
        if ($m === 'DELETE' && $r->has('tagging')) {
            $this->allow($bucket, 'write');
            $o = $this->requireVersion($bucket, $key, $vid);
            $this->store->setTags($bucket, $key, $o['version_id'], null);
            $this->send(204, $b['versioning'] !== '' ? ['x-amz-version-id' => $o['version_id']] : []);
            return;
        }
        if ($m === 'DELETE') {
            $this->allow($bucket, 'write');
            $this->send(204, $this->deleteOne($b, $key, $vid));
            return;
        }
        throw new S3Error('NotImplemented', 'This object operation is not supported by this server.');
    }

    /** Deletes a key or one version of it. @return array response headers */
    private function deleteOne(array $b, string $key, ?string $vid): array
    {
        if ($vid !== null) {
            if ($b['versioning'] === '' && $vid !== 'null') {
                throw new S3Error('InvalidArgument', 'Invalid version id specified');
            }
            if ($b['versioning'] === '' && $vid === 'null') {
                $this->store->delete($b['name'], $key);
                return [];
            }
            $res = $this->store->deleteVersion($b['name'], $key, $vid, $this->bypassGovernance());
            $h = ['x-amz-version-id' => $vid];
            if ($res && $res['marker']) {
                $h['x-amz-delete-marker'] = 'true';
            }
            return $h;
        }
        $res = $this->store->delete($b['name'], $key, $this->isReplicaWrite());
        if ($res['marker']) {
            return ['x-amz-delete-marker' => 'true', 'x-amz-version-id' => (string) $res['version_id']];
        }
        return [];
    }

    /** x-amz-bypass-governance-retention is honoured for administrator keys only. */
    private function bypassGovernance(): bool
    {
        return $this->auth !== null && $this->auth->isAdmin()
            && strtolower((string) $this->r->header('x-amz-bypass-governance-retention')) === 'true';
    }

    /** A write from another store's replication worker: store it, but do not replicate it again. */
    private function isReplicaWrite(): bool
    {
        // Only keys marked as replication peers (key:peer) may skip re-replication;
        // otherwise any writer could keep changes away from the disaster-recovery copy.
        return $this->auth !== null && (int) ($this->auth->key['replication_peer'] ?? 0) === 1
            && $this->r->header('x-s3s-replica') === '1';
    }

    /** The version a request names, or the live object. Delete markers are not objects. */
    private function requireVersion(string $bucket, string $key, ?string $vid): array
    {
        if ($vid === null) {
            return $this->requireObject($bucket, $key);
        }
        $o = $this->store->version($bucket, $key, $vid);
        if (!$o) {
            throw new S3Error('NoSuchVersion', 'The specified version does not exist.');
        }
        if ((int) $o['is_delete_marker'] === 1) {
            $e = new S3Error('MethodNotAllowed', 'The specified method is not allowed against a delete marker.');
            $e->headers = ['x-amz-delete-marker' => 'true', 'x-amz-version-id' => $vid];
            throw $e;
        }
        return $o;
    }

    private function retention(string $m, array $b, string $key, ?string $vid): void
    {
        if ((int) $b['lock_enabled'] !== 1) {
            throw new S3Error('InvalidRequest', 'Bucket is missing Object Lock Configuration');
        }
        $o = $this->requireVersion($b['name'], $key, $vid);
        if ($m === 'GET') {
            if ($o['lock_mode'] === '') {
                throw new S3Error('NoSuchObjectLockConfiguration', 'The specified object does not have a ObjectLock configuration');
            }
            $this->xml(200, Xml::doc('Retention', Xml::el('Mode', $o['lock_mode'])
                . Xml::el('RetainUntilDate', Xml::isoTime($o['lock_until']))));
            return;
        }
        if ($m !== 'PUT') {
            throw new S3Error('MethodNotAllowed', 'The specified method is not allowed against this resource.');
        }
        $root = Xml::parse(BodyReader::readAll($this->r, $this->auth));
        $mode = trim((string) Xml::text($root, 'Mode'));
        $until = trim((string) Xml::text($root, 'RetainUntilDate'));
        if ($mode === '' && $until === '') {
            $newMode = '';
            $newUntil = 0;
        } else {
            if (!in_array($mode, Store::LOCK_MODES, true) || ($t = strtotime($until)) === false) {
                throw new S3Error('MalformedXML', 'Retention needs a Mode (GOVERNANCE or COMPLIANCE) and a RetainUntilDate.');
            }
            if ($t <= time()) {
                throw new S3Error('InvalidArgument', 'The retain until date must be in the future!');
            }
            [$newMode, $newUntil] = [$mode, $t];
        }
        $this->store->changeRetention($b['name'], $key, $o['version_id'], $newMode, $newUntil, $this->bypassGovernance());
        $this->send(200);
    }

    private function legalHold(string $m, array $b, string $key, ?string $vid): void
    {
        if ((int) $b['lock_enabled'] !== 1) {
            throw new S3Error('InvalidRequest', 'Bucket is missing Object Lock Configuration');
        }
        $o = $this->requireVersion($b['name'], $key, $vid);
        if ($m === 'GET') {
            $this->xml(200, Xml::doc('LegalHold', Xml::el('Status', (int) $o['legal_hold'] === 1 ? 'ON' : 'OFF')));
            return;
        }
        if ($m !== 'PUT') {
            throw new S3Error('MethodNotAllowed', 'The specified method is not allowed against this resource.');
        }
        $status = trim((string) Xml::text(Xml::parse(BodyReader::readAll($this->r, $this->auth)), 'Status'));
        if (!in_array($status, ['ON', 'OFF'], true)) {
            throw new S3Error('MalformedXML', 'Legal hold Status must be ON or OFF.');
        }
        $this->store->setLegalHold($b['name'], $key, $o['version_id'], $status === 'ON', $this->auth->isAdmin());
        $this->send(200);
    }

    private function hasSubresource(array $ignore = []): bool
    {
        foreach (array_keys($this->r->query) as $k) {
            if (str_starts_with($k, 'X-Amz-') || $k === 'x-id' || in_array($k, $ignore, true)) {
                continue;
            }
            return true;
        }
        return false;
    }

    // ------------------------------------------------------ SSE-C and policies

    /**
     * A customer-provided key (SSE-C) from the request headers with $prefix. With a
     * stored $row, checks that the key is the one the row was written with.
     * @return array{0:?string,1:string} raw 32-byte key (or null), its base64 MD5
     */
    private function customerKey(string $prefix = 'x-amz-server-side-encryption-customer-', ?array $row = null): array
    {
        $r = $this->r;
        $algo = $r->header($prefix . 'algorithm');
        $b64 = $r->header($prefix . 'key');
        $md5 = $r->header($prefix . 'key-md5');
        $stored = (string) ($row['ssec_md5'] ?? '');
        if ($algo === null && $b64 === null && $md5 === null) {
            if ($stored !== '') {
                throw new S3Error('InvalidRequest', 'The object was stored using a form of Server Side Encryption. The correct parameters must be provided to retrieve the object.');
            }
            return [null, ''];
        }
        if ($algo !== 'AES256') {
            throw new S3Error('InvalidEncryptionAlgorithmError', 'The encryption request you specified is not valid. The valid value is AES256.');
        }
        $key = base64_decode((string) $b64, true);
        if ($key === false || strlen($key) !== 32) {
            throw new S3Error('InvalidArgument', 'The secret key was invalid for the specified algorithm.');
        }
        $actual = base64_encode(md5($key, true));
        if ($md5 === null || !hash_equals($actual, $md5)) {
            throw new S3Error('InvalidArgument', 'The calculated MD5 hash of the key did not match the hash that was provided.');
        }
        if ($r->scheme !== 'https' && empty($this->config['ssec_allow_http'])) {
            // Behind a proxy that ends TLS, the request reaches PHP as http: list the proxy in
            // 'trusted_proxies' (or set 'trust_forwarded_proto') so X-Forwarded-Proto counts.
            throw new S3Error('InvalidRequest', 'Requests specifying Server Side Encryption with Customer provided keys must be made over a secure connection.'
                . ' (If HTTPS ends at a reverse proxy in front of this server, list it in trusted_proxies in config.php.)');
        }
        if ($row !== null) {
            if ($stored === '') {
                throw new S3Error('InvalidRequest', 'The encryption parameters are not applicable to this object.');
            }
            if (!hash_equals($stored, $actual)) {
                throw new S3Error('AccessDenied', 'Access Denied');
            }
        }
        return [$key, $actual];
    }

    /** The IAM action name of a request, for key policies and the audit log. */
    private function actionFor(string $m, ?string $bucket, ?string $key): string
    {
        $r = $this->r;
        if ($bucket === null) {
            return 's3:ListAllMyBuckets';
        }
        $verb = ['GET' => 'Get', 'HEAD' => 'Get', 'PUT' => 'Put', 'DELETE' => 'Put', 'POST' => 'Put'][$m] ?? 'Get';
        if ($key === null) {
            $subs = [
                'versioning' => 'BucketVersioning', 'object-lock' => 'BucketObjectLockConfiguration',
                'lifecycle' => 'LifecycleConfiguration', 'encryption' => 'EncryptionConfiguration',
                'replication' => 'ReplicationConfiguration', 'tagging' => 'BucketTagging',
                'notification' => 'BucketNotification', 'acl' => 'BucketAcl', 'cors' => 'BucketCORS',
                'website' => 'BucketWebsite', 'logging' => 'BucketLogging', 'requestPayment' => 'BucketRequestPayment',
            ];
            if ($r->has('policy')) {
                return 's3:' . ($m === 'DELETE' ? 'Delete' : $verb) . 'BucketPolicy';
            }
            foreach ($subs as $q => $name) {
                if ($r->has($q)) {
                    return 's3:' . $verb . $name;
                }
            }
            return match (true) {
                $r->has('location') => 's3:GetBucketLocation',
                $r->has('versions') => 's3:ListBucketVersions',
                $r->has('uploads') => 's3:ListBucketMultipartUploads',
                $m === 'POST' && $r->has('delete') => 's3:DeleteObject',
                $m === 'PUT' => 's3:CreateBucket',
                $m === 'DELETE' => 's3:DeleteBucket',
                default => 's3:ListBucket',
            };
        }
        $v = $r->has('versionId') ? 'Version' : '';
        return match (true) {
            $r->has('tagging') => 's3:' . ($m === 'DELETE' ? 'Delete' : $verb) . 'Object' . $v . 'Tagging',
            $r->has('acl') => 's3:' . $verb . 'Object' . $v . 'Acl',
            $r->has('retention') => 's3:' . $verb . 'ObjectRetention',
            $r->has('legal-hold') => 's3:' . $verb . 'ObjectLegalHold',
            $m === 'GET' && $r->has('uploadId') => 's3:ListMultipartUploadParts',
            $m === 'DELETE' && $r->has('uploadId') => 's3:AbortMultipartUpload',
            $m === 'GET' || $m === 'HEAD' => 's3:GetObject' . $v,
            $m === 'DELETE' => 's3:DeleteObject' . $v,
            default => 's3:PutObject',
        };
    }

    /**
     * Enforces the signing key's IAM policy, if it has one.
     * @param array<string,string>|null $requestTags tags the request sets (default: the x-amz-tagging header)
     * @param string|null $versionId the version whose tags s3:ExistingObjectTag means (default: the current one)
     */
    private function checkPolicy(string $action, ?string $bucket, ?string $key, ?array $requestTags = null, ?string $versionId = null): void
    {
        $policy = (string) ($this->auth?->key['policy'] ?? '');
        if ($this->auth === null || trim($policy) === '') {
            return;
        }
        $r = $this->r;
        $resource = 'arn:aws:s3:::' . ($bucket ?? '*') . ($key !== null ? '/' . $key : '');
        $ctx = [
            'aws:sourceip' => $r->clientIp, 'aws:securetransport' => $r->scheme === 'https' ? 'true' : 'false',
            'aws:username' => $this->auth->accessKey(), 'aws:userid' => $this->auth->accessKey(),
        ];
        foreach (['prefix', 'delimiter', 'max-keys'] as $q) {
            if ($r->q($q) !== null) {
                $ctx['s3:' . $q] = (string) $r->q($q);
            }
        }
        if ($action === 's3:ListBucket' && !isset($ctx['s3:prefix'])) {
            $ctx['s3:prefix'] = '';
        }
        foreach ($requestTags ?? Tags::fromHeader($r->header('x-amz-tagging')) as $k => $v) {
            $ctx['s3:requestobjecttag/' . strtolower((string) $k)] = $v;
        }
        if ($key !== null && $bucket !== null && stripos($policy, 'ExistingObjectTag') !== false) {
            $o = $versionId !== null ? $this->store->version($bucket, $key, $versionId) : $this->store->object($bucket, $key);
            foreach (Tags::decode($o['tags'] ?? null) as $k => $v) {
                $ctx['s3:existingobjecttag/' . strtolower((string) $k)] = $v;
            }
        }
        if (!Policy::allows($policy, $action, $resource, $ctx)) {
            throw new S3Error('AccessDenied', 'Access Denied');
        }
    }

    // -------------------------------------------------------- permissions

    private function requireAuth(): void
    {
        if ($this->auth === null) {
            throw new S3Error('AccessDenied', 'Access Denied');
        }
    }

    private function allow(string $bucket, string $level): void
    {
        $a = $this->auth;
        if ($a === null || !$a->canSeeBucket($bucket) || ($level === 'write' && $a->readonly())) {
            throw new S3Error('AccessDenied', 'Access Denied');
        }
    }

    private function requireBucketAdmin(): void
    {
        $a = $this->auth;
        if ($a === null || (!$a->isAdmin() && (!$a->allBuckets() || $a->readonly()))) {
            throw new S3Error('AccessDenied', 'Access Denied');
        }
    }

    private function requireObject(string $bucket, string $key): array
    {
        $o = $this->store->object($bucket, $key);
        if (!$o) {
            throw new S3Error('NoSuchKey', 'The specified key does not exist.');
        }
        return $o;
    }

    // ------------------------------------------------------------ service

    private function owner(): string
    {
        return '<Owner><ID>s3store</ID><DisplayName>s3store</DisplayName></Owner>';
    }

    private function listBuckets(): void
    {
        $this->requireAuth();
        $items = '';
        foreach ($this->store->buckets() as $b) {
            if ($this->auth->canSeeBucket($b['name'])) {
                $items .= '<Bucket>' . Xml::el('Name', $b['name']) . Xml::el('CreationDate', Xml::isoTime($b['created_at'])) . '</Bucket>';
            }
        }
        $this->xml(200, Xml::doc('ListAllMyBucketsResult', $this->owner() . '<Buckets>' . $items . '</Buckets>'));
    }

    // ------------------------------------------------------------ listing

    private function encodeName(string $s, bool $url): string
    {
        return $url ? str_replace('%2F', '/', rawurlencode($s)) : $s;
    }

    private function contentsXml(array $row, bool $owner, bool $url): string
    {
        return '<Contents>'
            . Xml::el('Key', $this->encodeName($row['object_key'], $url))
            . Xml::el('LastModified', Xml::isoTime($row['modified_at']))
            . Xml::el('ETag', '"' . $row['etag'] . '"')
            . Xml::el('Size', $row['size'])
            . ($owner ? $this->owner() : '')
            . '<StorageClass>STANDARD</StorageClass></Contents>';
    }

    private function maxKeys(string $param): int
    {
        $v = $this->r->q($param);
        if ($v === null) {
            return 1000;
        }
        if (!preg_match('/^\d+$/', $v)) {
            throw new S3Error('InvalidArgument', "Provided $param not an integer or within integer range");
        }
        return min(1000, (int) $v);
    }

    private function listObjectsV1(string $bucket): void
    {
        $r = $this->r;
        $prefix = (string) $r->q('prefix', '');
        $delim = (string) $r->q('delimiter', '');
        $marker = (string) $r->q('marker', '');
        $max = $this->maxKeys('max-keys');
        $url = $r->q('encoding-type') === 'url';
        $res = $this->store->list($bucket, $prefix, $delim, $marker, $max);
        $body = Xml::el('Name', $bucket) . Xml::el('Prefix', $this->encodeName($prefix, $url))
            . Xml::el('Marker', $this->encodeName($marker, $url)) . Xml::el('MaxKeys', $max)
            . ($delim !== '' ? Xml::el('Delimiter', $this->encodeName($delim, $url)) : '')
            . Xml::el('IsTruncated', $res['truncated'] ? 'true' : 'false');
        if ($res['truncated'] && $res['items']) {
            $body .= Xml::el('NextMarker', $this->encodeName(end($res['items'])['key'], $url));
        }
        if ($url) {
            $body .= '<EncodingType>url</EncodingType>';
        }
        foreach ($res['items'] as $it) {
            $body .= $it['type'] === 'object'
                ? $this->contentsXml($it['row'], true, $url)
                : '<CommonPrefixes>' . Xml::el('Prefix', $this->encodeName($it['key'], $url)) . '</CommonPrefixes>';
        }
        $this->xml(200, Xml::doc('ListBucketResult', $body));
    }

    private function listObjectsV2(string $bucket): void
    {
        $r = $this->r;
        $prefix = (string) $r->q('prefix', '');
        $delim = (string) $r->q('delimiter', '');
        $startAfter = (string) $r->q('start-after', '');
        $token = $r->q('continuation-token');
        $max = $this->maxKeys('max-keys');
        $url = $r->q('encoding-type') === 'url';
        $after = $startAfter;
        if ($token !== null && $token !== '') {
            $decoded = base64_decode(strtr($token, '-_', '+/'), true);
            if ($decoded === false || !str_starts_with($decoded, 'v1:')) {
                throw new S3Error('InvalidArgument', 'The continuation token provided is incorrect');
            }
            $after = substr($decoded, 3);
        }
        $res = $this->store->list($bucket, $prefix, $delim, $after, $max);
        $body = Xml::el('Name', $bucket) . Xml::el('Prefix', $this->encodeName($prefix, $url))
            . Xml::el('KeyCount', count($res['items'])) . Xml::el('MaxKeys', $max)
            . ($delim !== '' ? Xml::el('Delimiter', $this->encodeName($delim, $url)) : '')
            . Xml::el('IsTruncated', $res['truncated'] ? 'true' : 'false');
        if ($token !== null) {
            $body .= Xml::el('ContinuationToken', $token);
        }
        if ($res['truncated'] && $res['items']) {
            $next = rtrim(strtr(base64_encode('v1:' . end($res['items'])['key']), '+/', '-_'), '=');
            $body .= Xml::el('NextContinuationToken', $next);
        }
        if ($startAfter !== '') {
            $body .= Xml::el('StartAfter', $this->encodeName($startAfter, $url));
        }
        if ($url) {
            $body .= '<EncodingType>url</EncodingType>';
        }
        $owner = $r->q('fetch-owner') === 'true';
        foreach ($res['items'] as $it) {
            $body .= $it['type'] === 'object'
                ? $this->contentsXml($it['row'], $owner, $url)
                : '<CommonPrefixes>' . Xml::el('Prefix', $this->encodeName($it['key'], $url)) . '</CommonPrefixes>';
        }
        $this->xml(200, Xml::doc('ListBucketResult', $body));
    }

    private function listVersions(string $bucket): void
    {
        $r = $this->r;
        $prefix = (string) $r->q('prefix', '');
        $delim = (string) $r->q('delimiter', '');
        $marker = (string) $r->q('key-marker', '');
        $vmarker = $marker === '' ? '' : (string) $r->q('version-id-marker', '');
        $max = $this->maxKeys('max-keys');
        $url = $r->q('encoding-type') === 'url';
        $res = $this->store->listVersions($bucket, $prefix, $delim, $marker, $vmarker, $max);
        $body = Xml::el('Name', $bucket) . Xml::el('Prefix', $this->encodeName($prefix, $url))
            . Xml::el('KeyMarker', $this->encodeName($marker, $url)) . Xml::el('VersionIdMarker', $vmarker)
            . Xml::el('MaxKeys', $max)
            . ($delim !== '' ? Xml::el('Delimiter', $this->encodeName($delim, $url)) : '')
            . Xml::el('IsTruncated', $res['truncated'] ? 'true' : 'false');
        if ($res['truncated'] && $res['items']) {
            $last = end($res['items']);
            $body .= Xml::el('NextKeyMarker', $this->encodeName($last['key'], $url));
            if ($last['type'] === 'version') {
                $body .= Xml::el('NextVersionIdMarker', $last['row']['version_id']);
            }
        }
        if ($url) {
            $body .= '<EncodingType>url</EncodingType>';
        }
        foreach ($res['items'] as $it) {
            if ($it['type'] === 'prefix') {
                $body .= '<CommonPrefixes>' . Xml::el('Prefix', $this->encodeName($it['key'], $url)) . '</CommonPrefixes>';
                continue;
            }
            $row = $it['row'];
            $common = Xml::el('Key', $this->encodeName($row['object_key'], $url))
                . Xml::el('VersionId', $row['version_id'])
                . Xml::el('IsLatest', (int) $row['is_latest'] === 1 ? 'true' : 'false')
                . Xml::el('LastModified', Xml::isoTime($row['modified_at']));
            if ((int) $row['is_delete_marker'] === 1) {
                $body .= '<DeleteMarker>' . $common . $this->owner() . '</DeleteMarker>';
            } else {
                $body .= '<Version>' . $common . Xml::el('ETag', '"' . $row['etag'] . '"') . Xml::el('Size', $row['size'])
                    . $this->owner() . '<StorageClass>STANDARD</StorageClass></Version>';
            }
        }
        $this->xml(200, Xml::doc('ListVersionsResult', $body));
    }

    // ------------------------------------------------------------- objects

    /** Headers and user metadata taken from a PUT, POST ?uploads or CopyObject REPLACE. */
    private function requestMeta(): array
    {
        $headers = [];
        foreach (self::STORED_HEADERS as $h) {
            $v = $this->r->header($h);
            if ($v === null || $v === '') {
                continue;
            }
            if ($h === 'content-encoding') {
                $v = implode(',', array_filter(array_map('trim', explode(',', $v)), static fn ($t) => strtolower($t) !== 'aws-chunked'));
                if ($v === '') {
                    continue;
                }
            }
            $headers[$h] = $v;
        }
        $meta = [];
        foreach ($this->r->headers as $k => $v) {
            if (str_starts_with($k, 'x-amz-meta-')) {
                $meta[$k] = $v;
            }
        }
        $ct = $this->r->header('content-type');
        return [$ct !== null && $ct !== '' ? $ct : 'application/octet-stream', $headers, $meta];
    }

    private function requestAcl(): string
    {
        $acl = $this->r->header('x-amz-acl');
        if ($acl !== null && in_array($acl, ['public-read', 'public-read-write'], true)) {
            return 'public-read';
        }
        $grant = $this->r->header('x-amz-grant-read');
        if ($grant !== null && str_contains($grant, self::ALL_USERS)) {
            return 'public-read';
        }
        return 'private';
    }

    /**
     * Whether a new object or upload is encrypted: the request header, else the
     * bucket default. KMS is refused, never ignored. SSE-C (customerKey) takes precedence.
     */
    private function wantEncrypt(array $b): bool
    {
        $r = $this->r;
        $h = $r->header('x-amz-server-side-encryption');
        if ($h !== null && $h !== '') {
            if ($h !== 'AES256') {
                throw new S3Error($h === 'aws:kms' || $h === 'aws:kms:dsse' ? 'NotImplemented' : 'InvalidArgument',
                    'Only x-amz-server-side-encryption: AES256 is supported.');
            }
            return true;
        }
        return $b['encryption'] === 'AES256';
    }

    /**
     * Retention and legal hold for a new version: from the request headers, or the
     * bucket's default retention.
     * @return array{lock_mode:string, lock_until:int, legal_hold:int}
     */
    private function lockFields(array $b, string $key): array
    {
        $r = $this->r;
        $mode = $r->header('x-amz-object-lock-mode');
        $until = $r->header('x-amz-object-lock-retain-until-date');
        $hold = $r->header('x-amz-object-lock-legal-hold');
        // As on AWS, setting a lock while writing also needs the lock permissions.
        if ($mode !== null || $until !== null) {
            $this->checkPolicy('s3:PutObjectRetention', $b['name'], $key);
        }
        if ($hold !== null) {
            $this->checkPolicy('s3:PutObjectLegalHold', $b['name'], $key);
        }
        $out = ['lock_mode' => '', 'lock_until' => 0, 'legal_hold' => 0];
        if ($mode === null && $until === null && $hold === null) {
            if ((int) $b['lock_enabled'] === 1) {
                $cfg = json_decode((string) $b['lock_config'], true);
                if (is_array($cfg) && isset($cfg['mode'])) {
                    $days = isset($cfg['years']) ? (int) $cfg['years'] * 365 : (int) $cfg['days'];
                    $out['lock_mode'] = $cfg['mode'];
                    $out['lock_until'] = time() + $days * 86400;
                }
            }
            return $out;
        }
        if ((int) $b['lock_enabled'] !== 1) {
            throw new S3Error('InvalidRequest', 'Bucket is missing Object Lock Configuration');
        }
        if (($mode === null) !== ($until === null)) {
            throw new S3Error('InvalidArgument', 'x-amz-object-lock-mode and x-amz-object-lock-retain-until-date must both be supplied');
        }
        if ($mode !== null) {
            $t = strtotime((string) $until);
            if (!in_array($mode, Store::LOCK_MODES, true) || $t === false) {
                throw new S3Error('InvalidArgument', 'Unknown object lock mode or bad retain until date');
            }
            if ($t <= time()) {
                throw new S3Error('InvalidArgument', 'The retain until date must be in the future!');
            }
            $this->store->checkRetention($t);
            $out['lock_mode'] = $mode;
            $out['lock_until'] = $t;
        }
        if ($hold !== null) {
            if (!in_array($hold, ['ON', 'OFF'], true)) {
                throw new S3Error('InvalidArgument', 'Legal hold status must be ON or OFF');
            }
            $out['legal_hold'] = $hold === 'ON' ? 1 : 0;
        }
        return $out;
    }

    /** Response headers describing a stored version. */
    private function versionHeaders(array $b, array $o): array
    {
        $h = [];
        if ($b['versioning'] !== '') {
            $h['x-amz-version-id'] = $o['version_id'];
        }
        if (($o['sse'] ?? '') !== '') {
            $h['x-amz-server-side-encryption'] = $o['sse'];
        }
        if (($o['ssec_md5'] ?? '') !== '') {
            $h['x-amz-server-side-encryption-customer-algorithm'] = 'AES256';
            $h['x-amz-server-side-encryption-customer-key-MD5'] = $o['ssec_md5'];
        }
        if (($n = count(Tags::decode($o['tags'] ?? null))) > 0) {
            $h['x-amz-tagging-count'] = (string) $n;
        }
        if (($o['lock_mode'] ?? '') !== '') {
            $h['x-amz-object-lock-mode'] = $o['lock_mode'];
            $h['x-amz-object-lock-retain-until-date'] = Xml::isoTime($o['lock_until']);
        }
        if ((int) $b['lock_enabled'] === 1) {
            $h['x-amz-object-lock-legal-hold'] = (int) ($o['legal_hold'] ?? 0) === 1 ? 'ON' : 'OFF';
        }
        if (($o['repl_status'] ?? '') !== '') {
            $h['x-amz-replication-status'] = $o['repl_status'] === 'COMPLETED' ? 'COMPLETED' : $o['repl_status'];
        }
        return $h;
    }

    /**
     * Streams the request body into a new blob, encrypting it when asked.
     * @return array{0:string, 1:array, 2:string} blob id, body info, wrapped data key
     */
    private function receiveBlob(bool $encrypt, #[\SensitiveParameter] ?string $customerKey = null): array
    {
        @set_time_limit(0);
        [$key, $wrapped] = $this->store->newBlobKey($encrypt, $customerKey);
        [$tmp, $fh, $hash] = $this->store->tempFile($key);
        try {
            $res = BodyReader::receive($this->r, $this->auth, $fh, (int) $this->config['max_object_size']);
            fclose($fh);
            $fh = null;
            $res['content_hash'] = $hash->value;
            return [$this->store->commitBlob($tmp), $res, $wrapped];
        } catch (\Throwable $e) {
            if ($fh) {
                fclose($fh);
            }
            @unlink($tmp);
            throw $e;
        }
    }

    private function putObject(array $b, string $key): void
    {
        $bucket = $b['name'];
        if ($this->r->header('if-none-match') === '*' && $this->store->object($bucket, $key)) {
            throw new S3Error('PreconditionFailed', 'At least one of the pre-conditions you specified did not hold');
        }
        [$ck, $ckMd5] = $this->customerKey();
        $encrypt = $ck === null && $this->wantEncrypt($b);
        $lock = $this->lockFields($b, $key);
        $tags = Tags::fromHeader($this->r->header('x-amz-tagging'));
        [$ct, $headers, $meta] = $this->requestMeta();
        [$blob, $res, $wrapped] = $this->receiveBlob($encrypt, $ck);
        $row = [
            'bucket' => $bucket, 'object_key' => $key, 'blob_id' => $blob, 'size' => $res['size'],
            'etag' => $res['md5'], 'content_type' => $ct, 'headers' => $headers, 'meta' => $meta,
            'acl' => $this->requestAcl(), 'sse' => $encrypt ? 'AES256' : '', 'data_key' => $wrapped,
            'content_hash' => $res['content_hash'], 'replica' => $this->isReplicaWrite(),
            'tags' => $tags, 'ssec_md5' => $ckMd5,
        ] + $lock;
        $row['version_id'] = $this->store->putObject($row);
        $out = ['ETag' => '"' . $res['md5'] . '"'] + $this->versionHeaders($b, $row);
        unset($out['x-amz-replication-status'], $out['x-amz-tagging-count']);
        foreach ($res['checksums'] as $name => $v) {
            $out['x-amz-checksum-' . $name] = $v;
        }
        $this->send(200, $out);
    }

    /**
     * The object named by x-amz-copy-source (optionally ?versionId=...).
     * @return array{0:string,1:string,2:array} source bucket, key and version row
     */
    private function copySource(): array
    {
        $src = (string) $this->r->header('x-amz-copy-source');
        $q = strpos($src, '?');
        $vid = null;
        if ($q !== false) {
            parse_str(substr($src, $q + 1), $qs);
            $vid = isset($qs['versionId']) && is_string($qs['versionId']) && $qs['versionId'] !== '' ? $qs['versionId'] : null;
            $src = substr($src, 0, $q);
        }
        $src = ltrim(rawurldecode($src), '/');
        $slash = strpos($src, '/');
        if ($slash === false || $slash === strlen($src) - 1) {
            throw new S3Error('InvalidArgument', 'Copy Source must mention the source bucket and key: sourcebucket/sourcekey');
        }
        $bucket = substr($src, 0, $slash);
        $key = substr($src, $slash + 1);
        $this->allow($bucket, 'read');
        $this->checkPolicy($vid !== null ? 's3:GetObjectVersion' : 's3:GetObject', $bucket, $key, null, $vid);
        $this->store->requireBucket($bucket);
        return [$bucket, $key, $this->requireVersion($bucket, $key, $vid)];
    }

    private function checkCopyConditions(array $o): void
    {
        $r = $this->r;
        $etag = $o['etag'];
        $fail = fn () => new S3Error('PreconditionFailed', 'At least one of the pre-conditions you specified did not hold');
        if (($v = $r->header('x-amz-copy-source-if-match')) !== null && !$this->etagMatches($v, $etag)) {
            throw $fail();
        }
        if (($v = $r->header('x-amz-copy-source-if-none-match')) !== null && $this->etagMatches($v, $etag)) {
            throw $fail();
        }
        if (($v = $r->header('x-amz-copy-source-if-unmodified-since')) !== null && ($t = strtotime($v)) !== false && $o['modified_at'] > $t) {
            throw $fail();
        }
        if (($v = $r->header('x-amz-copy-source-if-modified-since')) !== null && ($t = strtotime($v)) !== false && $o['modified_at'] <= $t) {
            throw $fail();
        }
    }

    private function copyObject(array $b, string $key): void
    {
        $bucket = $b['name'];
        [, , $src] = $this->copySource();
        $this->checkCopyConditions($src);
        $replace = strtoupper((string) $this->r->header('x-amz-metadata-directive')) === 'REPLACE';
        if ($replace) {
            [$ct, $headers, $meta] = $this->requestMeta();
        } else {
            $ct = $src['content_type'];
            $headers = json_decode($src['headers'], true) ?: [];
            $meta = json_decode($src['meta'], true) ?: [];
        }
        [$srcKey] = $this->customerKey('x-amz-copy-source-server-side-encryption-customer-', $src);
        [$ck, $ckMd5] = $this->customerKey();
        $encrypt = $ck === null && $this->wantEncrypt($b);
        $lock = $this->lockFields($b, $key);
        $tags = strtoupper((string) $this->r->header('x-amz-tagging-directive')) === 'REPLACE'
            ? Tags::fromHeader($this->r->header('x-amz-tagging')) : Tags::decode($src['tags'] ?? null);
        @set_time_limit(0);
        // Decrypt the source (if needed) and write a fresh blob with its own key.
        $w = $this->store->writeBlob($this->store->blobChunks($src, 0, null, $srcKey), $encrypt, $ck);
        if ($w['size'] !== (int) $src['size']) {
            $this->store->deleteBlob($w['blob_id']);
            throw new \RuntimeException('Copy failed: source is shorter than recorded');
        }
        $now = time();
        $row = [
            'bucket' => $bucket, 'object_key' => $key, 'blob_id' => $w['blob_id'], 'content_hash' => $w['content_hash'], 'size' => $w['size'],
            'etag' => $src['etag'], 'content_type' => $ct, 'headers' => $headers, 'meta' => $meta,
            'acl' => $this->requestAcl(), 'modified_at' => $now, 'sse' => $encrypt ? 'AES256' : '', 'data_key' => $w['data_key'],
            'replica' => $this->isReplicaWrite(), 'tags' => $tags, 'ssec_md5' => $ckMd5, 'event' => 'Copy',
        ] + $lock;
        $row['version_id'] = $this->store->putObject($row);
        $h = $this->versionHeaders($b, $row);
        unset($h['x-amz-replication-status'], $h['x-amz-tagging-count']);
        if (($srcB = $this->store->bucket($src['bucket'])) && $srcB['versioning'] !== '') {
            $h['x-amz-copy-source-version-id'] = $src['version_id'];
        }
        $doc = Xml::doc('CopyObjectResult', Xml::el('LastModified', Xml::isoTime($now)) . Xml::el('ETag', '"' . $src['etag'] . '"'));
        $this->send(200, $h + ['Content-Type' => 'application/xml', 'Content-Length' => (string) strlen($doc)], $doc);
    }

    private function etagMatches(string $header, string $etag): bool
    {
        foreach (explode(',', $header) as $t) {
            $t = trim($t);
            if ($t === '*' || trim((string) preg_replace('/^W\//', '', $t), '"') === $etag) {
                return true;
            }
        }
        return false;
    }

    private function getObject(string $bucket, string $key, bool $head, ?string $vid = null): void
    {
        $r = $this->r;
        $b = $this->store->bucket($bucket);
        $o = null;
        if ($this->auth === null) {
            $o = $b ? ($vid === null ? $this->store->object($bucket, $key) : $this->store->version($bucket, $key, $vid)) : null;
            // Anonymous readers only ever see the current version: a public bucket must
            // not keep serving data after it was overwritten or deleted.
            if ($vid !== null && $o && (int) $o['is_latest'] !== 1) {
                throw new S3Error('AccessDenied', 'Access Denied');
            }
            $public = $b && in_array($b['policy'], ['download', 'readonly'], true);
            if (!$public && !($o && $o['acl'] === 'public-read')) {
                throw new S3Error('AccessDenied', 'Access Denied');
            }
        } else {
            $this->allow($bucket, 'read');
        }
        if (!$b) {
            throw new S3Error('NoSuchBucket', 'The specified bucket does not exist.');
        }
        if ($vid !== null) {
            $o ??= $this->store->version($bucket, $key, $vid);
            if (!$o) {
                throw new S3Error($b['versioning'] === '' && $vid !== 'null' ? 'InvalidArgument' : 'NoSuchVersion',
                    $b['versioning'] === '' && $vid !== 'null' ? 'Invalid version id specified' : 'The specified version does not exist.');
            }
            if ((int) $o['is_delete_marker'] === 1) {
                $e = new S3Error('MethodNotAllowed', 'The specified method is not allowed against a delete marker.');
                $e->headers = ['x-amz-delete-marker' => 'true', 'x-amz-version-id' => $vid, 'Last-Modified' => Xml::httpTime($o['modified_at'])];
                throw $e;
            }
        }
        $o ??= $this->store->object($bucket, $key);
        if (!$o) {
            $e = new S3Error('NoSuchKey', 'The specified key does not exist.');
            if ($b['versioning'] !== '' && ($latest = $this->store->latest($bucket, $key)) && (int) $latest['is_delete_marker'] === 1) {
                $e->headers = ['x-amz-delete-marker' => 'true', 'x-amz-version-id' => $latest['version_id']];
            }
            throw $e;
        }

        [$ck] = $this->customerKey('x-amz-server-side-encryption-customer-', $o);
        $etag = $o['etag'];
        $mtime = (int) $o['modified_at'];
        $base = [
            'ETag' => '"' . $etag . '"',
            'Last-Modified' => Xml::httpTime($mtime),
            'Accept-Ranges' => 'bytes',
        ] + $this->versionHeaders($b, $o);
        $ifMatch = $r->header('if-match');
        $ifNone = $r->header('if-none-match');
        $failed = new S3Error('PreconditionFailed', 'At least one of the pre-conditions you specified did not hold');
        if ($ifMatch !== null && !$this->etagMatches($ifMatch, $etag)) {
            throw $failed;
        }
        if ($ifMatch === null && ($v = $r->header('if-unmodified-since')) !== null && ($t = strtotime($v)) !== false && $mtime > $t) {
            throw $failed;
        }
        $notModified = false;
        if ($ifNone !== null) {
            $notModified = $this->etagMatches($ifNone, $etag);
        } elseif (($v = $r->header('if-modified-since')) !== null && ($t = strtotime($v)) !== false) {
            $notModified = $mtime <= $t;
        }
        if ($notModified) {
            $this->send(304, $base);
            return;
        }

        $size = (int) $o['size'];
        $start = 0;
        $end = $size - 1;
        $status = 200;
        $range = $r->header('range');
        if ($range !== null && preg_match('/^bytes=(\d*)-(\d*)$/', trim($range), $m) && ($m[1] !== '' || $m[2] !== '')) {
            if ($m[1] === '') {
                $start = max(0, $size - (int) $m[2]);
            } else {
                $start = (int) $m[1];
                if ($m[2] !== '') {
                    $end = min((int) $m[2], $size - 1);
                }
            }
            if ($size === 0 || $start >= $size || ($m[1] !== '' && $m[2] !== '' && (int) $m[2] < $start)) {
                $e = new S3Error('InvalidRange', 'The requested range is not satisfiable');
                $e->headers = ['Content-Range' => 'bytes */' . $size];
                throw $e;
            }
            $status = 206;
        }
        $len = $size === 0 ? 0 : $end - $start + 1;
        // Only now that the object will be sent: a 304, 412 or 416 is not an access.
        Notifier::enqueue($this->store, $b, $head ? 's3:ObjectAccessed:Head' : 's3:ObjectAccessed:Get', $key,
            ['size' => $o['size'], 'etag' => $etag, 'version_id' => $o['version_id']]);

        $headers = $base;
        $headers['Content-Type'] = $o['content_type'];
        foreach (json_decode($o['headers'], true) ?: [] as $k => $v) {
            $headers[$k] = $v;
        }
        foreach (json_decode($o['meta'], true) ?: [] as $k => $v) {
            $headers[$k] = $v;
        }
        $overrides = [
            'response-content-type' => 'Content-Type', 'response-content-language' => 'Content-Language',
            'response-expires' => 'Expires', 'response-cache-control' => 'Cache-Control',
            'response-content-disposition' => 'Content-Disposition', 'response-content-encoding' => 'Content-Encoding',
        ];
        foreach ($overrides as $param => $h) {
            // As on S3, only signed requests may override response headers.
            if ($this->auth !== null && ($v = $r->q($param)) !== null) {
                unset($headers[strtolower($h)]);
                $headers[$h] = $v;
            }
        }
        // Stored objects are untrusted content served from the console's origin:
        // never let a browser run them as an active page here.
        $headers['Content-Security-Policy'] = 'sandbox';
        $headers['X-Content-Type-Options'] = 'nosniff';
        $headers['Content-Length'] = (string) $len;
        if ($status === 206) {
            $headers['Content-Range'] = "bytes $start-$end/$size";
        }
        http_response_code($status);
        foreach ($headers as $k => $v) {
            header($k . ': ' . str_replace(["\r", "\n"], ' ', (string) $v));
        }
        if ($head || $len === 0) {
            return;
        }
        @set_time_limit(0);
        while (ob_get_level() > 0) {
            ob_end_clean();
        }
        try {
            foreach ($this->store->blobChunks($o, $start, $len, $ck) as $buf) {
                echo $buf;
                flush();
                if (connection_aborted()) {
                    break;
                }
            }
        } catch (\Throwable $e) {
            // Headers are already sent; all we can do is cut the response short and log.
            error_log('[s3store] read failed for ' . $bucket . '/' . $key . ': ' . $e->getMessage());
        }
    }

    private function deleteObjects(string $bucket): void
    {
        $b = $this->store->requireBucket($bucket);
        $root = Xml::parse(BodyReader::readAll($this->r, $this->auth));
        $quiet = strtolower((string) Xml::text($root, 'Quiet')) === 'true';
        $objects = Xml::children($root, 'Object');
        if (count($objects) > 1000) {
            throw new S3Error('MalformedXML', 'You may delete at most 1000 objects per request.');
        }
        $out = '';
        foreach ($objects as $obj) {
            $key = (string) Xml::text($obj, 'Key');
            $vid = Xml::text($obj, 'VersionId');
            $vid = $vid === null || $vid === '' ? null : $vid;
            if ($key === '') {
                $out .= '<Error><Key></Key><Code>InvalidArgument</Code><Message>Empty key</Message></Error>';
                continue;
            }
            try {
                $this->checkPolicy($vid !== null ? 's3:DeleteObjectVersion' : 's3:DeleteObject', $bucket, $key, null, $vid);
                $h = $this->deleteOne($b, $key, $vid);
            } catch (S3Error $e) {
                $out .= '<Error>' . Xml::el('Key', $key) . ($vid !== null ? Xml::el('VersionId', $vid) : '')
                    . Xml::el('Code', $e->s3Code) . Xml::el('Message', $e->getMessage()) . '</Error>';
                continue;
            }
            if (!$quiet) {
                $out .= '<Deleted>' . Xml::el('Key', $key)
                    . ($vid !== null ? Xml::el('VersionId', $vid) : '')
                    . (isset($h['x-amz-delete-marker']) ? '<DeleteMarker>true</DeleteMarker>' : '')
                    . ($vid === null && isset($h['x-amz-version-id']) ? Xml::el('DeleteMarkerVersionId', $h['x-amz-version-id']) : '')
                    . '</Deleted>';
            }
        }
        $this->xml(200, Xml::doc('DeleteResult', $out));
    }

    private function aclDoc(bool $public): string
    {
        $xsi = 'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"';
        $grants = '<Grant><Grantee ' . $xsi . ' xsi:type="CanonicalUser"><ID>s3store</ID><DisplayName>s3store</DisplayName></Grantee><Permission>FULL_CONTROL</Permission></Grant>';
        if ($public) {
            $grants .= '<Grant><Grantee ' . $xsi . ' xsi:type="Group"><URI>' . self::ALL_USERS . '</URI></Grantee><Permission>READ</Permission></Grant>';
        }
        return Xml::doc('AccessControlPolicy', $this->owner() . '<AccessControlList>' . $grants . '</AccessControlList>');
    }

    private function putObjectAcl(string $bucket, string $key, ?string $vid = null): void
    {
        $this->requireVersion($bucket, $key, $vid);
        $body = BodyReader::readAll($this->r, $this->auth);
        $acl = $this->requestAcl();
        if ($this->r->header('x-amz-acl') === null && $this->r->header('x-amz-grant-read') === null && trim($body) !== '') {
            $acl = str_contains($body, self::ALL_USERS) ? 'public-read' : 'private';
        }
        $this->store->setAcl($bucket, $key, $acl, $vid);
        $this->send(200);
    }

    private function bucketPolicy(string $m, string $bucket, array $b): void
    {
        if ($m === 'DELETE') {
            $this->store->setPolicy($bucket, 'none');
            $this->send(204);
            return;
        }
        if ($m === 'GET') {
            if ($b['policy'] === 'none') {
                throw new S3Error('NoSuchBucketPolicy', 'The bucket policy does not exist');
            }
            $statements = [[
                'Effect' => 'Allow', 'Principal' => ['AWS' => ['*']], 'Action' => ['s3:GetObject'],
                'Resource' => ["arn:aws:s3:::$bucket/*"],
            ]];
            if ($b['policy'] === 'readonly') {
                array_unshift($statements, [
                    'Effect' => 'Allow', 'Principal' => ['AWS' => ['*']],
                    'Action' => ['s3:GetBucketLocation', 's3:ListBucket'], 'Resource' => ["arn:aws:s3:::$bucket"],
                ]);
            }
            $json = (string) json_encode(['Version' => '2012-10-17', 'Statement' => $statements], JSON_UNESCAPED_SLASHES);
            $this->send(200, ['Content-Type' => 'application/json', 'Content-Length' => (string) strlen($json)], $json);
            return;
        }
        if ($m === 'PUT') {
            $doc = json_decode(BodyReader::readAll($this->r, $this->auth), true);
            if (!is_array($doc) || !isset($doc['Statement'])) {
                throw new S3Error('MalformedPolicy', 'Policies must be valid JSON and the first byte must be \'{\'');
            }
            $this->store->setPolicy($bucket, self::cannedPolicy($doc, $bucket));
            $this->send(204);
            return;
        }
        throw new S3Error('MethodNotAllowed', 'The specified method is not allowed against this resource.');
    }

    /**
     * Maps a bucket policy onto the public-access levels this server has: anyone may
     * read every object ('download'), and may also list the bucket ('readonly').
     * A policy that says anything else (one prefix, a condition, a Deny, anonymous
     * writes) is refused rather than approximated, so a policy never grants more than
     * it says. 'none' is never the result: removing access is DeleteBucketPolicy.
     */
    public static function cannedPolicy(array $doc, string $bucket): string
    {
        $statements = isset($doc['Statement']['Effect']) ? [$doc['Statement']] : $doc['Statement'];
        if (!is_array($statements) || !$statements) {
            throw new S3Error('MalformedPolicy', 'The policy must contain at least one statement.');
        }
        $objects = "arn:aws:s3:::$bucket/*";
        $whole = "arn:aws:s3:::$bucket";
        $unsupported = static fn (string $why): S3Error => new S3Error('NotImplemented', $why
            . " This server supports only public read of a whole bucket: Allow, Principal \"*\", s3:GetObject on $objects,"
            . " optionally s3:ListBucket and s3:GetBucketLocation on $whole, and no Condition.");
        $get = false;
        $list = false;
        foreach ($statements as $st) {
            if (!is_array($st)) {
                throw new S3Error('MalformedPolicy', 'Each statement must be a JSON object.');
            }
            $other = array_diff(array_keys($st), ['Sid', 'Effect', 'Principal', 'Action', 'Resource']);
            if ($other) {
                throw $unsupported('Unsupported statement element ' . implode(', ', $other) . '.');
            }
            if (($st['Effect'] ?? '') !== 'Allow') {
                throw $unsupported('Deny statements are not supported.');
            }
            $p = $st['Principal'] ?? null;
            if (!($p === '*' || (is_array($p) && array_keys($p) === ['AWS'] && (array) $p['AWS'] === ['*']))) {
                throw $unsupported('The Principal must be "*" (everyone).');
            }
            $actions = array_map(static fn ($a) => strtolower((string) $a), (array) ($st['Action'] ?? []));
            $resources = array_map('strval', (array) ($st['Resource'] ?? []));
            if (!$actions || !$resources) {
                throw new S3Error('MalformedPolicy', 'Each statement needs an Action and a Resource.');
            }
            foreach ($resources as $res) {
                if ($res !== $objects && $res !== $whole) {
                    throw $unsupported("The resource $res is not supported.");
                }
            }
            foreach ($actions as $a) {
                if ($a === 's3:getobject') {
                    if (!in_array($objects, $resources, true)) {
                        throw $unsupported("s3:GetObject must be granted on $objects.");
                    }
                    $get = true;
                } elseif ($a === 's3:listbucket' || $a === 's3:getbucketlocation') {
                    if (!in_array($whole, $resources, true)) {
                        throw $unsupported("$a must be granted on $whole.");
                    }
                    $list = $list || $a === 's3:listbucket';
                } else {
                    throw $unsupported("The action $a cannot be granted to everyone here.");
                }
            }
        }
        if (!$get) {
            throw $unsupported('Anonymous listing without s3:GetObject is not supported.');
        }
        return $list ? 'readonly' : 'download';
    }

    // ----------------------------------------------------------- multipart

    private function createUpload(array $b, string $key): void
    {
        [$ct, $headers, $meta] = $this->requestMeta();
        [$ck, $ckMd5] = $this->customerKey();
        $extra = ['sse' => $ck === null && $this->wantEncrypt($b) ? 'AES256' : '', 'ssec_md5' => $ckMd5,
            'tags' => Tags::fromHeader($this->r->header('x-amz-tagging'))] + $this->lockFields($b, $key);
        $id = $this->store->createUpload($b['name'], $key, $ct, $headers, $meta, $this->requestAcl(), $extra);
        $h = $extra['sse'] !== '' ? ['x-amz-server-side-encryption' => 'AES256'] : [];
        if ($ckMd5 !== '') {
            $h += ['x-amz-server-side-encryption-customer-algorithm' => 'AES256', 'x-amz-server-side-encryption-customer-key-MD5' => $ckMd5];
        }
        $doc = Xml::doc('InitiateMultipartUploadResult', Xml::el('Bucket', $b['name']) . Xml::el('Key', $key) . Xml::el('UploadId', $id));
        $this->send(200, $h + ['Content-Type' => 'application/xml', 'Content-Length' => (string) strlen($doc)], $doc);
    }

    private function partNumber(): int
    {
        $n = (string) $this->r->q('partNumber');
        if (!preg_match('/^\d+$/', $n) || (int) $n < 1 || (int) $n > 10000) {
            throw new S3Error('InvalidArgument', 'Part number must be an integer between 1 and 10000, inclusive');
        }
        return (int) $n;
    }

    private function uploadPart(string $bucket, string $key): void
    {
        $id = (string) $this->r->q('uploadId');
        $n = $this->partNumber();
        $u = $this->store->upload($id, $bucket, $key);
        $encrypt = ($u['extra']['sse'] ?? '') !== '';
        [$ck] = $this->customerKey('x-amz-server-side-encryption-customer-', ['ssec_md5' => $u['extra']['ssec_md5'] ?? '']);
        [$blob, $res, $wrapped] = $this->receiveBlob($encrypt, $ck);
        $this->store->putPart($id, $n, $blob, $res['size'], $res['md5'], $wrapped, $res['content_hash']);
        $out = ['ETag' => '"' . $res['md5'] . '"'];
        if ($encrypt) {
            $out['x-amz-server-side-encryption'] = 'AES256';
        }
        foreach ($res['checksums'] as $name => $v) {
            $out['x-amz-checksum-' . $name] = $v;
        }
        $this->send(200, $out);
    }

    private function uploadPartCopy(string $bucket, string $key): void
    {
        $id = (string) $this->r->q('uploadId');
        $n = $this->partNumber();
        $u = $this->store->upload($id, $bucket, $key);
        [, , $src] = $this->copySource();
        $this->checkCopyConditions($src);
        $size = (int) $src['size'];
        $start = 0;
        $end = $size - 1;
        $range = $this->r->header('x-amz-copy-source-range');
        if ($range !== null) {
            if (!preg_match('/^bytes=(\d+)-(\d+)$/', trim($range), $m) || (int) $m[1] > (int) $m[2] || (int) $m[2] >= $size) {
                throw new S3Error('InvalidArgument', 'The x-amz-copy-source-range value must be of the form bytes=first-last where first and last are the zero-based offsets of the first and last bytes to copy');
            }
            [$start, $end] = [(int) $m[1], (int) $m[2]];
        }
        @set_time_limit(0);
        $len = $size === 0 ? 0 : $end - $start + 1;
        [$srcKey] = $this->customerKey('x-amz-copy-source-server-side-encryption-customer-', $src);
        [$ck] = $this->customerKey('x-amz-server-side-encryption-customer-', ['ssec_md5' => $u['extra']['ssec_md5'] ?? '']);
        $w = $this->store->writeBlob($this->store->blobChunks($src, $start, $len, $srcKey), ($u['extra']['sse'] ?? '') !== '', $ck);
        $this->store->putPart($id, $n, $w['blob_id'], $w['size'], $w['md5'], $w['data_key'], $w['content_hash']);
        $this->xml(200, Xml::doc('CopyPartResult', Xml::el('LastModified', Xml::isoTime(time())) . Xml::el('ETag', '"' . $w['md5'] . '"')));
    }

    private function completeUpload(array $b, string $key): void
    {
        $id = (string) $this->r->q('uploadId');
        $this->store->upload($id, $b['name'], $key); // NoSuchUpload before anything else
        [$fh, $path] = $this->lockUpload($id);
        try {
            $this->completeLocked($b, $key, $id);
        } finally {
            @unlink($path); // while still locked: see lockUpload()
            flock($fh, LOCK_UN);
            fclose($fh);
        }
    }

    /**
     * An exclusive lock on completing upload $id, so that a client retrying a slow
     * complete cannot start a second assembly of the same parts (and, in a versioning
     * bucket, a second version). The holder removes the file before letting go, so a
     * request that opened the old file in between sees it is stale and opens the new one.
     * @return array{0: resource, 1: string} handle and path
     */
    private function lockUpload(string $id): array
    {
        $path = $this->store->dataDir() . '/tmp/complete-' . sha1($id) . '.lock';
        for ($try = 0; $try < 5; $try++) {
            $fh = @fopen($path, 'c');
            if ($fh === false) {
                throw new \RuntimeException("Cannot open $path");
            }
            if (!flock($fh, LOCK_EX | LOCK_NB)) {
                fclose($fh);
                break;
            }
            clearstatcache(true, $path); // PHP would otherwise answer from its stat cache
            $st = @stat($path);
            if ($st !== false && $st['ino'] === fstat($fh)['ino']) {
                return [$fh, $path];
            }
            fclose($fh);
        }
        throw new S3Error('OperationAborted', 'Another request is completing this multipart upload. Wait for it to finish, then check whether the object exists.');
    }

    private function completeLocked(array $b, string $key, string $id): void
    {
        $bucket = $b['name'];
        // Read again under the lock: a request that held it may have completed the upload.
        $upload = $this->store->upload($id, $bucket, $key);
        // x-amz-checksum-* on this request is the whole object's checksum, not the XML body's.
        $root = Xml::parse(BodyReader::readAll($this->r, $this->auth, 4 * 1024 * 1024, false));
        $requested = [];
        foreach (Xml::children($root, 'Part') as $p) {
            $requested[] = [(int) Xml::text($p, 'PartNumber'), trim((string) Xml::text($p, 'ETag'), "\" \t\n\r")];
        }
        if (!$requested) {
            throw new S3Error('MalformedXML', 'You must specify at least one part');
        }
        $stored = [];
        foreach ($this->store->parts($id) as $p) {
            $stored[(int) $p['part_number']] = $p;
        }
        $prevN = 0;
        $chosen = [];
        $last = count($requested) - 1;
        foreach ($requested as $i => [$n, $etag]) {
            if ($n <= $prevN) {
                throw new S3Error('InvalidPartOrder', 'The list of parts was not in ascending order. Parts must be ordered by part number.');
            }
            $prevN = $n;
            $p = $stored[$n] ?? null;
            if (!$p || $p['etag'] !== $etag) {
                throw new S3Error('InvalidPart', 'One or more of the specified parts could not be found. The part may not have been uploaded, or the specified entity tag may not match the part\'s entity tag.');
            }
            if ($i !== $last && (int) $p['size'] < (int) $this->config['min_part_size']) {
                throw new S3Error('EntityTooSmall', 'Your proposed upload is smaller than the minimum allowed object size.');
            }
            $chosen[] = $p;
        }

        @set_time_limit(0);
        $binMd5 = '';
        $expected = 0;
        foreach ($chosen as $p) {
            $binMd5 .= (string) hex2bin($p['etag']);
            $expected += (int) $p['size'];
        }
        $store = $this->store;
        $ckMd5 = (string) ($upload['extra']['ssec_md5'] ?? '');
        [$ck] = $this->customerKey('x-amz-server-side-encryption-customer-', ['ssec_md5' => $ckMd5]);
        $chunks = (static function () use ($store, $chosen, $ck, $ckMd5) {
            foreach ($chosen as $p) {
                yield from $store->blobChunks($p + ['ssec_md5' => $ckMd5], 0, null, $ck);
            }
        })();
        $encrypt = ($upload['extra']['sse'] ?? '') !== '';
        $etag = md5($binMd5) . '-' . count($chosen);
        $row = [
            'bucket' => $bucket, 'object_key' => $key, 'etag' => $etag,
            'content_type' => $upload['content_type'], 'headers' => json_decode($upload['headers'], true) ?: [],
            'meta' => json_decode($upload['meta'], true) ?: [], 'acl' => $upload['acl'], 'sse' => $encrypt ? 'AES256' : '',
            'lock_mode' => $upload['extra']['lock_mode'] ?? '', 'lock_until' => (int) ($upload['extra']['lock_until'] ?? 0),
            'legal_hold' => (int) ($upload['extra']['legal_hold'] ?? 0), 'replica' => $this->isReplicaWrite(),
            'tags' => (array) ($upload['extra']['tags'] ?? []), 'ssec_md5' => $ckMd5, 'event' => 'CompleteMultipartUpload',
            'preset_version_id' => Store::newVersionId(),
        ];
        $row['version_id'] = $b['versioning'] === 'Enabled' ? $row['preset_version_id'] : 'null';
        $h = $this->versionHeaders($b, $row);
        unset($h['x-amz-replication-status'], $h['x-amz-tagging-count']);

        // Every byte is copied now, which can outlast a proxy's timeout (Cloudflare gives up
        // after 100 s). Like S3, once this has taken complete_keepalive_seconds: answer 200,
        // keep sending whitespace, and report a later failure as an <Error> in the 200 body.
        @ignore_user_abort(true); // a client that gives up must not leave a half-written blob
        $every = max(0, (int) ($this->config['complete_keepalive_seconds'] ?? 0));
        if ($every > 0) {
            $chunks = $this->keepAlive($chunks, $every, $h);
        }
        // A failure from here on reaches error(), which completes a started response.
        $w = $this->store->writeBlob($chunks, $encrypt, $ck);
        if ($w['size'] !== $expected) {
            $this->store->deleteBlob($w['blob_id']);
            throw new \RuntimeException('Failed to assemble multipart upload');
        }
        $row = ['blob_id' => $w['blob_id'], 'content_hash' => $w['content_hash'], 'size' => $w['size'], 'data_key' => $w['data_key']] + $row;
        $row['version_id'] = $this->store->putObject($row);
        $this->store->abortUpload($id);
        $location = $this->r->baseUrl() . SigV4::uriEncodePath('/' . $bucket . '/' . $key);
        $doc = Xml::doc(
            'CompleteMultipartUploadResult',
            Xml::el('Location', $location) . Xml::el('Bucket', $bucket) . Xml::el('Key', $key) . Xml::el('ETag', '"' . $etag . '"')
        );
        if ($this->streaming) {
            echo substr($doc, strpos($doc, '<CompleteMultipartUploadResult'));
            return;
        }
        $this->send(200, $h + ['Content-Type' => 'application/xml', 'Content-Length' => (string) strlen($doc)], $doc);
    }

    /** Whitespace sent while a response is pending: enough for Apache's proxy_fcgi to pass it on at once. */
    private const KEEPALIVE = 8192;

    /** Sends the 200 status, headers and XML declaration of a response whose body comes later. */
    private function beginKeepAlive(array $headers): void
    {
        while (ob_get_level() > 0) {
            ob_end_flush();
        }
        // no-transform: a compressing proxy would hold the whitespace back.
        foreach ($headers + ['Content-Type' => 'application/xml', 'X-Accel-Buffering' => 'no', 'Cache-Control' => 'no-transform'] as $k => $v) {
            header($k . ': ' . $v);
        }
        http_response_code(200);
        echo '<?xml version="1.0" encoding="UTF-8"?>' . "\n" . str_repeat(' ', self::KEEPALIVE);
        flush();
        $this->streaming = true;
    }

    /**
     * Passes $chunks through. Once they have taken $every seconds, starts the 200 response
     * and then sends whitespace every $every seconds until they end.
     */
    private function keepAlive(iterable $chunks, int $every, array $headers): \Generator
    {
        $last = microtime(true);
        foreach ($chunks as $c) {
            yield $c;
            if (microtime(true) - $last >= $every) {
                if ($this->streaming) {
                    echo str_repeat(' ', self::KEEPALIVE);
                    flush();
                } else {
                    $this->beginKeepAlive($headers);
                }
                $last = microtime(true);
            }
        }
    }

    private function listParts(string $bucket, string $key): void
    {
        $id = (string) $this->r->q('uploadId');
        $this->store->upload($id, $bucket, $key);
        $marker = (int) $this->r->q('part-number-marker', '0');
        $max = max(1, min(1000, (int) $this->r->q('max-parts', '1000')));
        $parts = array_values(array_filter($this->store->parts($id), static fn ($p) => (int) $p['part_number'] > $marker));
        $truncated = count($parts) > $max;
        $parts = array_slice($parts, 0, $max);
        $body = Xml::el('Bucket', $bucket) . Xml::el('Key', $key) . Xml::el('UploadId', $id)
            . '<Initiator><ID>s3store</ID><DisplayName>s3store</DisplayName></Initiator>' . $this->owner()
            . '<StorageClass>STANDARD</StorageClass>'
            . Xml::el('PartNumberMarker', $marker)
            . Xml::el('NextPartNumberMarker', $parts ? end($parts)['part_number'] : $marker)
            . Xml::el('MaxParts', $max) . Xml::el('IsTruncated', $truncated ? 'true' : 'false');
        foreach ($parts as $p) {
            $body .= '<Part>' . Xml::el('PartNumber', $p['part_number']) . Xml::el('LastModified', Xml::isoTime($p['modified_at']))
                . Xml::el('ETag', '"' . $p['etag'] . '"') . Xml::el('Size', $p['size']) . '</Part>';
        }
        $this->xml(200, Xml::doc('ListPartsResult', $body));
    }

    private function listUploads(string $bucket): void
    {
        $prefix = (string) $this->r->q('prefix', '');
        $body = Xml::el('Bucket', $bucket) . '<KeyMarker></KeyMarker><UploadIdMarker></UploadIdMarker>'
            . Xml::el('Prefix', $prefix) . '<MaxUploads>1000</MaxUploads><IsTruncated>false</IsTruncated>';
        foreach ($this->store->uploads($bucket, $prefix) as $u) {
            $body .= '<Upload>' . Xml::el('Key', $u['object_key']) . Xml::el('UploadId', $u['id'])
                . '<Initiator><ID>s3store</ID><DisplayName>s3store</DisplayName></Initiator>' . $this->owner()
                . '<StorageClass>STANDARD</StorageClass>' . Xml::el('Initiated', Xml::isoTime($u['created_at'])) . '</Upload>';
        }
        $this->xml(200, Xml::doc('ListMultipartUploadsResult', $body));
    }

    // ----------------------------------------------------------- responses

    private function cors(): void
    {
        $origin = $this->r->header('origin');
        $allowed = (array) $this->config['cors_origins'];
        if ($origin === null || !$allowed) {
            return;
        }
        $any = in_array('*', $allowed, true);
        if (!$any && !in_array($origin, $allowed, true)) {
            return;
        }
        header('Access-Control-Allow-Origin: ' . ($any ? '*' : $origin));
        header('Vary: Origin');
        header('Access-Control-Expose-Headers: ETag, x-amz-request-id, x-amz-version-id, x-amz-delete-marker, x-amz-server-side-encryption, Content-Length, Content-Range');
        if ($this->r->method === 'OPTIONS') {
            header('Access-Control-Allow-Methods: GET, PUT, POST, DELETE, HEAD');
            header('Access-Control-Allow-Headers: ' . ($this->r->header('access-control-request-headers') ?? '*'));
            header('Access-Control-Max-Age: 3600');
        }
    }

    private function send(int $status, array $headers = [], ?string $body = null): void
    {
        foreach ($headers as $k => $v) {
            header($k . ': ' . $v);
        }
        // After the headers: PHP turns any response with a Location header into a 302.
        http_response_code($status);
        if ($body === null) {
            if ($status !== 204 && $status !== 304) {
                header('Content-Length: 0');
            }
            return;
        }
        if ($this->r->method !== 'HEAD') {
            echo $body;
        }
    }

    private function xml(int $status, string $doc): void
    {
        $this->send($status, ['Content-Type' => 'application/xml', 'Content-Length' => (string) strlen($doc)], $doc);
    }

    private function error(S3Error $e, bool $record = false): void
    {
        if ($record) {
            $this->errorCode = $e->s3Code;
        }
        if (headers_sent() && !$this->streaming) {
            return;
        }
        $bucket = null;
        $key = null;
        try {
            [$bucket, $key] = $this->target();
        } catch (\Throwable) {
        }
        $resource = '/' . ($bucket ?? '') . ($key !== null ? '/' . $key : '');
        $doc = ($this->streaming ? '' : '<?xml version="1.0" encoding="UTF-8"?>' . "\n") . '<Error>'
            . Xml::el('Code', $e->s3Code) . Xml::el('Message', $e->getMessage())
            . ($bucket !== null ? Xml::el('BucketName', $bucket) : '')
            . ($key !== null ? Xml::el('Key', $key) : '')
            . Xml::el('Resource', $resource) . Xml::el('RequestId', $this->requestId) . '</Error>';
        if ($this->streaming) {
            // The 200 status went out with the keepalive. SDKs spot an error in a 200 body in
            // different ways: most read the first element; the AWS SDK for JavaScript checks
            // that the body ends with </Error>; the AWS SDK for PHP looks only at the first
            // 64 bytes, which the whitespace fills, and would read the failure as a success.
            // Sending the document twice makes the body invalid XML (two root elements), so
            // the PHP SDK fails to parse it and reports an error, while it still ends with
            // </Error> (nothing may follow it) and starts with an <Error> element for the others.
            echo $doc, "\n", $doc;
            return;
        }
        $headers = $e->headers + ['Content-Type' => 'application/xml'];
        if ($this->r->method === 'HEAD') {
            $this->send($e->status, $headers);
            return;
        }
        $headers['Content-Length'] = (string) strlen($doc);
        $this->send($e->status, $headers, $doc);
    }
}
