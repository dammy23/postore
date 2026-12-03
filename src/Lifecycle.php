<?php
declare(strict_types=1);

namespace S3Store;

/**
 * Bucket lifecycle rules: parsing the S3 XML, and applying the rules. There is no
 * background process on shared hosting, so rules run from cron
 * (php bin/s3store.php lifecycle, also part of gc).
 *
 * Supported: Expiration (Days, Date, ExpiredObjectDeleteMarker),
 * NoncurrentVersionExpiration (NoncurrentDays, NewerNoncurrentVersions) and
 * AbortIncompleteMultipartUpload, filtered by prefix and object size.
 * Tag filters are supported; storage-class transitions are refused rather than stored, so a
 * rule never deletes more than it says.
 */
final class Lifecycle
{
    /** @return array<int, array<string, mixed>> */
    public static function parse(\DOMElement $root): array
    {
        $rules = [];
        $ids = [];
        $ruleEls = Xml::children($root, 'Rule');
        if (!$ruleEls) {
            throw new S3Error('MalformedXML', 'A lifecycle configuration needs at least one Rule.');
        }
        if (count($ruleEls) > 1000) {
            throw new S3Error('InvalidRequest', 'A lifecycle configuration can have at most 1000 rules.');
        }
        foreach ($ruleEls as $el) {
            foreach (['Transition', 'NoncurrentVersionTransition'] as $t) {
                if (Xml::children($el, $t)) {
                    throw new S3Error('NotImplemented', "$t is not supported: this server has a single storage class.");
                }
            }
            $id = trim((string) Xml::text($el, 'ID'));
            if ($id === '') {
                $id = 'rule-' . bin2hex(random_bytes(4));
            }
            if (strlen($id) > 255 || isset($ids[$id])) {
                throw new S3Error('InvalidArgument', 'Rule IDs must be unique and at most 255 characters.');
            }
            $ids[$id] = true;
            $status = trim((string) Xml::text($el, 'Status'));
            if (!in_array($status, ['Enabled', 'Disabled'], true)) {
                throw new S3Error('MalformedXML', 'Rule Status must be Enabled or Disabled.');
            }
            $rule = ['id' => $id, 'status' => $status, 'prefix' => (string) (Xml::text($el, 'Prefix') ?? '')];

            $filter = Xml::children($el, 'Filter');
            if ($filter) {
                $f = $filter[0];
                $and = Xml::children($f, 'And');
                $scope = $and ? $and[0] : $f;
                if ($tags = Tags::filterTags($and ? $scope : $f)) {
                    $rule['tags'] = $tags;
                }
                $rule['prefix'] = (string) (Xml::text($scope, 'Prefix') ?? '');
                if (($v = Xml::text($scope, 'ObjectSizeGreaterThan')) !== null) {
                    $rule['size_gt'] = self::nonNegative($v, 'ObjectSizeGreaterThan');
                }
                if (($v = Xml::text($scope, 'ObjectSizeLessThan')) !== null) {
                    $rule['size_lt'] = self::nonNegative($v, 'ObjectSizeLessThan');
                }
            }

            $actions = 0;
            if ($exp = Xml::children($el, 'Expiration')) {
                $days = Xml::text($exp[0], 'Days');
                $date = Xml::text($exp[0], 'Date');
                $marker = Xml::text($exp[0], 'ExpiredObjectDeleteMarker');
                if ((int) ($days !== null) + (int) ($date !== null) + (int) ($marker !== null) !== 1) {
                    throw new S3Error('MalformedXML', 'Expiration needs exactly one of Days, Date or ExpiredObjectDeleteMarker.');
                }
                if ($days !== null) {
                    $rule['expire_days'] = self::positive($days, 'Days');
                } elseif ($date !== null) {
                    $t = strtotime($date);
                    if ($t === false || $t % 86400 !== 0) {
                        throw new S3Error('InvalidArgument', "'Date' must be at midnight GMT");
                    }
                    $rule['expire_date'] = $t;
                } else {
                    if (isset($rule['size_gt']) || isset($rule['size_lt'])) {
                        throw new S3Error('InvalidArgument', 'ExpiredObjectDeleteMarker cannot be combined with size filters.');
                    }
                    $rule['expired_marker'] = strtolower(trim($marker)) === 'true';
                }
                $actions++;
            }
            if ($nve = Xml::children($el, 'NoncurrentVersionExpiration')) {
                $rule['noncurrent_days'] = self::positive((string) Xml::text($nve[0], 'NoncurrentDays'), 'NoncurrentDays');
                if (($n = Xml::text($nve[0], 'NewerNoncurrentVersions')) !== null) {
                    $rule['newer_noncurrent'] = self::positive($n, 'NewerNoncurrentVersions');
                }
                $actions++;
            }
            if ($ab = Xml::children($el, 'AbortIncompleteMultipartUpload')) {
                $rule['abort_days'] = self::positive((string) Xml::text($ab[0], 'DaysAfterInitiation'), 'DaysAfterInitiation');
                $actions++;
            }
            if ($actions === 0) {
                throw new S3Error('MalformedXML', 'Rule ' . $id . ' has no action.');
            }
            $rules[] = $rule;
        }
        return $rules;
    }

    private static function positive(string $v, string $name): int
    {
        if (!preg_match('/^\d+$/', trim($v)) || (int) $v < 1) {
            throw new S3Error('InvalidArgument', "'$name' must be a positive integer");
        }
        return (int) $v;
    }

    private static function nonNegative(string $v, string $name): int
    {
        if (!preg_match('/^\d+$/', trim($v))) {
            throw new S3Error('InvalidArgument', "'$name' must be a non-negative integer");
        }
        return (int) $v;
    }

    public static function toXml(array $rules): string
    {
        $out = '';
        foreach ($rules as $r) {
            $scope = Xml::el('Prefix', $r['prefix'] ?? '');
            $extra = '';
            if (isset($r['size_gt'])) {
                $extra .= Xml::el('ObjectSizeGreaterThan', $r['size_gt']);
            }
            if (isset($r['size_lt'])) {
                $extra .= Xml::el('ObjectSizeLessThan', $r['size_lt']);
            }
            $extra .= Tags::filterXml($r['tags'] ?? []);
            $filter = $extra === '' ? '<Filter>' . $scope . '</Filter>' : '<Filter><And>' . $scope . $extra . '</And></Filter>';
            $body = Xml::el('ID', $r['id']) . $filter . Xml::el('Status', $r['status']);
            if (isset($r['expire_days'])) {
                $body .= '<Expiration>' . Xml::el('Days', $r['expire_days']) . '</Expiration>';
            } elseif (isset($r['expire_date'])) {
                $body .= '<Expiration>' . Xml::el('Date', Xml::isoTime($r['expire_date'])) . '</Expiration>';
            } elseif (isset($r['expired_marker'])) {
                $body .= '<Expiration>' . Xml::el('ExpiredObjectDeleteMarker', $r['expired_marker'] ? 'true' : 'false') . '</Expiration>';
            }
            if (isset($r['noncurrent_days'])) {
                $body .= '<NoncurrentVersionExpiration>' . Xml::el('NoncurrentDays', $r['noncurrent_days'])
                    . (isset($r['newer_noncurrent']) ? Xml::el('NewerNoncurrentVersions', $r['newer_noncurrent']) : '')
                    . '</NoncurrentVersionExpiration>';
            }
            if (isset($r['abort_days'])) {
                $body .= '<AbortIncompleteMultipartUpload>' . Xml::el('DaysAfterInitiation', $r['abort_days']) . '</AbortIncompleteMultipartUpload>';
            }
            $out .= '<Rule>' . $body . '</Rule>';
        }
        return Xml::doc('LifecycleConfiguration', $out);
    }

    private static function tagsMatch(array $rule, ?string $tags): bool
    {
        return empty($rule['tags']) || Tags::match($rule['tags'], Tags::decode($tags));
    }

    private static function sizeMatches(array $rule, int $size): bool
    {
        return (!isset($rule['size_gt']) || $size > $rule['size_gt']) && (!isset($rule['size_lt']) || $size < $rule['size_lt']);
    }

    /**
     * Applies every enabled rule in every bucket.
     * $day is the length of a lifecycle "day" in seconds (86400; tests shorten it).
     * @return array{expired:int, noncurrent:int, markers:int, uploads:int, locked:int}
     */
    public static function run(Store $store, ?int $now = null, int $day = 86400): array
    {
        $now ??= time();
        $stats = ['expired' => 0, 'noncurrent' => 0, 'markers' => 0, 'uploads' => 0, 'locked' => 0];
        $db = $store->db;
        foreach ($store->buckets() as $b) {
            $rules = json_decode((string) ($b['lifecycle'] ?? ''), true);
            if (!is_array($rules)) {
                continue;
            }
            $name = $b['name'];
            foreach ($rules as $rule) {
                if (($rule['status'] ?? '') !== 'Enabled') {
                    continue;
                }
                $prefix = (string) ($rule['prefix'] ?? '');
                $hi = $prefix . "\xFF";

                // Current versions past their age or date.
                if (isset($rule['expire_days']) || (isset($rule['expire_date']) && $now >= $rule['expire_date'])) {
                    $cutoff = isset($rule['expire_days']) ? $now - $rule['expire_days'] * $day : PHP_INT_MAX;
                    $after = null;
                    do {
                        $rows = $after === null
                            ? $db->all('SELECT object_key, size, modified_at, tags FROM objects WHERE bucket = ? AND object_key >= ? AND object_key < ? ORDER BY object_key LIMIT 500', [$name, $prefix, $hi])
                            : $db->all('SELECT object_key, size, modified_at, tags FROM objects WHERE bucket = ? AND object_key > ? AND object_key < ? ORDER BY object_key LIMIT 500', [$name, $after, $hi]);
                        foreach ($rows as $o) {
                            $after = $o['object_key'];
                            if ((int) $o['modified_at'] <= $cutoff && self::sizeMatches($rule, (int) $o['size']) && self::tagsMatch($rule, $o['tags'])) {
                                // Unversioned: removed. Versioning: a delete marker is added and
                                // the data stays as a noncurrent version.
                                if ($store->delete($name, $o['object_key'])['deleted']) {
                                    $stats['expired']++;
                                }
                            }
                        }
                    } while (count($rows) === 500);
                }

                // Noncurrent versions (and noncurrent delete markers).
                if (isset($rule['noncurrent_days'])) {
                    $cutoff = $now - $rule['noncurrent_days'] * $day;
                    $keep = (int) ($rule['newer_noncurrent'] ?? 0);
                    $keys = $db->all(
                        'SELECT DISTINCT object_key FROM object_versions WHERE bucket = ? AND object_key >= ? AND object_key < ? AND noncurrent_at > 0 AND noncurrent_at <= ?',
                        [$name, $prefix, $hi, $cutoff]
                    );
                    foreach (array_column($keys, 'object_key') as $k) {
                        $nonc = array_slice($store->versionsOf($name, $k), 1);
                        $seen = 0;
                        foreach ($nonc as $v) {
                            $isMarker = (int) $v['is_delete_marker'] === 1;
                            if (!$isMarker && $seen++ < $keep) {
                                continue;
                            }
                            if ((int) $v['noncurrent_at'] === 0 || (int) $v['noncurrent_at'] > $cutoff
                                || (!$isMarker && (!self::sizeMatches($rule, (int) $v['size']) || !self::tagsMatch($rule, $v['tags'] ?? null)))) {
                                continue;
                            }
                            try {
                                $store->deleteVersion($name, $k, $v['version_id']);
                                $stats['noncurrent']++;
                            } catch (S3Error) {
                                $stats['locked']++;
                            }
                        }
                    }
                }

                // A delete marker that hides nothing any more.
                if (!empty($rule['expired_marker']) && empty($rule['tags'])) {
                    $rows = $db->all(
                        'SELECT object_key FROM object_versions WHERE bucket = ? AND object_key >= ? AND object_key < ?
                         GROUP BY object_key HAVING COUNT(*) = 1 AND MAX(is_delete_marker) = 1',
                        [$name, $prefix, $hi]
                    );
                    foreach (array_column($rows, 'object_key') as $k) {
                        $latest = $store->latest($name, $k);
                        if ($latest && (int) $latest['is_delete_marker'] === 1 && count($store->versionsOf($name, $k)) === 1) {
                            $store->deleteVersion($name, $k, $latest['version_id']);
                            $stats['markers']++;
                        }
                    }
                }

                // Abandoned multipart uploads.
                if (isset($rule['abort_days']) && empty($rule['tags'])) {
                    $old = $db->all(
                        'SELECT id FROM uploads WHERE bucket = ? AND object_key >= ? AND object_key < ? AND created_at <= ?',
                        [$name, $prefix, $hi, $now - $rule['abort_days'] * $day]
                    );
                    foreach ($old as $u) {
                        $store->abortUpload($u['id']);
                        $stats['uploads']++;
                    }
                }
            }
        }
        return $stats;
    }
}
