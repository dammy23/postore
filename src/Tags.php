<?php
declare(strict_types=1);

namespace S3Store;

/** Object and bucket tag sets: parsing, limits and XML, as on S3. */
final class Tags
{
    /** @return array<string,string> */
    public static function fromXml(string $body, int $max = 10): array
    {
        $root = Xml::parse($body);
        $sets = Xml::children($root, 'TagSet');
        if (!$sets) {
            throw new S3Error('MalformedXML', 'Tagging must contain a TagSet.');
        }
        $tags = [];
        foreach (Xml::children($sets[0], 'Tag') as $t) {
            $k = (string) Xml::text($t, 'Key');
            if (array_key_exists($k, $tags)) {
                throw new S3Error('InvalidTag', 'Cannot provide multiple Tags with the same key');
            }
            $tags[$k] = (string) Xml::text($t, 'Value');
        }
        return self::validate($tags, $max);
    }

    /** The x-amz-tagging header: a URL-encoded query string. @return array<string,string> */
    public static function fromHeader(?string $h): array
    {
        if ($h === null || $h === '') {
            return [];
        }
        $tags = [];
        foreach (explode('&', $h) as $pair) {
            if ($pair === '') {
                continue;
            }
            [$k, $v] = array_pad(explode('=', $pair, 2), 2, '');
            $k = rawurldecode(str_replace('+', ' ', $k));
            if (array_key_exists($k, $tags)) {
                throw new S3Error('InvalidTag', 'Cannot provide multiple Tags with the same key');
            }
            $tags[$k] = rawurldecode(str_replace('+', ' ', $v));
        }
        return self::validate($tags, 10);
    }

    /** @param array<string,string> $tags */
    public static function validate(array $tags, int $max): array
    {
        if (count($tags) > $max) {
            throw new S3Error('BadRequest', "Object tags cannot be greater than $max");
        }
        foreach ($tags as $k => $v) {
            $k = (string) $k;
            if ($k === '' || mb_strlen($k) > 128 || mb_strlen($v) > 256 || !mb_check_encoding($k . $v, 'UTF-8')
                || str_starts_with(strtolower($k), 'aws:')) {
                throw new S3Error('InvalidTag', 'The TagKey or TagValue you have provided is invalid.');
            }
        }
        return $tags;
    }

    /** Tags from a database row (JSON) or a request row (already an array). */
    public static function decode(array|string|null $json): array
    {
        $t = is_array($json) ? $json : json_decode((string) $json, true);
        return is_array($t) ? array_map('strval', $t) : [];
    }

    public static function encode(array $tags): ?string
    {
        return $tags ? (string) json_encode((object) $tags) : null;
    }

    public static function toXml(array $tags): string
    {
        $out = '';
        foreach ($tags as $k => $v) {
            $out .= '<Tag>' . Xml::el('Key', (string) $k) . Xml::el('Value', $v) . '</Tag>';
        }
        return Xml::doc('Tagging', '<TagSet>' . $out . '</TagSet>');
    }

    /** True when every tag in $want is on the object with the same value. */
    public static function match(array $want, array $have): bool
    {
        foreach ($want as $k => $v) {
            if (!array_key_exists($k, $have) || $have[$k] !== $v) {
                return false;
            }
        }
        return true;
    }

    /** Tag filters in lifecycle and replication rules (Filter/Tag or Filter/And/Tag). */
    public static function filterTags(\DOMElement $scope): array
    {
        $tags = [];
        foreach (Xml::children($scope, 'Tag') as $t) {
            $tags[(string) Xml::text($t, 'Key')] = (string) Xml::text($t, 'Value');
        }
        return $tags;
    }

    public static function filterXml(array $tags): string
    {
        $out = '';
        foreach ($tags as $k => $v) {
            $out .= '<Tag>' . Xml::el('Key', (string) $k) . Xml::el('Value', $v) . '</Tag>';
        }
        return $out;
    }
}
