<?php
declare(strict_types=1);

namespace S3Store;

/**
 * IAM-style JSON policies on access keys, as MinIO and AWS write them:
 *
 *   {"Version": "2012-10-17", "Statement": [
 *     {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"], "Resource": ["arn:aws:s3:::photos/*"]},
 *     {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": "arn:aws:s3:::photos",
 *      "Condition": {"StringLike": {"s3:prefix": ["2024/*"]}}},
 *     {"Effect": "Deny", "Action": "s3:DeleteObject*", "Resource": "arn:aws:s3:::photos/*"}
 *   ]}
 *
 * A key with a policy may do only what the policy allows; an explicit Deny always
 * wins. The policy narrows the key's other limits (bucket list, read-only flag),
 * never widens them. Keys without a policy keep the simple bucket/read-only model.
 * Supported: Effect, Action/NotAction, Resource/NotResource with * and ? wildcards,
 * and conditions StringEquals, StringNotEquals, StringLike, StringNotLike, IpAddress
 * and NotIpAddress on s3:prefix, s3:delimiter, s3:max-keys, s3:ExistingObjectTag/<k>,
 * s3:RequestObjectTag/<k>, aws:SourceIp, aws:SecureTransport and aws:username.
 * Resources and condition values may use the variables ${aws:username} and
 * ${aws:userid} (both the key's access key), e.g. "arn:aws:s3:::home/${aws:username}/*".
 */
final class Policy
{
    /** Policy variables, and what they stand for in the request context. */
    private const VARIABLES = ['aws:username', 'aws:userid'];

    /** Throws on an invalid document. @return array normalised statements */
    public static function parse(string $json): array
    {
        $doc = json_decode($json, true);
        if (!is_array($doc) || !isset($doc['Statement'])) {
            throw new \InvalidArgumentException('A policy is a JSON object with a Statement list.');
        }
        $st = $doc['Statement'];
        if (isset($st['Effect'])) {
            $st = [$st];
        }
        $out = [];
        foreach ($st as $i => $s) {
            if (!is_array($s) || !in_array($s['Effect'] ?? '', ['Allow', 'Deny'], true)) {
                throw new \InvalidArgumentException("Statement $i needs Effect Allow or Deny.");
            }
            $n = ['Effect' => $s['Effect']];
            foreach (['Action', 'NotAction', 'Resource', 'NotResource'] as $f) {
                if (isset($s[$f])) {
                    $n[$f] = array_map('strval', (array) $s[$f]);
                }
            }
            if (!isset($n['Action']) && !isset($n['NotAction'])) {
                throw new \InvalidArgumentException("Statement $i needs an Action.");
            }
            if (!isset($n['Resource']) && !isset($n['NotResource'])) {
                throw new \InvalidArgumentException("Statement $i needs a Resource.");
            }
            if (isset($s['Principal']) || isset($s['NotPrincipal'])) {
                throw new \InvalidArgumentException("Statement $i: Principal is not used in key policies.");
            }
            $n['Condition'] = [];
            foreach ((array) ($s['Condition'] ?? []) as $op => $pairs) {
                if (!in_array($op, ['StringEquals', 'StringNotEquals', 'StringLike', 'StringNotLike', 'IpAddress', 'NotIpAddress', 'Bool'], true)) {
                    throw new \InvalidArgumentException("Statement $i: condition operator $op is not supported.");
                }
                foreach ((array) $pairs as $k => $v) {
                    $n['Condition'][$op][strtolower((string) $k)] = array_map(static fn ($x) => is_bool($x) ? ($x ? 'true' : 'false') : (string) $x, (array) $v);
                }
            }
            $out[] = $n;
        }
        return $out;
    }

    /**
     * Normalised JSON for storage, or throws. Stricter than evaluation: values that could
     * only ever fail to match (an unknown variable, a malformed IP range) are refused here,
     * so a mistake is reported when the policy is saved instead of quietly matching nothing.
     */
    public static function normalise(string $json): string
    {
        $st = self::parse($json);
        foreach ($st as $i => $s) {
            $values = array_merge($s['Resource'] ?? [], $s['NotResource'] ?? []);
            foreach ($s['Condition'] as $op => $pairs) {
                foreach ($pairs as $vals) {
                    if ($op === 'IpAddress' || $op === 'NotIpAddress') {
                        foreach ($vals as $cidr) {
                            if (!self::validCidr($cidr)) {
                                throw new \InvalidArgumentException("Statement $i: \"$cidr\" is not an IP address or CIDR range.");
                            }
                        }
                    } else {
                        array_push($values, ...$vals);
                    }
                }
            }
            foreach ($values as $v) {
                preg_match_all('/\$\{([^}]*)\}/', $v, $m);
                foreach ($m[1] as $var) {
                    if (!in_array(strtolower($var), self::VARIABLES, true)) {
                        throw new \InvalidArgumentException("Statement $i: the policy variable \${{$var}} is not supported; only \${aws:username} and \${aws:userid} are.");
                    }
                }
            }
        }
        return (string) json_encode(['Version' => '2012-10-17', 'Statement' => $st], JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT);
    }

    /** An IP address, or an address with a /prefix length that fits it. */
    public static function validCidr(string $cidr): bool
    {
        [$net, $bits] = array_pad(explode('/', $cidr, 2), 2, null);
        $a = @inet_pton((string) $net);
        if ($a === false) {
            return false;
        }
        return $bits === null || (ctype_digit($bits) && (int) $bits <= strlen($a) * 8);
    }

    /** $s with ${aws:username} and ${aws:userid} replaced from the request context. */
    private static function vars(string $s, array $ctx): string
    {
        if (!str_contains($s, '${')) {
            return $s;
        }
        return (string) preg_replace_callback('/\$\{([^}]*)\}/', static function (array $m) use ($ctx): string {
            $name = strtolower($m[1]);
            return in_array($name, self::VARIABLES, true) ? (string) ($ctx[$name] ?? '') : $m[0];
        }, $s);
    }

    /**
     * @param string $action   e.g. s3:GetObject
     * @param string $resource e.g. arn:aws:s3:::bucket/key
     * @param array<string,string> $ctx condition keys (lower case)
     */
    public static function allows(string $json, string $action, string $resource, array $ctx): bool
    {
        try {
            $st = self::parse($json);
        } catch (\InvalidArgumentException) {
            return false; // a broken policy grants nothing
        }
        $allowed = false;
        foreach ($st as $s) {
            if (!self::applies($s, $action, $resource, $ctx)) {
                continue;
            }
            if ($s['Effect'] === 'Deny') {
                return false;
            }
            $allowed = true;
        }
        return $allowed;
    }

    private static function applies(array $s, string $action, string $resource, array $ctx): bool
    {
        if (isset($s['Action']) && !self::any($s['Action'], $action, true)) {
            return false;
        }
        if (isset($s['NotAction']) && self::any($s['NotAction'], $action, true)) {
            return false;
        }
        $vars = static fn (array $patterns): array => array_map(static fn (string $p): string => self::vars($p, $ctx), $patterns);
        if (isset($s['Resource']) && !self::any($vars($s['Resource']), $resource, false)) {
            return false;
        }
        if (isset($s['NotResource']) && self::any($vars($s['NotResource']), $resource, false)) {
            return false;
        }
        foreach ($s['Condition'] as $op => $pairs) {
            foreach ($pairs as $k => $vals) {
                if (!self::condition($op, $ctx[$k] ?? null, str_starts_with($op, 'String') ? $vars($vals) : $vals)) {
                    return false;
                }
            }
        }
        return true;
    }

    private static function any(array $patterns, string $value, bool $ci): bool
    {
        foreach ($patterns as $p) {
            if (self::glob($p, $value, $ci)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Wildcard match: * is any run of bytes, ? any one byte. A plain loop rather than a
     * regular expression, which can give up on a long key (PCRE's backtracking limit)
     * and so let a Deny statement silently not apply. It backtracks only to the last *,
     * so even many stars stay quick.
     */
    public static function glob(string $pattern, string $value, bool $ci = false): bool
    {
        if ($pattern === '*') {
            return true;
        }
        if ($ci) {
            $pattern = strtolower($pattern);
            $value = strtolower($value);
        }
        $pl = strlen($pattern);
        $vl = strlen($value);
        $p = $v = 0;
        $star = -1; // position of the last * seen in the pattern
        $mark = 0;  // where in the value that * started matching
        while ($v < $vl) {
            if ($p < $pl && ($pattern[$p] === '?' || $pattern[$p] === $value[$v])) {
                $p++;
                $v++;
            } elseif ($p < $pl && $pattern[$p] === '*') {
                $star = $p++;
                $mark = $v;
            } elseif ($star >= 0) {
                $p = $star + 1; // let the last * take one more byte
                $v = ++$mark;
            } else {
                return false;
            }
        }
        while ($p < $pl && $pattern[$p] === '*') {
            $p++;
        }
        return $p === $pl;
    }

    private static function condition(string $op, ?string $have, array $vals): bool
    {
        switch ($op) {
            case 'StringEquals':
                return $have !== null && in_array($have, $vals, true);
            case 'StringNotEquals':
                return $have === null || !in_array($have, $vals, true);
            case 'StringLike':
                return $have !== null && self::any($vals, $have, false);
            case 'StringNotLike':
                return $have === null || !self::any($vals, $have, false);
            case 'Bool':
                return $have !== null && in_array(strtolower($have), array_map('strtolower', $vals), true);
            case 'IpAddress':
            case 'NotIpAddress':
                $in = false;
                foreach ($vals as $cidr) {
                    $in = $in || ($have !== null && self::inCidr($have, $cidr));
                }
                return $op === 'IpAddress' ? $in : !$in;
        }
        return false;
    }

    public static function inCidr(string $ip, string $cidr): bool
    {
        [$net, $bits] = array_pad(explode('/', $cidr, 2), 2, null);
        $a = @inet_pton($ip);
        $b = @inet_pton((string) $net);
        if ($a === false || $b === false || strlen($a) !== strlen($b)) {
            return false;
        }
        $bits = $bits === null ? strlen($a) * 8 : (int) $bits;
        $bytes = intdiv($bits, 8);
        if (substr($a, 0, $bytes) !== substr($b, 0, $bytes)) {
            return false;
        }
        $rem = $bits % 8;
        if ($rem === 0) {
            return true;
        }
        $mask = (0xFF << (8 - $rem)) & 0xFF;
        return (ord($a[$bytes]) & $mask) === (ord($b[$bytes]) & $mask);
    }
}
