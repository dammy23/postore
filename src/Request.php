<?php
declare(strict_types=1);

namespace S3Store;

/** The incoming HTTP request, read from PHP globals without PHP's query/body mangling. */
final class Request
{
    public string $method;
    /** Raw (still percent-encoded) path exactly as the client sent it, including any install sub-folder. */
    public string $rawFullPath;
    /** Raw path relative to the install folder, always starting with '/'. */
    public string $rawPath;
    /** Install sub-folder, '' when served from a domain or subdomain root. */
    public string $base;
    public string $rawQuery;
    /** @var array<int, array{0:string,1:string}> decoded query pairs in arrival order */
    public array $queryPairs = [];
    /** @var array<string,string> first value of each query parameter */
    public array $query = [];
    /** @var array<string,string> lower-case header name => value */
    public array $headers = [];
    public string $host;
    public string $scheme;
    public string $clientIp;

    /**
     * @param bool $trustForwardedProto believe X-Forwarded-Proto from anyone
     * @param string[] $trustedProxies IPs and CIDR ranges of reverse proxies: when the
     *        request comes from one, the client IP is taken from X-Forwarded-For and the
     *        scheme from X-Forwarded-Proto
     */
    public static function fromGlobals(bool $trustForwardedProto = true, ?string $basePath = null, array $trustedProxies = []): self
    {
        $r = new self();
        $r->method = strtoupper($_SERVER['REQUEST_METHOD'] ?? 'GET');
        $uri = $_SERVER['REQUEST_URI'] ?? '/';
        $q = strpos($uri, '?');
        $r->rawFullPath = $q === false ? $uri : substr($uri, 0, $q);
        $r->rawQuery = $q === false ? '' : substr($uri, $q + 1);
        if ($r->rawFullPath === '') {
            $r->rawFullPath = '/';
        }

        $script = str_replace('\\', '/', dirname($_SERVER['SCRIPT_NAME'] ?? '/index.php'));
        $r->base = ($script === '/' || $script === '.') ? '' : rtrim($script, '/');
        if ($basePath !== null) {
            $r->base = rtrim($basePath, '/');
        }
        $r->rawPath = $r->rawFullPath;
        if ($r->base !== '' && strncmp($r->rawFullPath, $r->base, strlen($r->base)) === 0) {
            $r->rawPath = substr($r->rawFullPath, strlen($r->base));
        }
        if ($r->rawPath === '' || $r->rawPath[0] !== '/') {
            $r->rawPath = '/' . $r->rawPath;
        }

        foreach (self::parseQuery($r->rawQuery) as [$k, $v]) {
            $r->queryPairs[] = [$k, $v];
            if (!array_key_exists($k, $r->query)) {
                $r->query[$k] = $v;
            }
        }

        $h = [];
        if (function_exists('getallheaders')) {
            foreach ((array) getallheaders() as $k => $v) {
                $h[strtolower((string) $k)] = (string) $v;
            }
        }
        foreach ($_SERVER as $k => $v) {
            if (!is_string($v)) {
                continue;
            }
            if (strncmp($k, 'HTTP_', 5) === 0) {
                $name = strtolower(str_replace('_', '-', substr($k, 5)));
                $h[$name] ??= $v;
            }
        }
        if (isset($_SERVER['CONTENT_TYPE']) && $_SERVER['CONTENT_TYPE'] !== '') {
            $h['content-type'] ??= $_SERVER['CONTENT_TYPE'];
        }
        if (isset($_SERVER['CONTENT_LENGTH']) && $_SERVER['CONTENT_LENGTH'] !== '') {
            $h['content-length'] ??= $_SERVER['CONTENT_LENGTH'];
        }
        // Apache CGI/FPM strips Authorization; .htaccess passes it back in one of these.
        if (!isset($h['authorization']) || $h['authorization'] === '') {
            foreach (['HTTP_AUTHORIZATION', 'REDIRECT_HTTP_AUTHORIZATION', 'REDIRECT_REDIRECT_HTTP_AUTHORIZATION'] as $k) {
                if (!empty($_SERVER[$k])) {
                    $h['authorization'] = $_SERVER[$k];
                    break;
                }
            }
        }
        if (($h['authorization'] ?? null) === '') {
            unset($h['authorization']);
        }
        $r->headers = $h;
        $r->host = $h['host'] ?? ($_SERVER['SERVER_NAME'] ?? 'localhost');

        $remote = (string) ($_SERVER['REMOTE_ADDR'] ?? '');
        $viaProxy = $remote !== '' && self::trusted($remote, $trustedProxies);
        $https = (!empty($_SERVER['HTTPS']) && strtolower((string) $_SERVER['HTTPS']) !== 'off')
            || (($_SERVER['REQUEST_SCHEME'] ?? '') === 'https')
            || (($_SERVER['SERVER_PORT'] ?? '') === '443');
        if (($trustForwardedProto || $viaProxy) && isset($h['x-forwarded-proto'])) {
            $https = strtolower(trim(explode(',', $h['x-forwarded-proto'])[0])) === 'https';
        }
        $r->scheme = $https ? 'https' : 'http';
        $r->clientIp = $viaProxy ? self::forwardedFor($h['x-forwarded-for'] ?? '', $trustedProxies, $remote) : $remote;
        return $r;
    }

    /**
     * The client's address in X-Forwarded-For: the right-most entry that is not one of
     * our proxies. Entries further left were written by the client or by proxies we do
     * not trust, so they prove nothing. Falls back to the nearest proxy's address.
     */
    private static function forwardedFor(string $xff, array $proxies, string $remote): string
    {
        $ip = $remote;
        foreach (array_reverse(explode(',', $xff)) as $hop) {
            $hop = trim($hop);
            if (filter_var($hop, FILTER_VALIDATE_IP) === false) {
                break;
            }
            $ip = $hop;
            if (!self::trusted($hop, $proxies)) {
                break;
            }
        }
        return $ip;
    }

    /** @param string[] $proxies IP addresses and CIDR ranges */
    private static function trusted(string $ip, array $proxies): bool
    {
        foreach ($proxies as $p) {
            if (Policy::inCidr($ip, (string) $p)) {
                return true;
            }
        }
        return false;
    }

    /** @return array<int, array{0:string,1:string}> */
    public static function parseQuery(string $qs): array
    {
        $out = [];
        foreach (explode('&', $qs) as $part) {
            if ($part === '') {
                continue;
            }
            $kv = explode('=', $part, 2);
            $out[] = [urldecode($kv[0]), isset($kv[1]) ? urldecode($kv[1]) : ''];
        }
        return $out;
    }

    public function header(string $name): ?string
    {
        return $this->headers[strtolower($name)] ?? null;
    }

    public function has(string $param): bool
    {
        return array_key_exists($param, $this->query);
    }

    public function q(string $param, ?string $default = null): ?string
    {
        return $this->query[$param] ?? $default;
    }

    public function baseUrl(): string
    {
        return $this->scheme . '://' . $this->host . $this->base;
    }
}
