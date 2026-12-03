<?php
declare(strict_types=1);

namespace S3Store;

final class App
{
    public static function run(): void
    {
        ini_set('display_errors', '0');
        ini_set('default_mimetype', '');
        // Otherwise PHP appends ";charset=UTF-8" to every text/* Content-Type it sends.
        ini_set('default_charset', '');
        ini_set('zlib.output_compression', '0');
        header_remove('X-Powered-By');
        if (function_exists('apache_setenv')) {
            @apache_setenv('no-gzip', '1');
        }
        try {
            $config = s3s_config();
            SigV4::$debug = (bool) $config['debug_signatures'];
            $request = Request::fromGlobals((bool) $config['trust_forwarded_proto'], $config['base_path'], (array) $config['trusted_proxies']);
            $store = new Store($config['data_dir'], $config);
        } catch (\Throwable $e) {
            error_log('[s3store] ' . $e);
            http_response_code(500);
            header('Content-Type: text/plain');
            echo "Server is not set up correctly. See the PHP error log.\n";
            return;
        }
        if (Metrics::handles($request->rawPath) && in_array($request->method, ['GET', 'HEAD'], true)) {
            Metrics::serve($store, $config, $request);
            return;
        }
        if ($config['console'] && ($request->rawPath === '/_console' || str_starts_with($request->rawPath, '/_console/'))) {
            (new Console\Console($store, $config, $request))->handle();
            return;
        }
        if ($config['console'] && $request->rawPath === '/' && $request->method === 'GET'
            && $request->header('authorization') === null && !$request->has('X-Amz-Algorithm')
            && str_contains((string) $request->header('accept'), 'text/html')) {
            // A browser visiting the root: send it to the console.
            header('Location: ' . $request->base . '/_console/');
            http_response_code(302);
            return;
        }
        (new Api($store, $config, $request))->handle();

        // Optional: push replication and event notifications right away instead of
        // waiting for cron. Only where the response can be finished first: PHP-FPM, or
        // LiteSpeed's LSAPI (litespeed_finish_request, PHP 7.2.18+). Other handlers (CGI,
        // suPHP, mod_fcgid, mod_php) leave it to the cron jobs.
        $finish = match (true) {
            function_exists('fastcgi_finish_request') => 'fastcgi_finish_request',
            function_exists('litespeed_finish_request') => 'litespeed_finish_request',
            default => null,
        };
        if ($finish !== null) {
            try {
                $write = in_array($request->method, ['PUT', 'POST', 'DELETE'], true);
                $repl = $config['replicate_after_request'] && $write && Replicator::pending($store);
                $notify = $config['notify_after_request'] && Notifier::pending($store);
                if ($repl || $notify) {
                    $finish();
                    $repl && Replicator::run($store, 20);
                    $notify && Notifier::run($store, 10);
                }
            } catch (\Throwable $e) {
                error_log('[s3store] after request: ' . $e->getMessage());
            }
        }
    }
}
