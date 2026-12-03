<?php
declare(strict_types=1);

namespace S3Store\Console;

use S3Store\Audit;
use S3Store\Crypto;
use S3Store\Notifier;
use S3Store\Policy;
use S3Store\Replicator;
use S3Store\Scrub;
use S3Store\Tags;
use S3Store\Request;
use S3Store\S3Error;
use S3Store\SigV4;
use S3Store\Store;

/** Web console at /_console: buckets, object browser, share links and access keys. */
final class Console
{
    private ?array $key = null;
    private string $url;

    public function __construct(private Store $store, private array $config, private Request $r)
    {
        $this->url = $r->base . '/_console';
    }

    /**
     * Form fields written to the audit log for each console POST. Secrets (secret keys,
     * webhook tokens and URLs, the CSRF token) and long documents (policies) are left out.
     */
    private const AUDIT_FIELDS = ['b', 'k', 'v', 'p', 'prefix', 'name', 'status', 'id', 'ak', 'suffix', 'role', 'region',
        'mode', 'days', 'enable', 'on', 'acl', 'buckets', 'bucket', 'existing', 'deletes', 'lock', 'expires',
        'access_key', 'target_ak', 'keys', 'ev', 'tags', 'confirm'];

    public function handle(): void
    {
        $sub = substr($this->r->rawPath, strlen('/_console'));
        $sub = '/' . trim($sub, '/');

        if ($sub === '/assets/app.css' || $sub === '/assets/app.js') {
            $this->asset(basename($sub));
            return;
        }

        $this->securityHeaders();
        $this->startSession();

        $error = '';
        try {
            if ($sub === '/login') {
                $this->r->method === 'POST' ? $this->doLogin() : $this->loginPage();
                return;
            }
            if (!$this->authenticate()) {
                if ($this->r->method === 'GET' && !str_starts_with($sub, '/api/')) {
                    $this->redirect('/login');
                } else {
                    $this->json(401, ['error' => 'Your session has ended. Sign in again.']);
                }
                return;
            }
            if ($this->r->method === 'POST') {
                $this->checkCsrf();
            }
            $route = $this->r->method . ' ' . $sub;
            match ($route) {
                'GET /' => $this->redirect('/buckets'),
                'POST /logout' => $this->logout(),
                'GET /buckets' => $this->bucketsPage(),
                'POST /buckets/create' => $this->createBucket(),
                'POST /buckets/delete' => $this->deleteBucket(),
                'POST /buckets/policy' => $this->setPolicy(),
                'GET /settings' => $this->settingsPage(),
                'POST /settings/versioning' => $this->setVersioning(),
                'POST /settings/lock' => $this->setLock(),
                'POST /settings/encryption' => $this->setEncryption(),
                'POST /settings/lifecycle/add' => $this->addLifecycleRule(),
                'POST /settings/lifecycle/delete' => $this->deleteLifecycleRule(),
                'POST /settings/replication/add' => $this->addReplication(),
                'POST /settings/replication/delete' => $this->deleteReplication(),
                'POST /settings/notify/add' => $this->addNotification(),
                'POST /settings/notify/delete' => $this->deleteNotification(),
                'POST /settings/tags' => $this->setBucketTags(),
                'POST /object/tags' => $this->setObjectTags(),
                'POST /keys/policy' => $this->setKeyPolicy(),
                'POST /object/version-delete' => $this->deleteVersion(),
                'POST /object/legal-hold' => $this->setLegalHold(),
                'GET /browse' => $this->browsePage(),
                'POST /browse/mkdir' => $this->mkdir(),
                'POST /browse/delete' => $this->deleteObjects(),
                'GET /object' => $this->objectPage(),
                'POST /object/acl' => $this->setAcl(),
                'POST /object/share' => $this->share(),
                'GET /download' => $this->download(),
                'POST /api/presign-upload' => $this->presignUpload(),
                'GET /keys' => $this->keysPage(),
                'POST /keys/create' => $this->createKey(),
                'POST /keys/toggle' => $this->toggleKey(),
                'POST /keys/delete' => $this->deleteKey(),
                'GET /server' => $this->serverPage(),
                default => $this->notFound(),
            };
        } catch (S3Error $e) {
            $error = $e->s3Code;
            $this->flash('error', $e->getMessage());
            // A failed page load must not bounce back to itself.
            $this->r->method === 'GET' ? $this->redirect('/buckets') : $this->back();
        } catch (\Throwable $e) {
            $error = 'InternalError';
            error_log('[s3store console] ' . $e);
            http_response_code(500);
            $this->page('Error', '<div class="card"><h2>Something went wrong</h2><p>The error was written to the PHP error log.</p></div>');
        } finally {
            if ($this->r->method === 'POST') {
                $this->audit($sub, $error);
            }
        }
    }

    /** One audit log line for a console POST: who, which form, the safe fields, the result. */
    private function audit(string $sub, string $error): void
    {
        if (empty($this->config['audit_log'])) {
            return;
        }
        $fields = [];
        foreach (self::AUDIT_FIELDS as $f) {
            if (!isset($_POST[$f])) {
                continue;
            }
            $v = $_POST[$f];
            $fields[$f] = is_array($v)
                ? array_map(static fn ($x): string => is_string($x) ? substr($x, 0, 1024) : '', array_slice($v, 0, 100))
                : substr((string) $v, 0, 1024);
        }
        Audit::log($this->config, [
            'time' => gmdate('Y-m-d\TH:i:s\Z'), 'source' => 'console', 'api' => 'console' . $sub,
            'method' => 'POST', 'path' => $this->r->rawPath, 'status' => http_response_code() ?: 200, 'error' => $error,
            'accessKey' => (string) ($this->key['access_key'] ?? ''), 'remoteHost' => $this->r->clientIp,
            'userAgent' => (string) $this->r->header('user-agent'), 'fields' => $fields,
        ]);
    }

    // ------------------------------------------------------------ plumbing

    private function securityHeaders(): void
    {
        header("Content-Security-Policy: default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'");
        header('X-Content-Type-Options: nosniff');
        header('X-Frame-Options: DENY');
        header('Referrer-Policy: same-origin');
        header('Cache-Control: no-store');
    }

    private function startSession(): void
    {
        ini_set('session.use_strict_mode', '1');
        ini_set('session.use_only_cookies', '1');
        session_name('s3console');
        session_set_cookie_params([
            'lifetime' => 0,
            'path' => $this->url . '/',
            'secure' => $this->r->scheme === 'https',
            'httponly' => true,
            'samesite' => 'Strict',
        ]);
        session_start();
        if (empty($_SESSION['csrf'])) {
            $_SESSION['csrf'] = bin2hex(random_bytes(32));
        }
    }

    private function authenticate(): bool
    {
        $ak = $_SESSION['ak'] ?? null;
        $at = $_SESSION['at'] ?? 0;
        if (!is_string($ak) || time() - $at > 12 * 3600) {
            return false;
        }
        $key = $this->store->accessKey($ak);
        if (!$key || !(int) $key['is_admin']) {
            return false;
        }
        $this->key = $key;
        return true;
    }

    private function checkCsrf(): void
    {
        $token = $_POST['_csrf'] ?? ($this->r->header('x-csrf-token') ?? '');
        $origin = $this->r->header('origin');
        if ($origin !== null && $origin !== 'null' && parse_url($origin, PHP_URL_HOST) !== parse_url('//' . $this->r->host, PHP_URL_HOST)) {
            $this->deny();
        }
        if (!is_string($token) || !hash_equals($_SESSION['csrf'], $token)) {
            $this->deny();
        }
    }

    private function deny(): never
    {
        http_response_code(403);
        header('Content-Type: text/plain; charset=utf-8');
        echo "The form expired. Go back, reload the page and try again.\n";
        exit;
    }

    private function asset(string $name): void
    {
        $file = __DIR__ . '/assets/' . $name;
        header('Content-Type: ' . (str_ends_with($name, '.css') ? 'text/css' : 'text/javascript') . '; charset=utf-8');
        header('Cache-Control: public, max-age=3600');
        header('X-Content-Type-Options: nosniff');
        header('Content-Length: ' . filesize($file));
        readfile($file);
    }

    private function redirect(string $to): void
    {
        header('Location: ' . $this->url . $to, true, 303);
    }

    private function back(): void
    {
        $ref = $this->r->header('referer');
        $prefix = $this->r->baseUrl() . '/_console';
        if ($ref !== null && str_starts_with($ref, $prefix)) {
            header('Location: ' . $ref, true, 303);
            return;
        }
        $this->redirect('/buckets');
    }

    private function json(int $status, array $data): void
    {
        http_response_code($status);
        header('Content-Type: application/json');
        echo json_encode($data, JSON_UNESCAPED_SLASHES);
    }

    private function flash(string $type, string $msg): void
    {
        $_SESSION['flash'][] = [$type, $msg];
    }

    private function notFound(): void
    {
        http_response_code(404);
        $this->page('Not found', '<div class="card"><h2>Page not found</h2></div>');
    }

    private function post(string $name): string
    {
        $v = $_POST[$name] ?? '';
        return is_string($v) ? $v : '';
    }

    private function q(string $name): string
    {
        return (string) ($this->r->query[$name] ?? '');
    }

    private static function h(string|int|float|null $s): string
    {
        return htmlspecialchars((string) $s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    }

    private static function bytes(int|float $n): string
    {
        $units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
        $i = 0;
        while ($n >= 1024 && $i < count($units) - 1) {
            $n /= 1024;
            $i++;
        }
        return ($i === 0 ? (string) $n : number_format($n, 1)) . ' ' . $units[$i];
    }

    private static function when(int $ts): string
    {
        return gmdate('j M Y, H:i', $ts) . ' UTC';
    }

    private function link(string $path, array $query = []): string
    {
        return self::h($this->url . $path . ($query ? '?' . http_build_query($query, '', '&', PHP_QUERY_RFC3986) : ''));
    }

    private function csrfField(): string
    {
        return '<input type="hidden" name="_csrf" value="' . self::h($_SESSION['csrf']) . '">';
    }

    private function bucketOrFail(string $name): array
    {
        $b = $this->store->bucket($name);
        if (!$b) {
            throw new S3Error('NoSuchBucket', 'That bucket does not exist.');
        }
        return $b;
    }

    private function presign(string $method, string $bucket, string $key, int $expires, array $extra = []): string
    {
        return SigV4::presign(
            $method,
            $this->r->baseUrl(),
            '/' . $bucket . '/' . $key,
            $this->key['access_key'],
            $this->key['secret_key'],
            $this->config['region'],
            $expires,
            $extra
        );
    }

    // ---------------------------------------------------------------- layout

    private function page(string $title, string $body, string $active = ''): void
    {
        header('Content-Type: text/html; charset=utf-8');
        $flash = '';
        foreach ($_SESSION['flash'] ?? [] as [$type, $msg]) {
            $flash .= '<div class="flash flash-' . self::h($type) . '" role="status">' . self::h($msg) . '</div>';
        }
        unset($_SESSION['flash']);
        $nav = '';
        if ($this->key) {
            $items = ['buckets' => ['Buckets', '/buckets'], 'keys' => ['Access keys', '/keys'], 'server' => ['Server', '/server']];
            foreach ($items as $id => [$label, $path]) {
                $cur = $id === $active ? ' aria-current="page"' : '';
                $nav .= '<a href="' . $this->link($path) . '"' . $cur . '>' . $label . '</a>';
            }
            $nav = '<nav class="side-nav">' . $nav . '</nav>'
                . '<form method="post" action="' . $this->link('/logout') . '" class="side-foot">' . $this->csrfField()
                . '<span class="who">' . self::h($this->key['name'] ?: $this->key['access_key']) . '</span>'
                . '<button class="btn btn-ghost btn-sm">Sign out</button></form>';
        }
        // Version stamp, so browsers fetch the new file after an upgrade.
        $v = substr(md5(S3S_VERSION . @filemtime(__DIR__ . '/assets/app.css') . @filemtime(__DIR__ . '/assets/app.js')), 0, 8);
        $css = $this->link('/assets/app.css', ['v' => $v]);
        $js = $this->link('/assets/app.js', ['v' => $v]);
        $csrf = self::h($_SESSION['csrf'] ?? '');
        $t = self::h($title);
        $home = $this->link('/buckets');
        echo <<<HTML
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="csrf" content="$csrf">
<title>$t · Object Store</title>
<link rel="stylesheet" href="$css">
</head>
<body>
<div class="shell">
  <aside class="side">
    <a class="brand" href="$home"><span class="brand-mark" aria-hidden="true"></span>Object Store</a>
    $nav
  </aside>
  <main class="main">
    $flash
    $body
  </main>
</div>
<script src="$js"></script>
</body>
</html>
HTML;
    }

    // ----------------------------------------------------------------- login

    private function loginPage(string $error = ''): void
    {
        header('Content-Type: text/html; charset=utf-8');
        $css = $this->link('/assets/app.css');
        $action = $this->link('/login');
        $csrf = $this->csrfField();
        $err = $error !== '' ? '<div class="flash flash-error" role="alert">' . self::h($error) . '</div>' : '';
        echo <<<HTML
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sign in · Object Store</title>
<link rel="stylesheet" href="$css">
</head>
<body class="login-body">
<main class="login">
  <h1><span class="brand-mark" aria-hidden="true"></span>Object Store</h1>
  <p class="muted">Sign in with an admin access key.</p>
  $err
  <form method="post" action="$action" class="stack">
    $csrf
    <label>Access key<input name="access_key" autocomplete="username" required autofocus spellcheck="false"></label>
    <label>Secret key<input name="secret_key" type="password" autocomplete="current-password" required></label>
    <button class="btn btn-primary">Sign in</button>
  </form>
</main>
</body>
</html>
HTML;
    }

    private function doLogin(): void
    {
        $this->checkCsrf();
        $db = $this->store->db;
        $ip = $this->r->clientIp;
        $window = (int) $this->config['login_window'];
        $maxTries = (int) $this->config['login_max_attempts'];
        $row = $db->one('SELECT * FROM login_attempts WHERE ip = ?', [$ip]);
        if ($row && time() - (int) $row['first_at'] > $window) {
            $db->run('DELETE FROM login_attempts WHERE ip = ?', [$ip]);
            $row = null;
        }
        if ($row && (int) $row['failures'] >= $maxTries) {
            http_response_code(429);
            $this->loginPage('Too many failed attempts. Try again in ' . max(1, (int) ceil(($window - (time() - (int) $row['first_at'])) / 60)) . ' minutes.');
            return;
        }
        $ak = trim($this->post('access_key'));
        $sk = $this->post('secret_key');
        $key = $ak !== '' ? $this->store->accessKey($ak) : null;
        $ok = $key && (int) $key['is_admin'] === 1 && hash_equals($key['secret_key'], $sk);
        if (!$ok) {
            if ($row) {
                $db->run('UPDATE login_attempts SET failures = failures + 1 WHERE ip = ?', [$ip]);
            } else {
                $db->run('REPLACE INTO login_attempts (ip, failures, first_at) VALUES (?, 1, ?)', [$ip, time()]);
            }
            usleep(random_int(200000, 500000));
            http_response_code(401);
            $this->loginPage('Those keys are wrong, or the key is not an admin key.');
            return;
        }
        $db->run('DELETE FROM login_attempts WHERE ip = ?', [$ip]);
        session_regenerate_id(true);
        $_SESSION['ak'] = $key['access_key'];
        $_SESSION['at'] = time();
        $_SESSION['csrf'] = bin2hex(random_bytes(32));
        $this->redirect('/buckets');
    }

    private function logout(): void
    {
        $_SESSION = [];
        session_destroy();
        $this->redirect('/login');
    }

    // --------------------------------------------------------------- buckets

    private function bucketsPage(): void
    {
        $stats = $this->store->bucketStats();
        $rows = '';
        $csrf = $this->csrfField();
        $policyLabels = ['none' => 'Private', 'download' => 'Public download', 'readonly' => 'Public download and list'];
        foreach ($this->store->buckets() as $b) {
            $s = $stats[$b['name']] ?? ['objects' => 0, 'bytes' => 0];
            $name = self::h($b['name']);
            $opts = '';
            foreach ($policyLabels as $v => $label) {
                $opts .= '<option value="' . $v . '"' . ($b['policy'] === $v ? ' selected' : '') . '>' . $label . '</option>';
            }
            $rows .= '<tr>'
                . '<td><a class="strong" href="' . $this->link('/browse', ['b' => $b['name']]) . '">' . $name . '</a>'
                . ($b['versioning'] === 'Enabled' ? ' <span class="badge">Versioned</span>' : '')
                . ((int) $b['lock_enabled'] === 1 ? ' <span class="badge">Locked</span>' : '')
                . ($b['encryption'] !== '' ? ' <span class="badge">Encrypted</span>' : '') . '</td>'
                . '<td class="num">' . number_format($s['objects']) . '</td>'
                . '<td class="num">' . self::bytes($s['bytes']) . '</td>'
                . '<td><form method="post" action="' . $this->link('/buckets/policy') . '" class="inline auto-submit">' . $csrf
                . '<input type="hidden" name="name" value="' . $name . '">'
                . '<label class="sr-only" for="pol-' . $name . '">Access for ' . $name . '</label>'
                . '<select id="pol-' . $name . '" name="policy">' . $opts . '</select>'
                . '<button class="btn btn-sm no-js-only">Save</button></form></td>'
                . '<td>' . self::when((int) $b['created_at']) . '</td>'
                . '<td class="actions"><a class="btn btn-sm" href="' . $this->link('/settings', ['b' => $b['name']]) . '">Settings</a> '
                . '<form method="post" action="' . $this->link('/buckets/delete') . '" class="inline" data-confirm-type="' . $name . '">' . $csrf
                . '<input type="hidden" name="name" value="' . $name . '"><input type="hidden" name="confirm" value="">'
                . '<button class="btn btn-sm btn-danger-ghost">Delete</button></form></td>'
                . '</tr>';
        }
        $table = $rows === ''
            ? '<div class="empty"><p>No buckets yet. A bucket is a top-level folder that holds objects.</p></div>'
            : '<div class="table-wrap"><table><thead><tr><th>Name</th><th class="num">Objects</th><th class="num">Size</th><th>Anonymous access</th><th>Created</th><th><span class="sr-only">Actions</span></th></tr></thead><tbody>' . $rows . '</tbody></table></div>';
        $action = $this->link('/buckets/create');
        $body = <<<HTML
<header class="page-head">
  <h1>Buckets</h1>
  <form method="post" action="$action" class="inline create-form">
    $csrf
    <label class="sr-only" for="new-bucket">New bucket name</label>
    <input id="new-bucket" name="name" placeholder="new-bucket-name" pattern="[a-z0-9][a-z0-9.\-]{1,61}[a-z0-9]" title="3 to 63 characters: lowercase letters, numbers, dots and hyphens" required spellcheck="false">
    <label class="check-label"><input type="checkbox" name="lock" value="1"> Object lock</label>
    <button class="btn btn-primary">Create bucket</button>
  </form>
</header>
$table
<p class="hint">Deleting a bucket also deletes every object and every older version in it. You will be asked to type the bucket name. Versions under object lock cannot be deleted, so a bucket that holds them cannot be deleted either.</p>
HTML;
        $this->page('Buckets', $body, 'buckets');
    }

    private function createBucket(): void
    {
        $name = strtolower(trim($this->post('name')));
        $this->store->createBucket($name, $this->post('lock') === '1');
        $this->flash('ok', "Created bucket $name.");
        $this->redirect('/buckets');
    }

    private function deleteBucket(): void
    {
        $name = $this->post('name');
        $this->bucketOrFail($name);
        if ($this->post('confirm') !== $name) {
            $this->flash('error', 'The bucket was not deleted because the name you typed did not match.');
            $this->redirect('/buckets');
            return;
        }
        @set_time_limit(0);
        $res = $this->store->purgePrefix($name, '');
        if ($res['locked'] > 0) {
            $this->flash('error', "Deleted {$res['removed']} versions, but {$res['locked']} are under object lock or legal hold, so the bucket was kept.");
            $this->redirect('/buckets');
            return;
        }
        $this->store->deleteBucket($name);
        $this->flash('ok', "Deleted bucket $name and {$res['removed']} objects and versions.");
        $this->redirect('/buckets');
    }

    private function setPolicy(): void
    {
        $name = $this->post('name');
        $this->bucketOrFail($name);
        $policy = $this->post('policy');
        if (!in_array($policy, ['none', 'download', 'readonly'], true)) {
            throw new S3Error('InvalidArgument', 'Unknown access setting.');
        }
        $this->store->setPolicy($name, $policy);
        $this->flash('ok', "Updated anonymous access for $name.");
        $this->redirect('/buckets');
    }

    // -------------------------------------------------------------- settings

    private function settingsRedirect(string $bucket): void
    {
        header('Location: ' . $this->url . '/settings?' . http_build_query(['b' => $bucket], '', '&', PHP_QUERY_RFC3986), true, 303);
    }

    private function settingsPage(): void
    {
        $bucket = $this->q('b');
        $b = $this->bucketOrFail($bucket);
        $csrf = $this->csrfField();
        $hb = self::h($bucket);
        $stats = $this->store->bucketStats()[$bucket] ?? ['objects' => 0, 'bytes' => 0, 'versions' => 0, 'version_bytes' => 0];
        $crumbs = '<nav class="crumbs" aria-label="Location"><a href="' . $this->link('/buckets') . '">Buckets</a><span aria-hidden="true">/</span>'
            . '<a href="' . $this->link('/browse', ['b' => $bucket]) . '">' . $hb . '</a><span aria-hidden="true">/</span><span>Settings</span></nav>';

        // Versioning
        $vs = $b['versioning'];
        $vText = $vs === 'Enabled' ? 'On. Overwritten and deleted objects are kept as older versions.'
            : ($vs === 'Suspended' ? 'Suspended. Existing versions are kept; new writes replace the current version.' : 'Off. Overwrites and deletes are permanent.');
        $vText .= ' Older versions: ' . number_format((int) ($stats['versions'] ?? 0)) . ' (' . self::bytes((int) ($stats['version_bytes'] ?? 0)) . ').';
        $vAction = $this->link('/settings/versioning');
        $vBtn = '';
        if ($vs !== 'Enabled') {
            $vBtn = '<button class="btn" name="status" value="Enabled">Turn on versioning</button>';
        } elseif ((int) $b['lock_enabled'] !== 1 && !$this->store->replicationRules($b)) {
            $vBtn = '<button class="btn" name="status" value="Suspended">Suspend versioning</button>';
        }
        $versioning = '<section class="card"><h2>Versioning</h2><p>' . self::h($vText) . '</p>'
            . ($vBtn !== '' ? '<form method="post" action="' . $vAction . '" class="inline">' . $csrf . '<input type="hidden" name="b" value="' . $hb . '">' . $vBtn . '</form>' : '')
            . '</section>';

        // Object lock
        $lAction = $this->link('/settings/lock');
        if ((int) $b['lock_enabled'] === 1) {
            $cfg = json_decode((string) $b['lock_config'], true);
            $curMode = is_array($cfg) ? (string) ($cfg['mode'] ?? '') : '';
            $curDays = is_array($cfg) && isset($cfg['mode']) ? (isset($cfg['years']) ? (int) $cfg['years'] * 365 : (int) $cfg['days']) : 30;
            $sel = fn (string $v) => $curMode === $v ? ' selected' : '';
            $maxDays = $this->store->maxLockDays() ?: 36500;
            $modeOpts ='<option value=""' . $sel('') . '>No default</option><option value="GOVERNANCE"' . $sel('GOVERNANCE') . '>Governance</option><option value="COMPLIANCE"' . $sel('COMPLIANCE') . '>Compliance</option>';
            $cur = is_array($cfg) && isset($cfg['mode'])
                ? self::h(ucfirst(strtolower($cfg['mode']))) . ' mode, ' . (isset($cfg['years']) ? (int) $cfg['years'] . ' years' : (int) $cfg['days'] . ' days')
                : 'None';
            $lock = <<<HTML
<section class="card"><h2>Object lock</h2>
<p>On. Versions under retention or legal hold cannot be deleted or overwritten in place. Object lock cannot be turned off.</p>
<dl class="props"><dt>Default retention</dt><dd>$cur</dd></dl>
<form method="post" action="$lAction" class="inline">$csrf<input type="hidden" name="b" value="$hb">
<label for="lmode">Mode</label><select id="lmode" name="mode">$modeOpts</select>
<label for="ldays">Days</label><input id="ldays" name="days" type="number" min="1" max="$maxDays" value="$curDays" class="w-num">
<button class="btn">Save default retention</button></form>
<p class="hint">Governance: an administrator key can still remove retention early. Compliance: nobody can shorten it through this server.
Anyone with access to the hosting account's files can still delete data, so this is protection against mistakes and stolen keys, not a legal WORM guarantee.</p>
</section>
HTML;
        } else {
            $lock = '<section class="card"><h2>Object lock</h2><p>Off.</p>'
                . ($vs === 'Enabled'
                    ? '<form method="post" action="' . $lAction . '" class="inline" data-confirm="Turn on object lock? It cannot be turned off again.">' . $csrf
                      . '<input type="hidden" name="b" value="' . $hb . '"><input type="hidden" name="enable" value="1"><button class="btn">Turn on object lock</button></form>'
                    : '<p class="hint">Turn on versioning first.</p>')
                . '</section>';
        }

        // Encryption
        $eAction = $this->link('/settings/encryption');
        $keyOk = is_file((string) $this->config['master_key_file']);
        $encOn = $b['encryption'] === 'AES256';
        $encryption = '<section class="card"><h2>Encryption</h2><p>'
            . ($encOn ? 'On. New objects are encrypted with AES-256 before they are written to disk.' : 'Off. New objects are stored as they are.')
            . ' Existing objects keep the setting they were written with.</p>'
            . ($keyOk || $encOn
                ? '<form method="post" action="' . $eAction . '" class="inline">' . $csrf . '<input type="hidden" name="b" value="' . $hb . '">'
                  . '<button class="btn" name="on" value="' . ($encOn ? '0' : '1') . '">' . ($encOn ? 'Turn off encryption' : 'Turn on encryption') . '</button></form>'
                : '<p class="hint">The encryption master key file is missing. Run <span class="mono">php bin/s3store.php install</span> to create it.</p>')
            . '<p class="hint">The master key is a file on this server, so encryption protects copies of the data (backups, a stolen disk), not a compromised hosting account. Back the key up separately: without it, encrypted objects cannot be read.</p></section>';

        // Lifecycle
        $rules = json_decode((string) ($b['lifecycle'] ?? ''), true) ?: [];
        $lr = '';
        $ldel = $this->link('/settings/lifecycle/delete');
        foreach ($rules as $r) {
            $acts = [];
            if (isset($r['expire_days'])) {
                $acts[] = 'expire after ' . $r['expire_days'] . ' days';
            }
            if (isset($r['expire_date'])) {
                $acts[] = 'expire on ' . gmdate('j M Y', (int) $r['expire_date']);
            }
            if (!empty($r['expired_marker'])) {
                $acts[] = 'remove leftover delete markers';
            }
            if (isset($r['noncurrent_days'])) {
                $acts[] = 'delete older versions after ' . $r['noncurrent_days'] . ' days' . (isset($r['newer_noncurrent']) ? ' (keep ' . $r['newer_noncurrent'] . ')' : '');
            }
            if (isset($r['abort_days'])) {
                $acts[] = 'abort uploads after ' . $r['abort_days'] . ' days';
            }
            $lr .= '<tr><td>' . self::h($r['id']) . '</td><td class="mono">' . self::h($r['prefix'] === '' ? '(all)' : $r['prefix']) . '</td><td>'
                . self::h(implode(', ', $acts)) . ($r['status'] !== 'Enabled' ? ' (disabled)' : '') . '</td>'
                . '<td class="actions"><form method="post" action="' . $ldel . '" class="inline">' . $csrf . '<input type="hidden" name="b" value="' . $hb . '">'
                . '<input type="hidden" name="id" value="' . self::h($r['id']) . '"><button class="btn btn-sm btn-danger-ghost">Remove</button></form></td></tr>';
        }
        $ltable = $lr === '' ? '<p>No rules.</p>' : '<div class="table-wrap"><table><thead><tr><th>Rule</th><th>Prefix</th><th>Actions</th><th><span class="sr-only">Remove</span></th></tr></thead><tbody>' . $lr . '</tbody></table></div>';
        $ladd = $this->link('/settings/lifecycle/add');
        $lifecycle = <<<HTML
<section class="card"><h2>Lifecycle rules</h2>
$ltable
<form method="post" action="$ladd" class="stack-form">$csrf<input type="hidden" name="b" value="$hb">
<label for="lc-prefix">Prefix (empty for the whole bucket)</label><input id="lc-prefix" name="prefix" spellcheck="false">
<label for="lc-exp">Expire current objects after (days)</label><input id="lc-exp" name="expire" type="number" min="1" class="w-num">
<label for="lc-nc">Delete older versions after (days)</label><input id="lc-nc" name="noncurrent" type="number" min="1" class="w-num">
<label for="lc-ab">Abort unfinished uploads after (days)</label><input id="lc-ab" name="abort" type="number" min="1" class="w-num">
<button class="btn">Add rule</button></form>
<p class="hint">Rules run from the daily cron job (<span class="mono">php bin/s3store.php gc</span> or <span class="mono">lifecycle</span>). In a versioned bucket, expiring an object adds a delete marker; the data goes when its older version expires.</p>
</section>
HTML;

        // Replication
        $repl = json_decode((string) ($b['replication'] ?? ''), true) ?: ['rules' => []];
        $rr = '';
        $rdel = $this->link('/settings/replication/delete');
        foreach ($repl['rules'] as $r) {
            $t = Replicator::target($this->store, $r['target']);
            $q = $this->store->db->one('SELECT COUNT(*) AS n, MAX(last_error) AS e FROM repl_queue WHERE bucket = ? AND target = ?', [$bucket, $r['target']]);
            $rr .= '<tr><td class="mono">' . self::h($t ? $t['endpoint'] . '/' . $t['bucket'] : 'missing target ' . $r['target']) . '</td>'
                . '<td class="mono">' . self::h($r['prefix'] === '' ? '(all)' : $r['prefix']) . '</td>'
                . '<td>' . ($r['delete_marker'] ? 'Yes' : 'No') . '</td>'
                . '<td>' . number_format((int) $q['n']) . ($q['e'] ? ' <span class="muted">(' . self::h($q['e']) . ')</span>' : '') . '</td>'
                . '<td class="actions"><form method="post" action="' . $rdel . '" class="inline">' . $csrf . '<input type="hidden" name="b" value="' . $hb . '">'
                . '<input type="hidden" name="id" value="' . self::h($r['id']) . '"><button class="btn btn-sm btn-danger-ghost">Remove</button></form></td></tr>';
        }
        $rtable = $rr === '' ? '<p>Not replicating.</p>' : '<div class="table-wrap"><table><thead><tr><th>Target</th><th>Prefix</th><th>Deletes</th><th>Queued</th><th><span class="sr-only">Remove</span></th></tr></thead><tbody>' . $rr . '</tbody></table></div>';
        $radd = $this->link('/settings/replication/add');
        $rform = $vs === 'Enabled' ? <<<HTML
<form method="post" action="$radd" class="stack-form" autocomplete="off">$csrf<input type="hidden" name="b" value="$hb">
<label for="rp-end">Target endpoint</label><input id="rp-end" name="endpoint" placeholder="https://s3.other-host.com" required spellcheck="false">
<label for="rp-bucket">Target bucket</label><input id="rp-bucket" name="bucket" required spellcheck="false">
<label for="rp-ak">Target access key</label><input id="rp-ak" name="target_ak" required spellcheck="false" autocomplete="off" data-lpignore="true">
<label for="rp-sk">Target secret key</label><input id="rp-sk" name="target_sk" type="password" required autocomplete="new-password" data-lpignore="true">
<label for="rp-region">Target region</label><input id="rp-region" name="region" value="us-east-1" spellcheck="false">
<label for="rp-prefix">Prefix (empty for the whole bucket)</label><input id="rp-prefix" name="prefix" spellcheck="false">
<label class="check-label"><input type="checkbox" name="deletes" value="1" checked> Replicate deletes (delete markers)</label>
<label class="check-label"><input type="checkbox" name="existing" value="1"> Also copy objects already in the bucket</label>
<button class="btn">Add replication</button></form>
HTML : '<p class="hint">Turn on versioning first.</p>';
        $replication = <<<HTML
<section class="card"><h2>Replication</h2>
$rtable
$rform
<p class="hint">Changes are queued and sent by a cron job running <span class="mono">php bin/s3store.php replicate</span> every minute. The target's keys are stored in the database, like this server's own keys.</p>
</section>
HTML;

        // Event notifications
        $ncfg = json_decode((string) ($b['notification'] ?? ''), true) ?: ['rules' => []];
        $nr = '';
        $ndel = $this->link('/settings/notify/delete');
        foreach ($ncfg['rules'] as $r) {
            $t = Notifier::target($this->store, $r['target']);
            $filter = trim(($r['prefix'] !== '' ? 'starts with ' . $r['prefix'] : '') . ' ' . ($r['suffix'] !== '' ? 'ends with ' . $r['suffix'] : ''));
            $nr .= '<tr><td class="mono">' . self::h($t ? $t['endpoint'] : 'missing target ' . $r['target']) . '</td>'
                . '<td>' . self::h(implode(', ', array_map(fn ($e) => substr($e, 3), $r['events']))) . '</td>'
                . '<td class="mono">' . self::h($filter === '' ? '(all keys)' : $filter) . '</td>'
                . '<td class="actions"><form method="post" action="' . $ndel . '" class="inline">' . $csrf . '<input type="hidden" name="b" value="' . $hb . '">'
                . '<input type="hidden" name="id" value="' . self::h($r['id']) . '"><button class="btn btn-sm btn-danger-ghost">Remove</button></form></td></tr>';
        }
        $ntable = $nr === '' ? '<p>No notifications.</p>' : '<div class="table-wrap"><table><thead><tr><th>Webhook</th><th>Events</th><th>Keys</th><th><span class="sr-only">Remove</span></th></tr></thead><tbody>' . $nr . '</tbody></table></div>';
        $nadd = $this->link('/settings/notify/add');
        $notifications = <<<HTML
<section class="card"><h2>Event notifications</h2>
$ntable
<form method="post" action="$nadd" class="stack-form" autocomplete="off">$csrf<input type="hidden" name="b" value="$hb">
<label for="nt-url">Webhook URL</label><input id="nt-url" name="endpoint" placeholder="https://example.com/hooks/s3" required spellcheck="false">
<label for="nt-token">Secret token (optional, sent as a bearer token and used to sign the body)</label><input id="nt-token" name="token" type="password" autocomplete="new-password" data-lpignore="true">
<fieldset><legend>Events</legend>
<label class="check-label"><input type="checkbox" name="ev[]" value="s3:ObjectCreated:*" checked> Object created (upload, copy, multipart)</label>
<label class="check-label"><input type="checkbox" name="ev[]" value="s3:ObjectRemoved:*" checked> Object removed</label>
<label class="check-label"><input type="checkbox" name="ev[]" value="s3:ObjectAccessed:*"> Object downloaded</label>
</fieldset>
<label for="nt-prefix">Key prefix (optional)</label><input id="nt-prefix" name="prefix" spellcheck="false">
<label for="nt-suffix">Key suffix (optional, e.g. .jpg)</label><input id="nt-suffix" name="suffix" spellcheck="false">
<button class="btn">Add notification</button></form>
<p class="hint">Events are sent as JSON in the S3 event format by a cron job running <span class="mono">php bin/s3store.php notify</span> every minute, and straight after each request on PHP-FPM or LiteSpeed. A failed delivery is retried with growing delays for about 13 hours, and later events for the same webhook wait their turn, so each webhook gets events in order.</p>
</section>
HTML;

        // Bucket tags
        $btags = '';
        foreach (Tags::decode($b['tags'] ?? null) as $k => $v) {
            $btags .= $k . '=' . $v . "\n";
        }
        $hbt = self::h($btags);
        $tagAction = $this->link('/settings/tags');
        $bucketTags = <<<HTML
<section class="card"><h2>Bucket tags</h2>
<form method="post" action="$tagAction" class="stack-form">$csrf<input type="hidden" name="b" value="$hb">
<label for="bt">One <span class="mono">key=value</span> per line (up to 50)</label><textarea id="bt" name="tags" rows="4" spellcheck="false">$hbt</textarea>
<button class="btn">Save tags</button></form>
</section>
HTML;

        $body = <<<HTML
<header class="page-head"><div>$crumbs</div></header>
<div class="grid-2">
  <div class="stack">$versioning$lock$encryption$bucketTags</div>
  <div class="stack">$lifecycle$replication$notifications</div>
</div>
HTML;
        $this->page($bucket . ' settings', $body, 'buckets');
    }

    private function setVersioning(): void
    {
        $bucket = $this->post('b');
        $this->bucketOrFail($bucket);
        $this->store->setVersioning($bucket, $this->post('status'));
        $this->flash('ok', $this->post('status') === 'Enabled' ? 'Versioning is on.' : 'Versioning is suspended.');
        $this->settingsRedirect($bucket);
    }

    private function setLock(): void
    {
        $bucket = $this->post('b');
        $b = $this->bucketOrFail($bucket);
        if ($this->post('enable') === '1') {
            $this->store->enableObjectLock($bucket);
            $this->flash('ok', 'Object lock is on.');
            $this->settingsRedirect($bucket);
            return;
        }
        if ((int) $b['lock_enabled'] !== 1) {
            throw new S3Error('InvalidRequest', 'Object lock is not on for this bucket.');
        }
        $mode = $this->post('mode');
        $days = (int) $this->post('days');
        $max = $this->store->maxLockDays() ?: 36500;
        if ($mode === '') {
            $this->store->setBucketSetting($bucket, 'lock_config', '');
        } elseif (in_array($mode, Store::LOCK_MODES, true) && $days >= 1 && $days <= $max) {
            $this->store->setBucketSetting($bucket, 'lock_config', (string) json_encode(['mode' => $mode, 'days' => $days]));
        } else {
            throw new S3Error('InvalidArgument', "Choose a mode and a number of days between 1 and $max.");
        }
        $this->flash('ok', 'Saved the default retention.');
        $this->settingsRedirect($bucket);
    }

    private function setEncryption(): void
    {
        $bucket = $this->post('b');
        $this->bucketOrFail($bucket);
        if ($this->post('on') === '1') {
            Crypto::masterKey();
            $this->store->setBucketSetting($bucket, 'encryption', 'AES256');
            $this->flash('ok', 'New objects in this bucket will be encrypted.');
        } else {
            $this->store->setBucketSetting($bucket, 'encryption', null);
            $this->flash('ok', 'Encryption is off for new objects. Existing encrypted objects stay encrypted.');
        }
        $this->settingsRedirect($bucket);
    }

    private function addLifecycleRule(): void
    {
        $bucket = $this->post('b');
        $b = $this->bucketOrFail($bucket);
        $rule = ['id' => 'rule-' . bin2hex(random_bytes(4)), 'status' => 'Enabled', 'prefix' => $this->post('prefix')];
        foreach (['expire' => 'expire_days', 'noncurrent' => 'noncurrent_days', 'abort' => 'abort_days'] as $field => $k) {
            $v = trim($this->post($field));
            if ($v !== '') {
                if (!ctype_digit($v) || (int) $v < 1) {
                    throw new S3Error('InvalidArgument', 'Days must be whole numbers of 1 or more.');
                }
                $rule[$k] = (int) $v;
            }
        }
        if (count($rule) === 3) {
            throw new S3Error('InvalidArgument', 'Fill in at least one of the day fields.');
        }
        $rules = json_decode((string) ($b['lifecycle'] ?? ''), true) ?: [];
        $rules[] = $rule;
        $this->store->setBucketSetting($bucket, 'lifecycle', (string) json_encode($rules));
        $this->flash('ok', 'Added the lifecycle rule.');
        $this->settingsRedirect($bucket);
    }

    private function deleteLifecycleRule(): void
    {
        $bucket = $this->post('b');
        $b = $this->bucketOrFail($bucket);
        $rules = array_values(array_filter(json_decode((string) ($b['lifecycle'] ?? ''), true) ?: [], fn ($r) => $r['id'] !== $this->post('id')));
        $this->store->setBucketSetting($bucket, 'lifecycle', $rules ? (string) json_encode($rules) : null);
        $this->flash('ok', 'Removed the lifecycle rule.');
        $this->settingsRedirect($bucket);
    }

    private function addReplication(): void
    {
        $bucket = $this->post('b');
        $b = $this->bucketOrFail($bucket);
        if ($b['versioning'] !== 'Enabled') {
            throw new S3Error('InvalidBucketState', 'Turn on versioning first.');
        }
        try {
            $t = Replicator::addTarget($this->store, trim($this->post('endpoint')), trim($this->post('bucket')), trim($this->post('target_ak')), $this->post('target_sk'), trim($this->post('region')));
        } catch (\InvalidArgumentException $e) {
            throw new S3Error('InvalidArgument', $e->getMessage());
        }
        $cfg = json_decode((string) ($b['replication'] ?? ''), true) ?: ['rules' => []];
        $cfg['rules'][] = ['id' => 'rule-' . bin2hex(random_bytes(4)), 'status' => 'Enabled', 'priority' => count($cfg['rules']) + 1,
            'prefix' => $this->post('prefix'), 'target' => $t['id'], 'delete_marker' => $this->post('deletes') === '1'];
        $this->store->setBucketSetting($bucket, 'replication', (string) json_encode($cfg));
        $n = 0;
        if ($this->post('existing') === '1') {
            foreach ($this->store->db->all('SELECT object_key, version_id FROM objects WHERE bucket = ? AND object_key >= ? AND object_key < ?', [$bucket, $this->post('prefix'), $this->post('prefix') . "\xFF"]) as $o) {
                $this->store->db->run('INSERT INTO repl_queue (bucket, object_key, version_id, target, attempts, next_at, last_error, created_at) VALUES (?, ?, ?, ?, 0, 0, ?, ?)',
                    [$bucket, $o['object_key'], $o['version_id'], $t['id'], '', time()]);
                $n++;
            }
        }
        $this->flash('ok', 'Replication added.' . ($n ? " $n existing objects are queued." : ''));
        $this->settingsRedirect($bucket);
    }

    private function deleteReplication(): void
    {
        $bucket = $this->post('b');
        $b = $this->bucketOrFail($bucket);
        $cfg = json_decode((string) ($b['replication'] ?? ''), true) ?: ['rules' => []];
        $cfg['rules'] = array_values(array_filter($cfg['rules'], fn ($r) => $r['id'] !== $this->post('id')));
        $this->store->setBucketSetting($bucket, 'replication', $cfg['rules'] ? (string) json_encode($cfg) : null);
        $this->flash('ok', 'Removed the replication rule. Changes already queued are still sent.');
        $this->settingsRedirect($bucket);
    }

    private function addNotification(): void
    {
        $bucket = $this->post('b');
        $b = $this->bucketOrFail($bucket);
        $events = array_values(array_intersect((array) ($_POST['ev'] ?? []), Notifier::EVENTS));
        if (!$events) {
            throw new S3Error('InvalidArgument', 'Choose at least one event.');
        }
        try {
            $t = Notifier::addTarget($this->store, trim($this->post('endpoint')), $this->post('token'));
        } catch (\InvalidArgumentException $e) {
            throw new S3Error('InvalidArgument', $e->getMessage());
        }
        $cfg = json_decode((string) ($b['notification'] ?? ''), true) ?: ['rules' => []];
        $cfg['rules'][] = ['id' => 'event-' . bin2hex(random_bytes(4)), 'target' => $t['id'], 'events' => $events,
            'prefix' => $this->post('prefix'), 'suffix' => $this->post('suffix')];
        $this->store->setBucketSetting($bucket, 'notification', (string) json_encode($cfg));
        $this->flash('ok', 'Notification added.');
        $this->settingsRedirect($bucket);
    }

    private function deleteNotification(): void
    {
        $bucket = $this->post('b');
        $b = $this->bucketOrFail($bucket);
        $cfg = json_decode((string) ($b['notification'] ?? ''), true) ?: ['rules' => []];
        $cfg['rules'] = array_values(array_filter($cfg['rules'], fn ($r) => $r['id'] !== $this->post('id')));
        $this->store->setBucketSetting($bucket, 'notification', $cfg['rules'] ? (string) json_encode($cfg) : null);
        $this->flash('ok', 'Removed the notification.');
        $this->settingsRedirect($bucket);
    }

    /** "key=value" lines from a textarea. */
    private function tagLines(string $text, int $max): array
    {
        $tags = [];
        foreach (preg_split('/\R/', $text) as $line) {
            if (trim($line) === '') {
                continue;
            }
            [$k, $v] = array_pad(explode('=', $line, 2), 2, '');
            $k = trim($k);
            if (array_key_exists($k, $tags)) {
                throw new S3Error('InvalidTag', "The tag $k appears twice.");
            }
            $tags[$k] = trim($v);
        }
        return Tags::validate($tags, $max);
    }

    private function setBucketTags(): void
    {
        $bucket = $this->post('b');
        $this->bucketOrFail($bucket);
        $this->store->setBucketSetting($bucket, 'tags', Tags::encode($this->tagLines($this->post('tags'), 50)));
        $this->flash('ok', 'Saved the bucket tags.');
        $this->settingsRedirect($bucket);
    }

    private function setObjectTags(): void
    {
        $bucket = $this->post('b');
        $key = $this->post('k');
        $this->bucketOrFail($bucket);
        $o = $this->store->object($bucket, $key) ?? throw new S3Error('NoSuchKey', 'That object does not exist.');
        $this->store->setTags($bucket, $key, $o['version_id'], $this->tagLines($this->post('tags'), 10));
        $this->flash('ok', 'Saved the tags.');
        header('Location: ' . $this->url . '/object?' . http_build_query(['b' => $bucket, 'k' => $key], '', '&', PHP_QUERY_RFC3986), true, 303);
    }

    // ---------------------------------------------------------------- browse

    private function breadcrumbs(string $bucket, string $prefix, ?string $leaf = null): string
    {
        $out = '<a href="' . $this->link('/buckets') . '">Buckets</a><span aria-hidden="true">/</span>'
            . '<a href="' . $this->link('/browse', ['b' => $bucket]) . '">' . self::h($bucket) . '</a>';
        $acc = '';
        foreach (array_filter(explode('/', $prefix), 'strlen') as $part) {
            $acc .= $part . '/';
            $out .= '<span aria-hidden="true">/</span><a href="' . $this->link('/browse', ['b' => $bucket, 'p' => $acc]) . '">' . self::h($part) . '</a>';
        }
        if ($leaf !== null) {
            $out .= '<span aria-hidden="true">/</span><span>' . self::h($leaf) . '</span>';
        }
        return '<nav class="crumbs" aria-label="Location">' . $out . '</nav>';
    }

    private function browsePage(): void
    {
        $bucket = $this->q('b');
        $b = $this->bucketOrFail($bucket);
        $prefix = $this->q('p');
        $after = $this->q('after');
        $res = $this->store->list($bucket, $prefix, '/', $after, 500);
        $csrf = $this->csrfField();
        $rows = '';
        foreach ($res['items'] as $it) {
            $name = substr($it['key'], strlen($prefix));
            $k = self::h($it['key']);
            $check = '<td class="check"><input type="checkbox" name="keys[]" value="' . $k . '" form="bulk" aria-label="Select ' . self::h($name) . '"></td>';
            if ($it['type'] === 'prefix') {
                $rows .= '<tr class="folder">' . $check
                    . '<td><a class="strong" href="' . $this->link('/browse', ['b' => $bucket, 'p' => $it['key']]) . '"><span class="ico ico-folder" aria-hidden="true"></span>' . self::h($name) . '</a></td>'
                    . '<td class="num muted">Folder</td><td></td><td></td></tr>';
                continue;
            }
            if ($name === '') {
                continue; // the folder marker object itself
            }
            $row = $it['row'];
            $public = $row['acl'] === 'public-read' || $b['policy'] !== 'none';
            $rows .= '<tr>' . $check
                . '<td><a href="' . $this->link('/object', ['b' => $bucket, 'k' => $it['key']]) . '"><span class="ico ico-file" aria-hidden="true"></span>' . self::h($name) . '</a>'
                . ($public ? ' <span class="tag">Public</span>' : '') . '</td>'
                . '<td class="num">' . self::bytes((int) $row['size']) . '</td>'
                . '<td>' . self::when((int) $row['modified_at']) . '</td>'
                . '<td class="actions"><a class="btn btn-sm" href="' . $this->link('/download', ['b' => $bucket, 'k' => $it['key']]) . '">Download</a></td>'
                . '</tr>';
        }
        $more = '';
        if ($res['truncated'] && $res['items']) {
            $more = '<p><a class="btn" href="' . $this->link('/browse', ['b' => $bucket, 'p' => $prefix, 'after' => end($res['items'])['key']]) . '">Next page</a></p>';
        }
        $table = $rows === ''
            ? '<div class="empty"><p>This folder is empty. Drop files here or use Upload.</p></div>'
            : '<div class="table-wrap"><table><thead><tr><th class="check"><input type="checkbox" class="check-all" aria-label="Select all"></th><th>Name</th><th class="num">Size</th><th>Modified</th><th><span class="sr-only">Actions</span></th></tr></thead><tbody>' . $rows . '</tbody></table></div>';
        $crumbs = $this->breadcrumbs($bucket, $prefix);
        $hb = self::h($bucket);
        $hp = self::h($prefix);
        $mkdir = $this->link('/browse/mkdir');
        $del = $this->link('/browse/delete');
        $presign = $this->link('/api/presign-upload');
        $body = <<<HTML
<header class="page-head">
  <div>$crumbs</div>
  <div class="toolbar">
    <label class="btn btn-primary file-btn">Upload files<input type="file" multiple class="upload-input"></label>
    <label class="btn file-btn">Upload folder<input type="file" multiple webkitdirectory class="upload-input"></label>
    <form method="post" action="$mkdir" class="inline">
      $csrf
      <input type="hidden" name="b" value="$hb"><input type="hidden" name="p" value="$hp">
      <label class="sr-only" for="folder-name">New folder name</label>
      <input id="folder-name" name="name" placeholder="New folder" required>
      <button class="btn">Create folder</button>
    </form>
  </div>
</header>
<section class="dropzone" data-bucket="$hb" data-prefix="$hp" data-presign="$presign">
  <div class="uploads" aria-live="polite"></div>
  $table
  $more
</section>
<form id="bulk" method="post" action="$del" class="bulk" data-confirm="Delete the selected items? Folders are deleted with everything inside them.">
  $csrf
  <input type="hidden" name="b" value="$hb">
  <button class="btn btn-danger-ghost">Delete selected</button>
</form>
HTML;
        $this->page($bucket, $body, 'buckets');
    }

    private function mkdir(): void
    {
        $bucket = $this->post('b');
        $this->bucketOrFail($bucket);
        $name = trim($this->post('name'), " /");
        if ($name === '' || str_contains($name, '..')) {
            throw new S3Error('InvalidArgument', 'Give the folder a name.');
        }
        $key = $this->post('p') . $name . '/';
        $b = $this->store->bucket($bucket);
        $enc = $b['encryption'] === 'AES256';
        $w = $this->store->writeBlob([], $enc);
        $this->store->putObject([
            'bucket' => $bucket, 'object_key' => $key, 'blob_id' => $w['blob_id'], 'content_hash' => $w['content_hash'], 'size' => 0, 'etag' => md5(''),
            'content_type' => 'application/x-directory', 'headers' => [], 'meta' => [], 'acl' => 'private',
            'sse' => $enc ? 'AES256' : '', 'data_key' => $w['data_key'],
        ]);
        header('Location: ' . $this->url . '/browse?' . http_build_query(['b' => $bucket, 'p' => $key], '', '&', PHP_QUERY_RFC3986), true, 303);
    }

    private function deleteObjects(): void
    {
        $bucket = $this->post('b');
        $this->bucketOrFail($bucket);
        $keys = $_POST['keys'] ?? [];
        if (!is_array($keys) || !$keys) {
            $this->flash('error', 'Nothing was selected.');
            $this->back();
            return;
        }
        @set_time_limit(0);
        $n = 0;
        foreach ($keys as $k) {
            if (!is_string($k) || $k === '') {
                continue;
            }
            $n += str_ends_with($k, '/') ? $this->store->deletePrefix($bucket, $k) : (int) $this->store->deleteObject($bucket, $k);
        }
        $this->flash('ok', "Deleted $n objects.");
        // Return to the folder: the referring page may be the object just deleted.
        $first = rtrim((string) reset($keys), '/');
        $slash = strrpos($first, '/');
        $prefix = $slash === false ? '' : substr($first, 0, $slash + 1);
        header('Location: ' . $this->url . '/browse?' . http_build_query(['b' => $bucket, 'p' => $prefix], '', '&', PHP_QUERY_RFC3986), true, 303);
    }

    // ---------------------------------------------------------------- object

    private function objectPage(?string $shareUrl = null, int $shareExpires = 0): void
    {
        $bucket = $this->q('b') !== '' ? $this->q('b') : $this->post('b');
        $key = $this->q('k') !== '' ? $this->q('k') : $this->post('k');
        $b = $this->bucketOrFail($bucket);
        $o = $this->store->object($bucket, $key);
        $versions = $b['versioning'] !== '' ? $this->store->versionsOf($bucket, $key) : [];
        if (!$o && !$versions) {
            throw new S3Error('NoSuchKey', 'That object does not exist.');
        }
        if (!$o) {
            $this->deletedObjectPage($b, $key, $versions);
            return;
        }
        $slash = strrpos(rtrim($key, '/'), '/');
        $prefix = $slash === false ? '' : substr($key, 0, $slash + 1);
        $leaf = $slash === false ? $key : substr($key, $slash + 1);
        $crumbs = $this->breadcrumbs($bucket, $prefix, $leaf);
        $csrf = $this->csrfField();
        $hb = self::h($bucket);
        $hk = self::h($key);
        $meta = '';
        $all = ['Content type' => $o['content_type']];
        foreach (json_decode($o['headers'], true) ?: [] as $k => $v) {
            $all[$k] = $v;
        }
        foreach (json_decode($o['meta'], true) ?: [] as $k => $v) {
            $all[$k] = $v;
        }
        foreach ($all as $k => $v) {
            $meta .= '<dt>' . self::h($k) . '</dt><dd>' . self::h($v) . '</dd>';
        }
        $isPublic = $o['acl'] === 'public-read';
        $bucketPublic = $b['policy'] !== 'none';
        $publicUrl = self::h($this->r->baseUrl() . SigV4::uriEncodePath('/' . $bucket . '/' . $key));
        $publicNote = $bucketPublic
            ? '<p>Anyone can download this object because the bucket allows public download.</p><p class="mono break">' . $publicUrl . '</p>'
            : ($isPublic ? '<p>Anyone with this link can download the object.</p><p class="mono break">' . $publicUrl . '</p>' : '<p>Only people with an access key or a share link can download this object.</p>');
        $aclAction = $this->link('/object/acl');
        $aclBtn = $isPublic ? 'Make private' : 'Make public';
        $aclVal = $isPublic ? 'private' : 'public-read';
        $shareBox = '';
        if ($shareUrl !== null) {
            $hours = $shareExpires / 3600;
            $label = $hours >= 24 ? ($hours / 24) . ' days' : $hours . ' hours';
            $shareBox = '<div class="share-result"><label for="share-url">Share link, valid for ' . self::h($label) . '</label>'
                . '<div class="copy-row"><input id="share-url" readonly value="' . self::h($shareUrl) . '"><button type="button" class="btn copy-btn" data-copy="#share-url">Copy</button></div></div>';
        }
        $shareAction = $this->link('/object/share');
        $download = $this->link('/download', ['b' => $bucket, 'k' => $key]);
        $deleteAction = $this->link('/browse/delete');
        $size = self::bytes((int) $o['size']);
        $exact = number_format((int) $o['size']);
        $modified = self::when((int) $o['modified_at']);
        $etag = self::h($o['etag']);
        $extraProps = '';
        if ($b['versioning'] !== '') {
            $extraProps .= '<dt>Version</dt><dd class="mono">' . self::h($o['version_id']) . '</dd>';
        }
        $extraProps .= '<dt>Encryption</dt><dd>' . (($o['ssec_md5'] ?? '') !== '' ? 'Customer-provided key (SSE-C): the console cannot read it'
            : ($o['sse'] !== '' ? 'Encrypted at rest (AES-256)' : 'Not encrypted')) . '</dd>';
        if ($o['repl_status'] !== '') {
            $extraProps .= '<dt>Replication</dt><dd>' . self::h(ucfirst(strtolower($o['repl_status']))) . '</dd>';
        }
        $lockCard = (int) $b['lock_enabled'] === 1 ? $this->lockCard($b, $o) : '';
        $otags = '';
        foreach (Tags::decode($o['tags'] ?? null) as $tk => $tv) {
            $otags .= $tk . '=' . $tv . "\n";
        }
        $hot = self::h($otags);
        $tagsAction = $this->link('/object/tags');
        $tagsCard = <<<HTML
<section class="card"><h2>Tags</h2>
<form method="post" action="$tagsAction" class="stack-form">$csrf<input type="hidden" name="b" value="$hb"><input type="hidden" name="k" value="$hk">
<label for="ot">One <span class="mono">key=value</span> per line (up to 10). Lifecycle and replication rules can select objects by tag.</label>
<textarea id="ot" name="tags" rows="3" spellcheck="false">$hot</textarea>
<button class="btn">Save tags</button></form>
</section>
HTML;
        $versionsCard = $versions ? $this->versionsCard($b, $key, $versions) : '';
        $body = <<<HTML
<header class="page-head">
  <div>$crumbs</div>
  <div class="toolbar">
    <a class="btn btn-primary" href="$download">Download</a>
    <form method="post" action="$deleteAction" class="inline" data-confirm="Delete this object?">
      $csrf<input type="hidden" name="b" value="$hb"><input type="hidden" name="keys[]" value="$hk">
      <button class="btn btn-danger-ghost">Delete</button>
    </form>
  </div>
</header>
<div class="grid-2">
  <section class="card">
    <h2>Details</h2>
    <dl class="props">
      <dt>Size</dt><dd>$size <span class="muted">($exact bytes)</span></dd>
      <dt>Last modified</dt><dd>$modified</dd>
      <dt>ETag</dt><dd class="mono">$etag</dd>
      $extraProps
      $meta
    </dl>
  </section>
  <div class="stack">
    <section class="card">
      <h2>Share</h2>
      <p>Create a temporary link that works without signing in.</p>
      <form method="post" action="$shareAction" class="inline">
        $csrf<input type="hidden" name="b" value="$hb"><input type="hidden" name="k" value="$hk">
        <label for="expires">Valid for</label>
        <select id="expires" name="expires">
          <option value="3600">1 hour</option>
          <option value="86400" selected>1 day</option>
          <option value="259200">3 days</option>
          <option value="604800">7 days</option>
        </select>
        <button class="btn">Create link</button>
      </form>
      $shareBox
    </section>
    <section class="card">
      <h2>Public access</h2>
      $publicNote
      <form method="post" action="$aclAction" class="inline">
        $csrf<input type="hidden" name="b" value="$hb"><input type="hidden" name="k" value="$hk"><input type="hidden" name="acl" value="$aclVal">
        <button class="btn">$aclBtn</button>
      </form>
    </section>
    $lockCard
    $tagsCard
  </div>
</div>
$versionsCard
HTML;
        $this->page($leaf, $body, 'buckets');
    }

    private function deletedObjectPage(array $b, string $key, array $versions): void
    {
        $slash = strrpos(rtrim($key, '/'), '/');
        $prefix = $slash === false ? '' : substr($key, 0, $slash + 1);
        $leaf = $slash === false ? $key : substr($key, $slash + 1);
        $crumbs = $this->breadcrumbs($b['name'], $prefix, $leaf);
        $card = $this->versionsCard($b, $key, $versions);
        $body = <<<HTML
<header class="page-head"><div>$crumbs</div></header>
<div class="flash flash-info" role="status">This object is deleted: its latest version is a delete marker. Remove the delete marker to bring back the version below it.</div>
$card
HTML;
        $this->page($leaf, $body, 'buckets');
    }

    private function lockCard(array $b, array $o): string
    {
        $csrf = $this->csrfField();
        $hb = self::h($b['name']);
        $hk = self::h($o['object_key']);
        $hv = self::h($o['version_id']);
        $ret = $o['lock_mode'] !== '' && (int) $o['lock_until'] > time()
            ? self::h(ucfirst(strtolower($o['lock_mode']))) . ' mode until ' . self::when((int) $o['lock_until'])
            : 'None';
        $hold = (int) $o['legal_hold'] === 1;
        $action = $this->link('/object/legal-hold');
        $btn = $hold ? 'Release legal hold' : 'Place legal hold';
        $val = $hold ? 'OFF' : 'ON';
        $holdText = $hold ? 'On: this version cannot be deleted until the hold is released.' : 'Off';
        return <<<HTML
<section class="card">
  <h2>Object lock</h2>
  <dl class="props"><dt>Retention</dt><dd>$ret</dd><dt>Legal hold</dt><dd>$holdText</dd></dl>
  <form method="post" action="$action" class="inline">
    $csrf<input type="hidden" name="b" value="$hb"><input type="hidden" name="k" value="$hk"><input type="hidden" name="v" value="$hv"><input type="hidden" name="status" value="$val">
    <button class="btn">$btn</button>
  </form>
</section>
HTML;
    }

    private function versionsCard(array $b, string $key, array $versions): string
    {
        $csrf = $this->csrfField();
        $hb = self::h($b['name']);
        $hk = self::h($key);
        $del = $this->link('/object/version-delete');
        $rows = '';
        foreach ($versions as $v) {
            $marker = (int) $v['is_delete_marker'] === 1;
            $hv = self::h($v['version_id']);
            $what = $marker ? '<span class="badge">Delete marker</span>' : self::bytes((int) $v['size']);
            $latest = (int) $v['is_latest'] === 1 ? ' <span class="badge">Latest</span>' : '';
            $locked = !$marker && ((int) $v['legal_hold'] === 1 || (int) $v['lock_until'] > time()) ? ' <span class="badge">Locked</span>' : '';
            $dl = $marker ? '' : '<a class="btn btn-sm" href="' . $this->link('/download', ['b' => $b['name'], 'k' => $key, 'v' => $v['version_id']]) . '">Download</a> ';
            $label = $marker ? 'Remove marker' : 'Delete version';
            $confirm = $marker ? 'Remove this delete marker? The version below it becomes current again.' : 'Permanently delete this version? This cannot be undone.';
            $rows .= '<tr><td class="mono">' . $hv . $latest . $locked . '</td><td>' . $what . '</td><td>' . self::when((int) $v['modified_at']) . '</td>'
                . '<td class="actions">' . $dl . '<form method="post" action="' . $del . '" class="inline" data-confirm="' . self::h($confirm) . '">'
                . $csrf . '<input type="hidden" name="b" value="' . $hb . '"><input type="hidden" name="k" value="' . $hk . '"><input type="hidden" name="v" value="' . $hv . '">'
                . '<button class="btn btn-sm btn-danger-ghost">' . $label . '</button></form></td></tr>';
        }
        return '<section class="card"><h2>Versions</h2><div class="table-wrap"><table><thead><tr><th>Version</th><th>Size</th><th>Modified</th><th><span class="sr-only">Actions</span></th></tr></thead><tbody>'
            . $rows . '</tbody></table></div><p class="hint">Deleting a version is permanent. Versions under retention or legal hold cannot be deleted.</p></section>';
    }

    private function deleteVersion(): void
    {
        $bucket = $this->post('b');
        $key = $this->post('k');
        $this->bucketOrFail($bucket);
        $res = $this->store->deleteVersion($bucket, $key, $this->post('v'));
        $this->flash('ok', $res === null ? 'That version no longer exists.' : ($res['marker'] ? 'Removed the delete marker.' : 'Deleted the version.'));
        if ($this->store->latest($bucket, $key)) {
            header('Location: ' . $this->url . '/object?' . http_build_query(['b' => $bucket, 'k' => $key], '', '&', PHP_QUERY_RFC3986), true, 303);
            return;
        }
        $slash = strrpos(rtrim($key, '/'), '/');
        header('Location: ' . $this->url . '/browse?' . http_build_query(['b' => $bucket, 'p' => $slash === false ? '' : substr($key, 0, $slash + 1)], '', '&', PHP_QUERY_RFC3986), true, 303);
    }

    private function setLegalHold(): void
    {
        $bucket = $this->post('b');
        $key = $this->post('k');
        $b = $this->bucketOrFail($bucket);
        if ((int) $b['lock_enabled'] !== 1) {
            throw new S3Error('InvalidRequest', 'Object lock is not on for this bucket.');
        }
        $this->store->setLegalHold($bucket, $key, $this->post('v'), $this->post('status') === 'ON', true);
        $this->flash('ok', $this->post('status') === 'ON' ? 'Legal hold placed.' : 'Legal hold released.');
        header('Location: ' . $this->url . '/object?' . http_build_query(['b' => $bucket, 'k' => $key], '', '&', PHP_QUERY_RFC3986), true, 303);
    }

    private function setAcl(): void
    {
        $bucket = $this->post('b');
        $key = $this->post('k');
        $this->bucketOrFail($bucket);
        $acl = $this->post('acl') === 'public-read' ? 'public-read' : 'private';
        $this->store->setAcl($bucket, $key, $acl);
        $this->flash('ok', $acl === 'public-read' ? 'The object is now public.' : 'The object is now private.');
        header('Location: ' . $this->url . '/object?' . http_build_query(['b' => $bucket, 'k' => $key], '', '&', PHP_QUERY_RFC3986), true, 303);
    }

    private function share(): void
    {
        $bucket = $this->post('b');
        $key = $this->post('k');
        $expires = (int) $this->post('expires');
        if (!in_array($expires, [3600, 86400, 259200, 604800], true)) {
            $expires = 86400;
        }
        if (!$this->store->object($bucket, $key)) {
            throw new S3Error('NoSuchKey', 'That object does not exist.');
        }
        $this->objectPage($this->presign('GET', $bucket, $key, $expires), $expires);
    }

    private function download(): void
    {
        $bucket = $this->q('b');
        $key = $this->q('k');
        $vid = $this->q('v');
        if ($vid !== '' ? !$this->store->version($bucket, $key, $vid) : !$this->store->object($bucket, $key)) {
            throw new S3Error('NoSuchKey', 'That object does not exist.');
        }
        $leaf = basename($key);
        $disp = 'attachment; filename="' . preg_replace('/[^\x20-\x7E]|["\\\\]/', '_', $leaf) . '"; filename*=UTF-8\'\'' . rawurlencode($leaf);
        $extra = ['response-content-disposition' => $disp];
        if ($vid !== '') {
            $extra['versionId'] = $vid;
        }
        header('Location: ' . $this->presign('GET', $bucket, $key, 300, $extra), true, 302);
    }

    private function presignUpload(): void
    {
        $in = json_decode((string) file_get_contents('php://input'), true);
        $bucket = is_array($in) ? (string) ($in['bucket'] ?? '') : '';
        $key = is_array($in) ? (string) ($in['key'] ?? '') : '';
        if (!$this->store->bucket($bucket)) {
            $this->json(404, ['error' => 'That bucket does not exist.']);
            return;
        }
        $key = ltrim($key, '/');
        if ($key === '' || strlen($key) > 1024 || !mb_check_encoding($key, 'UTF-8')) {
            $this->json(400, ['error' => 'That file name cannot be used as an object key.']);
            return;
        }
        $this->json(200, ['url' => $this->presign('PUT', $bucket, $key, 3600), 'max' => (int) $this->config['max_object_size']]);
    }

    // ------------------------------------------------------------------ keys

    private function keysPage(): void
    {
        $csrf = $this->csrfField();
        $rows = '';
        foreach ($this->store->db->all('SELECT * FROM access_keys ORDER BY created_at') as $k) {
            $ak = self::h($k['access_key']);
            $self = $k['access_key'] === $this->key['access_key'];
            $role = $k['is_admin'] ? 'Admin' : ($k['readonly'] ? 'Read only' : 'Read and write');
            $buckets = trim($k['buckets']) === '*' ? 'All buckets' : self::h(str_replace(',', ', ', $k['buckets']));
            $status = $k['enabled'] ? '<span class="tag tag-ok">Enabled</span>' : '<span class="tag tag-off">Disabled</span>';
            $actions = $self ? '<span class="muted">This is you</span>'
                : '<form method="post" action="' . $this->link('/keys/toggle') . '" class="inline">' . $csrf . '<input type="hidden" name="ak" value="' . $ak . '"><button class="btn btn-sm">' . ($k['enabled'] ? 'Disable' : 'Enable') . '</button></form>'
                . '<form method="post" action="' . $this->link('/keys/delete') . '" class="inline" data-confirm="Delete this key? Apps using it will stop working.">' . $csrf . '<input type="hidden" name="ak" value="' . $ak . '"><button class="btn btn-sm btn-danger-ghost">Delete</button></form>';
            $hasPolicy = trim((string) ($k['policy'] ?? '')) !== '';
            if ($k['is_admin']) {
                // Admin keys always have full access; a policy would only limit their API
                // requests and not the console, which is misleading. One saved by an older
                // version can still be removed.
                $policyForm = '<p class="hint">Admin keys have full access, so they take no policy. To limit an app, give it its own key that is not an admin key.</p>'
                    . ($hasPolicy ? '<form method="post" action="' . $this->link('/keys/policy') . '" class="inline">' . $csrf . '<input type="hidden" name="ak" value="' . $ak . '"><input type="hidden" name="policy" value=""><button class="btn btn-sm">Remove the old policy</button></form>' : '');
            } else {
                $policyForm = '<details class="policy-edit"><summary>' . ($hasPolicy ? 'Policy (edit)' : 'Add policy') . '</summary>'
                    . '<form method="post" action="' . $this->link('/keys/policy') . '" class="stack-form">' . $csrf . '<input type="hidden" name="ak" value="' . $ak . '">'
                    . '<label for="pol-' . $ak . '">IAM policy JSON. Leave empty to remove.</label>'
                    . '<textarea id="pol-' . $ak . '" name="policy" rows="10" class="mono" spellcheck="false">' . self::h((string) ($k['policy'] ?? '')) . '</textarea>'
                    . '<button class="btn btn-sm">Save policy</button></form></details>';
            }
            $rows .= '<tr><td class="mono">' . $ak . '</td><td>' . self::h($k['name']) . '</td><td>' . $role . ($hasPolicy ? ' <span class="badge">policy</span>' : '') . '</td><td>' . $buckets . '</td><td>' . $status . '</td><td>' . self::when((int) $k['created_at']) . '</td><td class="actions">' . $actions . '</td></tr>'
                . '<tr class="sub-row"><td colspan="7">' . $policyForm . '</td></tr>';
        }
        $new = '';
        if (!empty($_SESSION['new_key'])) {
            [$nak, $nsk] = $_SESSION['new_key'];
            unset($_SESSION['new_key']);
            $new = '<section class="card card-highlight"><h2>Your new key</h2><p>Copy the secret key now. For safety it is not shown again.</p>'
                . '<div class="copy-row"><label for="nak">Access key</label><input id="nak" readonly value="' . self::h($nak) . '"><button type="button" class="btn copy-btn" data-copy="#nak">Copy</button></div>'
                . '<div class="copy-row"><label for="nsk">Secret key</label><input id="nsk" readonly value="' . self::h($nsk) . '"><button type="button" class="btn copy-btn" data-copy="#nsk">Copy</button></div></section>';
        }
        $create = $this->link('/keys/create');
        $body = <<<HTML
<header class="page-head"><h1>Access keys</h1></header>
$new
<div class="table-wrap"><table>
<thead><tr><th>Access key</th><th>Name</th><th>Permission</th><th>Buckets</th><th>Status</th><th>Created</th><th><span class="sr-only">Actions</span></th></tr></thead>
<tbody>$rows</tbody></table></div>
<section class="card">
  <h2>Create a key</h2>
  <p>Give each app its own key, limited to the buckets it needs. For finer control (actions, key prefixes, IP ranges), add an IAM-style policy to the key after creating it.</p>
  <form method="post" action="$create" class="form-grid">
    $csrf
    <label>Name<input name="name" placeholder="e.g. laravel-app" maxlength="60"></label>
    <label>Buckets<input name="buckets" placeholder="All buckets, or a comma-separated list" spellcheck="false"></label>
    <fieldset>
      <legend>Permission</legend>
      <label class="radio"><input type="radio" name="role" value="readwrite" checked> Read and write</label>
      <label class="radio"><input type="radio" name="role" value="readonly"> Read only</label>
      <label class="radio"><input type="radio" name="role" value="admin"> Admin: all buckets, keys and console sign-in</label>
    </fieldset>
    <div><button class="btn btn-primary">Create key</button></div>
  </form>
</section>
HTML;
        $this->page('Access keys', $body, 'keys');
    }

    private function createKey(): void
    {
        $role = $this->post('role');
        $buckets = trim($this->post('buckets'));
        if ($buckets !== '' && $buckets !== '*') {
            $list = array_values(array_filter(array_map('trim', explode(',', strtolower($buckets))), 'strlen'));
            foreach ($list as $name) {
                if (!Store::validBucketName($name)) {
                    throw new S3Error('InvalidArgument', "$name is not a valid bucket name.");
                }
            }
            $buckets = implode(',', $list);
        }
        $k = $this->store->createKey(
            mb_substr(trim($this->post('name')), 0, 60),
            $role === 'admin',
            $role === 'admin' || $buckets === '' ? '*' : $buckets,
            $role === 'readonly'
        );
        $_SESSION['new_key'] = [$k['access_key'], $k['secret_key']];
        $this->redirect('/keys');
    }

    private function setKeyPolicy(): void
    {
        $ak = $this->post('ak');
        $json = trim($this->post('policy'));
        if ($json === '') {
            $this->store->db->run('UPDATE access_keys SET policy = ? WHERE access_key = ?', ['', $ak]);
            $this->flash('ok', 'Removed the policy.');
            $this->redirect('/keys');
            return;
        }
        $key = $this->store->db->one('SELECT is_admin FROM access_keys WHERE access_key = ?', [$ak]);
        if ($key === null) {
            throw new S3Error('InvalidArgument', 'There is no such key.');
        }
        if ((int) $key['is_admin'] === 1) {
            throw new S3Error('InvalidArgument', 'Admin keys have full access and take no policy. To limit an app, create a key that is not an admin key and give it the policy.');
        }
        try {
            $norm = Policy::normalise($json);
        } catch (\InvalidArgumentException $e) {
            throw new S3Error('MalformedPolicy', 'The policy is not valid: ' . $e->getMessage());
        }
        $this->store->db->run('UPDATE access_keys SET policy = ? WHERE access_key = ?', [$norm, $ak]);
        $this->flash('ok', 'Saved the policy. It applies to S3 requests made with this key.');
        $this->redirect('/keys');
    }

    private function toggleKey(): void
    {
        $ak = $this->post('ak');
        if ($ak === $this->key['access_key']) {
            throw new S3Error('InvalidArgument', 'You cannot disable the key you are signed in with.');
        }
        $this->store->db->run('UPDATE access_keys SET enabled = 1 - enabled WHERE access_key = ?', [$ak]);
        $this->flash('ok', 'Updated the key.');
        $this->redirect('/keys');
    }

    private function deleteKey(): void
    {
        $ak = $this->post('ak');
        if ($ak === $this->key['access_key']) {
            throw new S3Error('InvalidArgument', 'You cannot delete the key you are signed in with.');
        }
        $this->store->db->run('DELETE FROM access_keys WHERE access_key = ?', [$ak]);
        $this->flash('ok', 'Deleted the key.');
        $this->redirect('/keys');
    }

    // ---------------------------------------------------------------- server

    private function serverPage(): void
    {
        $dir = $this->store->dataDir();
        $free = @disk_free_space($dir);
        $stats = $this->store->bucketStats();
        $objects = array_sum(array_column($stats, 'objects'));
        $bytes = array_sum(array_column($stats, 'bytes'));
        $endpoint = self::h($this->r->baseUrl());
        $region = self::h($this->config['region']);
        $rows = [
            'S3 endpoint' => '<span class="mono">' . $endpoint . '</span>',
            'Region' => '<span class="mono">' . $region . '</span>',
            'Addressing' => 'Path style' . ($this->config['virtual_host_domain'] ? ' and virtual-host style' : ''),
            'Buckets' => (string) count($this->store->buckets()),
            'Objects' => number_format($objects) . ' (' . self::bytes($bytes) . ')',
            'Disk free' => $free === false ? 'Unknown' : self::bytes($free),
            'Largest upload' => self::bytes((int) $this->config['max_object_size']) . ' per PUT or part',
            'PHP' => self::h(PHP_VERSION . ' (' . PHP_SAPI . ')'),
            'Time limit' => ((int) ini_get('max_execution_time') === 0 ? 'None' : self::h(ini_get('max_execution_time')) . ' s') . ' per request',
            'Version' => S3S_VERSION,
        ];
        $dl = '';
        foreach ($rows as $k => $v) {
            $dl .= '<dt>' . self::h($k) . '</dt><dd>' . $v . '</dd>';
        }
        $laravel = self::h("AWS_ACCESS_KEY_ID=your-access-key\nAWS_SECRET_ACCESS_KEY=your-secret-key\nAWS_DEFAULT_REGION={$this->config['region']}\nAWS_BUCKET=your-bucket\nAWS_ENDPOINT={$this->r->baseUrl()}\nAWS_USE_PATH_STYLE_ENDPOINT=true");
        $rclone = self::h("[mystore]\ntype = s3\nprovider = Other\naccess_key_id = your-access-key\nsecret_access_key = your-secret-key\nendpoint = {$this->r->baseUrl()}\nregion = {$this->config['region']}\nforce_path_style = true");
        $scrub = Scrub::lastReport($this->store);
        if ($scrub) {
            $bad = array_merge(array_map(fn ($x) => ['Corrupt'] + $x, $scrub['corrupt']), array_map(fn ($x) => ['Missing'] + $x, $scrub['missing']));
            $list = '';
            foreach (array_slice($bad, 0, 20) as $x) {
                $list .= '<li><strong>' . self::h($x[0]) . '</strong> <span class="mono">' . self::h($x['bucket'] . '/' . $x['key']) . '</span>'
                    . ($x['version_id'] !== 'null' ? ' <span class="muted">version ' . self::h($x['version_id']) . '</span>' : '') . '</li>';
            }
            $scrubBody = '<p>' . (!empty($scrub['complete']) ? 'Last check ' . self::when((int) $scrub['finished_at']) . ': '
                    : 'Check in progress (the next scrub run carries on). So far: ') . number_format((int) $scrub['checked']) . ' files, '
                . self::bytes((int) $scrub['bytes']) . '. ' . ($bad ? '<strong class="text-danger">' . count($bad) . ' problem(s).</strong>' : 'No problems found.')
                . ((int) $scrub['skipped'] > 0 ? ' ' . number_format((int) $scrub['skipped']) . ' older files have no checksum yet (run scrub with --backfill).' : '') . '</p>'
                . ($list !== '' ? '<ul class="plain-list">' . $list . '</ul><p class="hint">Upload these objects again from a replica or backup.</p>' : '');
        } else {
            $scrubBody = '<p>Never run.</p>';
        }
        $repl = (int) ($this->store->db->one('SELECT COUNT(*) AS n FROM repl_queue')['n'] ?? 0);
        $events = (int) ($this->store->db->one('SELECT COUNT(*) AS n FROM event_queue')['n'] ?? 0);
        $base = $this->r->baseUrl();
        $metrics = $this->config['metrics_token'] ? 'On: <span class="mono">' . self::h($base) . '/minio/v2/metrics/cluster</span> with the bearer token from config.php'
            : 'Off. Set <span class="mono">metrics_token</span> in config.php to turn on.';
        $audit = $this->config['audit_log'] ? 'On: <span class="mono">' . self::h($this->config['audit_log']) . '</span>' : 'Off. Set <span class="mono">audit_log</span> in config.php to a file path.';
        $health = <<<HTML
<section class="card"><h2>Data integrity</h2>$scrubBody
<p class="hint">Run <span class="mono">php bin/s3store.php scrub</span> weekly from cron to catch disk corruption (bitrot).</p></section>
<section class="card"><h2>Monitoring</h2><dl class="props">
<dt>Health checks</dt><dd><span class="mono">/minio/health/live</span>, <span class="mono">/minio/health/ready</span></dd>
<dt>Prometheus</dt><dd>$metrics</dd>
<dt>Audit log</dt><dd>$audit</dd>
<dt>Queues</dt><dd>$repl replication, $events notification</dd>
</dl></section>
HTML;
        $body = <<<HTML
<header class="page-head"><h1>Server</h1></header>
<div class="grid-2">
  <div class="stack"><section class="card"><h2>Status</h2><dl class="props">$dl</dl></section>$health</div>
  <div class="stack">
    <section class="card"><h2>Laravel .env</h2><p>Use the <span class="mono">s3</span> disk with these settings.</p><pre>$laravel</pre></section>
    <section class="card"><h2>rclone</h2><pre>$rclone</pre></section>
  </div>
</div>
HTML;
        $this->page('Server', $body, 'server');
    }
}
