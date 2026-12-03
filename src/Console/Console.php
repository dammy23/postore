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
            $this->page('Error', Ui::header('Something went wrong') . '<section class="card">'
                . Ui::empty('alert', 'The console hit an unexpected error', 'Nothing was changed by the page itself. The details were written to the PHP error log.',
                    '<a class="btn" href="' . $this->link('/buckets') . '">Go to buckets</a>') . '</section>');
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
        $this->page('Not found', Ui::header('Page not found') . '<section class="card">'
            . Ui::empty('search', 'There is nothing at this address', 'The page may have moved, or the link may be incomplete.',
                '<a class="btn btn-primary" href="' . $this->link('/buckets') . '">Go to buckets</a>') . '</section>');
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

    /** "1 day", "3 days". */
    private static function plural(int $n, string $word): string
    {
        return number_format($n) . ' ' . $word . ($n === 1 ? '' : 's');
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

    /** Cache-busting stamp for the two asset files, so browsers fetch new ones after an upgrade. */
    private function assetStamp(): string
    {
        return substr(md5(S3S_VERSION . @filemtime(__DIR__ . '/assets/app.css') . @filemtime(__DIR__ . '/assets/app.js')), 0, 8);
    }

    /** The <head> shared by every page. */
    private function head(string $title): string
    {
        $v = $this->assetStamp();
        $css = $this->link('/assets/app.css', ['v' => $v]);
        $csrf = self::h($_SESSION['csrf'] ?? '');
        $t = self::h($title);
        $icon = 'data:image/svg+xml,' . rawurlencode('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><rect x="2" y="2" width="20" height="20" rx="6" fill="#4f46e5"/><path d="M7.5 9h9M7.5 12.5h9M7.5 16h5.5" stroke="#fff" stroke-width="2" stroke-linecap="round"/></svg>');
        return <<<HTML
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="csrf" content="$csrf">
<meta name="color-scheme" content="light dark">
<title>$t · Object Store</title>
<link rel="icon" href="$icon">
<link rel="stylesheet" href="$css">
</head>
HTML;
    }

    private function page(string $title, string $body, string $active = ''): void
    {
        header('Content-Type: text/html; charset=utf-8');
        $flash = '';
        foreach ($_SESSION['flash'] ?? [] as [$type, $msg]) {
            $flash .= Ui::banner(in_array($type, ['ok', 'error', 'info', 'warn'], true) ? $type : 'info', self::h($msg), true);
        }
        unset($_SESSION['flash']);
        $flash = $flash !== '' ? '<div class="flashes">' . $flash . '</div>' : '';
        $head = $this->head($title);
        $sprite = Ui::sprite();
        $js = $this->link('/assets/app.js', ['v' => $this->assetStamp()]);
        $home = $this->link('/buckets');
        $logo = Ui::icon('logo');
        $sidebar = $this->key ? $this->sidebar($active) : '';
        $menu = $this->key ? '<button type="button" class="btn btn-icon btn-ghost js-only" data-nav-open aria-controls="sidebar" aria-expanded="false" aria-label="Open navigation">' . Ui::icon('menu') . '</button>' : '';
        echo <<<HTML
$head
<body>
$sprite
<a class="skip" href="#main">Skip to content</a>
<div class="app">
  <header class="topbar">$menu<a class="brand" href="$home">$logo<span>Object Store</span></a></header>
  $sidebar
  <div class="scrim" data-nav-close></div>
  <main id="main" class="main" tabindex="-1">
    <div class="content">
      $flash
      $body
    </div>
  </main>
</div>
<div id="live" class="sr-only" aria-live="polite"></div>
<script src="$js"></script>
</body>
</html>
HTML;
    }

    /** Sidebar: main navigation, a short bucket list for quick switching, the signed-in key. */
    private function sidebar(string $active): string
    {
        $items = [
            'buckets' => ['Buckets', '/buckets', 'bucket'],
            'keys' => ['Access keys', '/keys', 'key'],
            'server' => ['Server', '/server', 'server'],
        ];
        $current = $active === 'buckets' ? $this->q('b') : '';
        $nav = '';
        foreach ($items as $id => [$label, $path, $icon]) {
            $cur = $id === $active && $current === '' ? ' aria-current="page"' : '';
            $nav .= '<a class="nav-item" href="' . $this->link($path) . '"' . $cur . '>' . Ui::icon($icon) . '<span>' . $label . '</span></a>';
        }
        $all = $this->store->buckets();
        $quick = '';
        foreach (array_slice($all, 0, 8) as $b) {
            $cur = $b['name'] === $current ? ' aria-current="page"' : '';
            $quick .= '<a class="nav-item sub" href="' . $this->link('/browse', ['b' => $b['name']]) . '"' . $cur . ' title="' . self::h($b['name']) . '">'
                . Ui::icon('bucket') . '<span>' . self::h($b['name']) . '</span></a>';
        }
        if ($quick === '') {
            $quick = '<p class="nav-empty">No buckets yet.</p>';
        }
        $more = count($all) > 8 ? '<a href="' . $this->link('/buckets') . '">All ' . count($all) . '</a>' : '';
        $who = self::h((string) ($this->key['name'] ?? '') !== '' ? $this->key['name'] : 'Admin key');
        // Shortened: the full ID is on the Access keys page; no need to show it on every screen.
        $ak = self::h(substr($this->key['access_key'], 0, 4) . '…' . substr($this->key['access_key'], -4));
        $home = $this->link('/buckets');
        $logout = $this->link('/logout');
        $csrf = $this->csrfField();
        $logo = Ui::icon('logo');
        $out = Ui::icon('logout');
        return <<<HTML
<aside class="sidebar" id="sidebar" aria-label="Sidebar">
    <a class="brand" href="$home">$logo<span>Object Store</span></a>
    <button type="button" class="btn btn-sm btn-ghost nav-close" data-nav-close>{$this->iconHtml('x')}Close menu</button>
    <nav class="nav-group" aria-label="Main">$nav</nav>
    <nav class="nav-group" aria-label="Buckets"><div class="nav-label"><span>BUCKETS</span>$more</div>$quick</nav>
    <div class="sidebar-foot">
      <div class="who"><strong>$who</strong><span class="mono">$ak</span></div>
      <form method="post" action="$logout">$csrf<button class="btn btn-icon btn-ghost" aria-label="Sign out" title="Sign out">$out</button></form>
    </div>
  </aside>
HTML;
    }

    /** The bucket header and its Objects / Settings tabs. */
    private function bucketHeader(array $b, string $tab, string $actions = ''): string
    {
        $name = $b['name'];
        $stats = $this->store->bucketStats()[$name] ?? ['objects' => 0, 'bytes' => 0];
        $pills = [];
        if ($b['versioning'] === 'Enabled') {
            $pills[] = Ui::pill('Versioned', 'accent', 'history');
        }
        if ((int) $b['lock_enabled'] === 1) {
            $pills[] = Ui::pill('Object lock', 'warn', 'lock');
        }
        if ($b['encryption'] !== '') {
            $pills[] = Ui::pill('Encrypted', 'ok', 'shield');
        }
        if ($b['policy'] !== 'none') {
            $pills[] = Ui::pill('Public', 'info', 'globe');
        }
        $meta = '<span>' . number_format((int) $stats['objects']) . ((int) $stats['objects'] === 1 ? ' object' : ' objects') . '</span><span class="dot"></span><span>' . self::bytes((int) $stats['bytes']) . '</span>'
            . ($pills ? '<span class="pills">' . implode('', $pills) . '</span>' : '');
        $header = Ui::header($name, [['Buckets', $this->link('/buckets')], [$name, null]], $meta, $actions, 'bucket');
        $tabs = [
            'objects' => ['Objects', $this->link('/browse', ['b' => $name]), 'folder'],
            'settings' => ['Settings', $this->link('/settings', ['b' => $name]), 'settings'],
        ];
        $t = '';
        foreach ($tabs as $id => [$label, $href, $icon]) {
            $t .= '<a href="' . $href . '"' . ($id === $tab ? ' aria-current="page"' : '') . '>' . Ui::icon($icon) . $label . '</a>';
        }
        return $header . '<nav class="tabs" aria-label="Bucket">' . $t . '</nav>';
    }

    // ----------------------------------------------------------------- login

    private function loginPage(string $error = ''): void
    {
        header('Content-Type: text/html; charset=utf-8');
        $head = $this->head('Sign in');
        $sprite = Ui::sprite();
        $js = $this->link('/assets/app.js', ['v' => $this->assetStamp()]);
        $action = $this->link('/login');
        $csrf = $this->csrfField();
        $err = $error !== '' ? Ui::banner('error', self::h($error)) : '';
        $logo = Ui::icon('logo');
        $eye = Ui::icon('eye');
        $version = self::h(S3S_VERSION);
        echo <<<HTML
$head
<body class="auth-body">
$sprite
<main class="auth" id="main">
  <div class="auth-card">
    <div class="auth-brand">$logo<span>Object Store</span></div>
    <div>
      <h1>Sign in to the console</h1>
      <p class="auth-intro">Use an admin access key. Other keys work with S3 tools and apps, not here.</p>
    </div>
    $err
    <form method="post" action="$action" class="form">
      $csrf
      <div class="field">
        <label for="access_key">Access key</label>
        <input id="access_key" name="access_key" class="mono" autocomplete="username" required autofocus spellcheck="false" autocapitalize="off">
      </div>
      <div class="field">
        <label for="secret_key">Secret key</label>
        <div class="input-group">
          <input id="secret_key" name="secret_key" class="mono" type="password" autocomplete="current-password" required spellcheck="false">
          <button type="button" class="btn btn-icon js-only" data-reveal="#secret_key" aria-label="Show secret key" aria-pressed="false" title="Show">$eye</button>
        </div>
      </div>
      <button class="btn btn-primary btn-block">Sign in</button>
    </form>
  </div>
  <p class="auth-foot">S3-compatible object storage · version $version</p>
</main>
<script src="$js"></script>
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
        $buckets = $this->store->buckets();
        $csrf = $this->csrfField();
        $access = [
            'none' => ['Private', 'neutral', 'lock', 'Only access keys and share links can read objects.'],
            'download' => ['Public read', 'info', 'globe', 'Anyone with an object\'s URL can download it.'],
            'readonly' => ['Public read + list', 'warn', 'globe', 'Anyone can download objects and list the bucket.'],
        ];
        $policyAction = $this->link('/buckets/policy');
        $rows = '';
        $totalObjects = 0;
        $totalBytes = 0;
        foreach ($buckets as $b) {
            $s = $stats[$b['name']] ?? ['objects' => 0, 'bytes' => 0];
            $totalObjects += (int) $s['objects'];
            $totalBytes += (int) $s['bytes'];
            $name = self::h($b['name']);
            $browse = $this->link('/browse', ['b' => $b['name']]);
            $settings = $this->link('/settings', ['b' => $b['name']]);
            $pills = '';
            if ($b['versioning'] === 'Enabled') {
                $pills .= Ui::pill('Versioned', 'accent');
            }
            if ((int) $b['lock_enabled'] === 1) {
                $pills .= Ui::pill('Locked', 'warn');
            }
            if ($b['encryption'] !== '') {
                $pills .= Ui::pill('Encrypted', 'ok');
            }
            [$aLabel, $aTone, $aIcon] = $access[$b['policy']] ?? $access['none'];
            $items = [];
            foreach ($access as $value => [$label, , $icon, $desc]) {
                $items[] = Ui::menuForm($policyAction, $csrf . '<input type="hidden" name="name" value="' . $name . '"><input type="hidden" name="policy" value="' . $value . '">',
                    $label, $icon, false, '', $b['policy'] === $value);
            }
            $accessMenu = Ui::menu(Ui::pill($aLabel, $aTone, $aIcon) . Ui::icon('chevron-down'), $items, 'Change anonymous access for ' . $b['name'], 'pill-button');
            $rowMenu = Ui::menu(Ui::icon('more'), [
                Ui::menuLink($browse, 'Browse objects', 'folder'),
                Ui::menuLink($settings, 'Settings', 'settings'),
                '<div class="menu-sep" role="separator"></div>',
                Ui::menuLink($settings . '#danger', 'Delete bucket…', 'trash', true),
            ], 'Actions for ' . $b['name']);
            $rows .= '<tr>'
                . '<td><div class="cell-name"><span class="cell-icon is-bucket">' . Ui::icon('bucket') . '</span><div>'
                . '<a class="row-link" href="' . $browse . '">' . $name . '</a>' . ($pills !== '' ? '<span class="pills">' . $pills . '</span>' : '') . '</div></div></td>'
                . '<td class="num">' . number_format((int) $s['objects']) . '</td>'
                . '<td class="num">' . self::bytes((int) $s['bytes']) . '</td>'
                . '<td>' . $accessMenu . '</td>'
                . '<td class="hide-sm">' . Ui::relTime((int) $b['created_at']) . '</td>'
                . '<td class="col-actions">' . $rowMenu . '</td>'
                . '</tr>';
        }
        $free = @disk_free_space($this->store->dataDir());
        $diskStat = $free === false ? '<div class="stat-value">Unknown</div>'
            : '<div class="stat-value">' . self::bytes($free) . '</div><meter min="0" max="1" low="0.75" high="0.9" optimum="0" value="'
                . round($totalBytes / max(1, $totalBytes + $free), 4) . '" aria-label="Share of disk used by objects"></meter>'
                . '<div class="stat-sub">free on the server disk</div>';
        $statsHtml = '<div class="stats">'
            . '<div class="stat"><div class="stat-label">' . Ui::icon('bucket') . 'Buckets</div><div class="stat-value">' . number_format(count($buckets)) . '</div></div>'
            . '<div class="stat"><div class="stat-label">' . Ui::icon('file') . 'Objects</div><div class="stat-value">' . number_format($totalObjects) . '</div></div>'
            . '<div class="stat"><div class="stat-label">' . Ui::icon('archive') . 'Stored</div><div class="stat-value">' . self::bytes($totalBytes) . '</div><div class="stat-sub">current versions</div></div>'
            . '<div class="stat"><div class="stat-label">' . Ui::icon('server') . 'Disk free</div>' . $diskStat . '</div>'
            . '</div>';
        $createForm = '<h2>Create a bucket</h2><form method="post" action="' . $this->link('/buckets/create') . '" class="form">' . $csrf
            . '<div class="field"><label for="new-bucket">Bucket name</label>'
            . '<input id="new-bucket" name="name" class="mono" required pattern="[a-z0-9][a-z0-9.\-]{1,61}[a-z0-9]" spellcheck="false" autocapitalize="off" autocomplete="off" aria-describedby="new-bucket-help" placeholder="e.g. invoices">'
            . '<p class="help" id="new-bucket-help">3 to 63 characters: lowercase letters, numbers, dots and hyphens, starting and ending with a letter or number. It cannot be renamed later.</p></div>'
            . '<label class="check"><input type="checkbox" name="lock" value="1"><span><strong>Turn on object lock</strong><span class="help">Lets you protect object versions from being deleted or overwritten. It turns on versioning and cannot be turned off.</span></span></label>'
            . '<div class="form-actions"><button class="btn btn-primary">Create bucket</button></div></form>';
        $create = Ui::popover(Ui::icon('plus') . 'Create bucket', $createForm, 'btn btn-primary');
        if ($rows === '') {
            $list = '<section class="card">' . Ui::empty('bucket', 'No buckets yet', 'A bucket is a top-level container for your files, like a drive. Create one, then upload files into it or point an app at it.') . '</section>';
        } else {
            $list = '<section class="card" aria-labelledby="buckets-h"><h2 id="buckets-h" class="sr-only">All buckets</h2><div class="table-wrap"><table>'
                . '<thead><tr><th scope="col">Name</th><th scope="col" class="num">Objects</th><th scope="col" class="num">Size</th><th scope="col">Anonymous access</th><th scope="col" class="hide-sm">Created</th><th scope="col"><span class="sr-only">Actions</span></th></tr></thead>'
                . '<tbody>' . $rows . '</tbody></table></div></section>';
        }
        $header = Ui::header('Buckets', [], 'Buckets hold your objects. Each one has its own access, versioning and lifecycle settings.', $create);
        $this->page('Buckets', $header . $statsHtml . $list, 'buckets');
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
            $this->back();
            return;
        }
        @set_time_limit(0);
        $res = $this->store->purgePrefix($name, '');
        if ($res['locked'] > 0) {
            $this->flash('error', "Deleted {$res['removed']} versions, but {$res['locked']} are under object lock or legal hold, so the bucket was kept.");
            $this->back();
            return;
        }
        $this->store->deleteBucket($name);
        $this->flash('ok', "Deleted bucket $name and everything in it (" . self::plural((int) $res['removed'], 'object version') . ').');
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

    /** A settings section: a card with a heading, a description and a status pill. */
    private static function section(string $id, string $icon, string $title, string $desc, string $pill, string $body, string $class = ''): string
    {
        return '<section class="card' . ($class !== '' ? ' ' . $class : '') . '" id="' . $id . '" aria-labelledby="' . $id . '-h">'
            . '<div class="card-head"><div><h2 id="' . $id . '-h">' . Ui::icon($icon) . self::h($title) . '</h2><p class="card-desc">' . $desc . '</p></div>' . $pill . '</div>'
            . '<div class="card-body">' . $body . '</div></section>';
    }

    /** A removable rule row (lifecycle, replication, notification). */
    private function ruleRow(string $icon, string $mainHtml, string $subHtml, string $action, string $hidden, string $what): string
    {
        return '<li class="rule">' . Ui::icon($icon) . '<div class="rule-main">' . $mainHtml . '<span class="rule-sub">' . $subHtml . '</span></div>'
            . '<form method="post" action="' . $action . '" data-confirm="' . self::h("Remove this $what?") . '">' . $this->csrfField() . $hidden
            . '<button class="btn btn-sm btn-ghost" aria-label="' . self::h("Remove $what") . '" title="Remove">' . Ui::icon('trash') . '</button></form></li>';
    }

    private function settingsPage(): void
    {
        $bucket = $this->q('b');
        $b = $this->bucketOrFail($bucket);
        $csrf = $this->csrfField();
        $hb = self::h($bucket);
        $hidden = $csrf . '<input type="hidden" name="b" value="' . $hb . '">';
        $stats = $this->store->bucketStats()[$bucket] ?? ['objects' => 0, 'bytes' => 0, 'versions' => 0, 'version_bytes' => 0];
        $on = static fn (bool $x, string $yes = 'On', string $no = 'Off') => $x ? Ui::pill($yes, 'ok', 'check') : Ui::pill($no);
        $toc = [];

        // Versioning
        $vs = $b['versioning'];
        $vText = $vs === 'Enabled' ? 'Overwritten and deleted objects are kept as older versions, so you can restore them.'
            : ($vs === 'Suspended' ? 'Existing versions are kept, but new writes replace the current version.' : 'Overwrites and deletes are permanent.');
        $older = number_format((int) ($stats['versions'] ?? 0)) . ' older versions using ' . self::bytes((int) ($stats['version_bytes'] ?? 0));
        $vBtn = '';
        if ($vs !== 'Enabled') {
            $vBtn = '<button class="btn btn-primary" name="status" value="Enabled">Turn on versioning</button>';
        } elseif ((int) $b['lock_enabled'] !== 1 && !$this->store->replicationRules($b)) {
            $vBtn = '<button class="btn" name="status" value="Suspended">Suspend versioning</button>';
        }
        $vNote = $vs === 'Enabled' && $vBtn === '' ? '<span class="help">Versioning stays on while object lock or replication is in use.</span>' : '';
        $versioning = self::section('versioning', 'history', 'Versioning', 'Keep every version of an object, so overwrites and deletes can be undone.',
            $vs === 'Enabled' ? Ui::pill('On', 'ok', 'check') : ($vs === 'Suspended' ? Ui::pill('Suspended', 'warn') : Ui::pill('Off')),
            '<div class="setting"><div class="setting-text"><strong>' . self::h($vText) . '</strong><span class="help">' . $older . '.</span>' . $vNote . '</div>'
            . ($vBtn !== '' ? '<form method="post" action="' . $this->link('/settings/versioning') . '">' . $hidden . $vBtn . '</form>' : '') . '</div>');
        $toc[] = ['versioning', 'Versioning', $vs === 'Enabled'];

        // Object lock
        $lAction = $this->link('/settings/lock');
        $lockOn = (int) $b['lock_enabled'] === 1;
        if ($lockOn) {
            $cfg = json_decode((string) $b['lock_config'], true);
            $curMode = is_array($cfg) ? (string) ($cfg['mode'] ?? '') : '';
            $curDays = is_array($cfg) && isset($cfg['mode']) ? (isset($cfg['years']) ? (int) $cfg['years'] * 365 : (int) $cfg['days']) : 30;
            $sel = fn (string $v) => $curMode === $v ? ' selected' : '';
            $maxDays = $this->store->maxLockDays() ?: 36500;
            $modeOpts = '<option value=""' . $sel('') . '>No default retention</option><option value="GOVERNANCE"' . $sel('GOVERNANCE') . '>Governance</option><option value="COMPLIANCE"' . $sel('COMPLIANCE') . '>Compliance</option>';
            $cur = is_array($cfg) && isset($cfg['mode'])
                ? self::h(ucfirst(strtolower($cfg['mode']))) . ' mode, ' . (isset($cfg['years']) ? self::plural((int) $cfg['years'], 'year') : self::plural((int) $cfg['days'], 'day'))
                : 'None';
            $lockBody = <<<HTML
<div class="setting"><div class="setting-text"><strong>Default retention: $cur</strong><span class="help">Applied to new objects that don't set their own retention. Object lock cannot be turned off.</span></div></div>
<form method="post" action="$lAction" class="form">$hidden
  <div class="form-grid">
    <div class="field"><label for="lmode">Mode</label><select id="lmode" name="mode">$modeOpts</select></div>
    <div class="field"><label for="ldays">Days</label><input id="ldays" name="days" type="number" min="1" max="$maxDays" value="$curDays" aria-describedby="ldays-help"><span class="help" id="ldays-help">1 to $maxDays</span></div>
  </div>
  <div class="form-actions"><button class="btn">Save default retention</button></div>
</form>
<p class="help"><strong>Governance:</strong> an admin key can still remove retention early. <strong>Compliance:</strong> nobody can shorten it through this server. Anyone with access to the hosting account's files can still delete data, so this protects against mistakes and stolen keys, not as a legal WORM guarantee.</p>
HTML;
        } elseif ($vs === 'Enabled') {
            $lockBody = '<div class="setting"><div class="setting-text"><strong>Off.</strong><span class="help">Turning it on lets you set retention and legal holds on versions. It cannot be turned off again.</span></div>'
                . '<form method="post" action="' . $lAction . '" data-confirm="Turn on object lock for ' . $hb . '? It cannot be turned off again.">' . $hidden
                . '<input type="hidden" name="enable" value="1"><button class="btn">Turn on object lock</button></form></div>';
        } else {
            $lockBody = '<div class="setting"><div class="setting-text"><strong>Off.</strong><span class="help">Object lock needs versioning turned on first. <a href="#versioning">Go to Versioning</a>.</span></div></div>';
        }
        $lock = self::section('lock', 'lock', 'Object lock', 'Stop object versions from being deleted or overwritten for a set time.', $on($lockOn), $lockBody);
        $toc[] = ['lock', 'Object lock', $lockOn];

        // Encryption
        $keyOk = is_file((string) $this->config['master_key_file']);
        $encOn = $b['encryption'] === 'AES256';
        $eBody = '<div class="setting"><div class="setting-text"><strong>'
            . ($encOn ? 'New objects are encrypted with AES-256 before they are written to disk.' : 'New objects are stored as they are.')
            . '</strong><span class="help">Existing objects keep the setting they were written with.</span></div>'
            . ($keyOk || $encOn
                ? '<form method="post" action="' . $this->link('/settings/encryption') . '">' . $hidden
                  . '<button class="btn' . ($encOn ? '' : ' btn-primary') . '" name="on" value="' . ($encOn ? '0' : '1') . '">' . ($encOn ? 'Turn off' : 'Turn on encryption') . '</button></form>'
                : '')
            . '</div>'
            . ($keyOk || $encOn ? '' : Ui::banner('warn', 'The encryption master key file is missing. Run <code>php bin/s3store.php install</code> to create it.'))
            . '<p class="help">The master key is a file on this server, so encryption protects copies of the data (backups, a stolen disk), not a compromised hosting account. Back the key up separately: without it, encrypted objects cannot be read.</p>';
        $encryption = self::section('encryption', 'shield', 'Encryption at rest', 'Encrypt new objects on disk with the server\'s master key.', $on($encOn), $eBody);
        $toc[] = ['encryption', 'Encryption', $encOn];

        // Lifecycle
        $rules = json_decode((string) ($b['lifecycle'] ?? ''), true) ?: [];
        $lr = '';
        $ldel = $this->link('/settings/lifecycle/delete');
        foreach ($rules as $r) {
            $acts = [];
            if (isset($r['expire_days'])) {
                $acts[] = 'Expire after ' . self::plural((int) $r['expire_days'], 'day');
            }
            if (isset($r['expire_date'])) {
                $acts[] = 'Expire on ' . gmdate('j M Y', (int) $r['expire_date']);
            }
            if (!empty($r['expired_marker'])) {
                $acts[] = 'remove leftover delete markers';
            }
            if (isset($r['noncurrent_days'])) {
                $acts[] = 'delete older versions after ' . self::plural((int) $r['noncurrent_days'], 'day') . (isset($r['newer_noncurrent']) ? ' (keep ' . $r['newer_noncurrent'] . ')' : '');
            }
            if (isset($r['abort_days'])) {
                $acts[] = 'abort unfinished uploads after ' . self::plural((int) $r['abort_days'], 'day');
            }
            $scope = $r['prefix'] === '' ? 'Whole bucket' : '<span class="mono">' . self::h($r['prefix']) . '</span>';
            $lr .= $this->ruleRow('clock', '<span>' . $scope . ($r['status'] !== 'Enabled' ? ' ' . Ui::pill('Disabled') : '') . '</span>',
                self::h(ucfirst(implode(', ', $acts))), $ldel, $hidden . '<input type="hidden" name="id" value="' . self::h($r['id']) . '">', 'lifecycle rule');
        }
        $ladd = $this->link('/settings/lifecycle/add');
        $lifecycleBody = ($lr !== '' ? '<ul class="rule-list">' . $lr . '</ul>' : '<p class="muted">No rules. Objects are kept until you delete them.</p>') . <<<HTML
<details class="inline-form"><summary class="btn btn-sm">{$this->iconHtml('plus')}Add rule</summary>
<form method="post" action="$ladd" class="form">$hidden
  <div class="field"><label for="lc-prefix">Applies to keys starting with</label><input id="lc-prefix" name="prefix" class="mono" spellcheck="false" placeholder="Leave empty for the whole bucket"></div>
  <div class="form-grid">
    <div class="field"><label for="lc-exp">Expire objects after</label><input id="lc-exp" name="expire" type="number" min="1" placeholder="days"></div>
    <div class="field"><label for="lc-nc">Delete older versions after</label><input id="lc-nc" name="noncurrent" type="number" min="1" placeholder="days"></div>
    <div class="field"><label for="lc-ab">Abort unfinished uploads after</label><input id="lc-ab" name="abort" type="number" min="1" placeholder="days"></div>
  </div>
  <p class="help">Fill in at least one. Days count from when each object was written.</p>
  <div class="form-actions"><button class="btn btn-primary">Add rule</button></div>
</form></details>
<p class="help">Rules run from the daily cron job (<code>php bin/s3store.php gc</code>). In a versioned bucket, expiring an object adds a delete marker; the data goes when its older version expires.</p>
HTML;
        $lifecycle = self::section('lifecycle', 'clock', 'Lifecycle rules', 'Delete objects, older versions and abandoned uploads automatically after a number of days.',
            $rules ? Ui::pill(count($rules) . (count($rules) === 1 ? ' rule' : ' rules'), 'accent') : Ui::pill('None'), $lifecycleBody);
        $toc[] = ['lifecycle', 'Lifecycle', (bool) $rules];

        // Replication
        $repl = json_decode((string) ($b['replication'] ?? ''), true) ?: ['rules' => []];
        $rr = '';
        $rdel = $this->link('/settings/replication/delete');
        foreach ($repl['rules'] as $r) {
            $t = Replicator::target($this->store, $r['target']);
            $q = $this->store->db->one('SELECT COUNT(*) AS n, MAX(last_error) AS e FROM repl_queue WHERE bucket = ? AND target = ?', [$bucket, $r['target']]);
            $sub = ($r['prefix'] === '' ? 'Whole bucket' : 'Keys starting with ' . self::h($r['prefix'])) . ' · deletes ' . ($r['delete_marker'] ? 'replicated' : 'not replicated')
                . ' · ' . number_format((int) $q['n']) . ' queued' . ($q['e'] ? ' · <span class="text-danger">last error: ' . self::h($q['e']) . '</span>' : '');
            $rr .= $this->ruleRow('refresh', '<span class="mono">' . self::h($t ? $t['endpoint'] . '/' . $t['bucket'] : 'missing target ' . $r['target']) . '</span>',
                $sub, $rdel, $hidden . '<input type="hidden" name="id" value="' . self::h($r['id']) . '">', 'replication rule');
        }
        $radd = $this->link('/settings/replication/add');
        $rform = $vs === 'Enabled' ? <<<HTML
<details class="inline-form"><summary class="btn btn-sm">{$this->iconHtml('plus')}Add replication</summary>
<form method="post" action="$radd" class="form" autocomplete="off">$hidden
  <div class="form-grid">
    <div class="field"><label for="rp-end">Target endpoint</label><input id="rp-end" name="endpoint" class="mono" placeholder="https://s3.other-host.com" required spellcheck="false"></div>
    <div class="field"><label for="rp-bucket">Target bucket</label><input id="rp-bucket" name="bucket" class="mono" required spellcheck="false"></div>
    <div class="field"><label for="rp-ak">Target access key</label><input id="rp-ak" name="target_ak" class="mono" required spellcheck="false" autocomplete="off" data-lpignore="true"></div>
    <div class="field"><label for="rp-sk">Target secret key</label><input id="rp-sk" name="target_sk" class="mono" type="password" required autocomplete="new-password" data-lpignore="true"></div>
    <div class="field"><label for="rp-region">Target region</label><input id="rp-region" name="region" class="mono" value="us-east-1" spellcheck="false"></div>
    <div class="field"><label for="rp-prefix">Only keys starting with</label><input id="rp-prefix" name="prefix" class="mono" spellcheck="false" placeholder="Whole bucket"></div>
  </div>
  <label class="check"><input type="checkbox" name="deletes" value="1" checked><span><strong>Replicate deletes</strong><span class="help">Send delete markers to the target too.</span></span></label>
  <label class="check"><input type="checkbox" name="existing" value="1"><span><strong>Copy existing objects</strong><span class="help">Queue the objects already in the bucket, not just new writes.</span></span></label>
  <div class="form-actions"><button class="btn btn-primary">Add replication</button></div>
</form></details>
HTML : '<p class="help">Replication needs versioning turned on first. <a href="#versioning">Go to Versioning</a>.</p>';
        $replicationBody = ($rr !== '' ? '<ul class="rule-list">' . $rr . '</ul>' : '<p class="muted">Not replicating.</p>') . $rform
            . '<p class="help">Changes are queued and sent by a cron job running <code>php bin/s3store.php replicate</code> every minute. The target\'s keys are stored encrypted in the database.</p>';
        $replication = self::section('replication', 'refresh', 'Replication', 'Copy new objects to a bucket on another S3-compatible server, for backup or a second site.',
            $repl['rules'] ? Ui::pill(count($repl['rules']) . ' target' . (count($repl['rules']) === 1 ? '' : 's'), 'accent') : Ui::pill('Off'), $replicationBody);
        $toc[] = ['replication', 'Replication', (bool) $repl['rules']];

        // Event notifications
        $ncfg = json_decode((string) ($b['notification'] ?? ''), true) ?: ['rules' => []];
        $nr = '';
        $ndel = $this->link('/settings/notify/delete');
        $evNames = ['s3:ObjectCreated:*' => 'created', 's3:ObjectRemoved:*' => 'removed', 's3:ObjectAccessed:*' => 'downloaded'];
        foreach ($ncfg['rules'] as $r) {
            $t = Notifier::target($this->store, $r['target']);
            $filter = trim(($r['prefix'] !== '' ? 'starting with ' . $r['prefix'] : '') . ' ' . ($r['suffix'] !== '' ? 'ending with ' . $r['suffix'] : ''));
            $evs = implode(', ', array_map(fn ($e) => $evNames[$e] ?? substr($e, 3), $r['events']));
            $nr .= $this->ruleRow('webhook', '<span class="mono">' . self::h($t ? $t['endpoint'] : 'missing target ' . $r['target']) . '</span>',
                'Objects ' . self::h($evs) . ' · ' . self::h($filter === '' ? 'all keys' : 'keys ' . $filter), $ndel,
                $hidden . '<input type="hidden" name="id" value="' . self::h($r['id']) . '">', 'notification');
        }
        $nadd = $this->link('/settings/notify/add');
        $notificationsBody = ($nr !== '' ? '<ul class="rule-list">' . $nr . '</ul>' : '<p class="muted">No webhooks.</p>') . <<<HTML
<details class="inline-form"><summary class="btn btn-sm">{$this->iconHtml('plus')}Add webhook</summary>
<form method="post" action="$nadd" class="form" autocomplete="off">$hidden
  <div class="field"><label for="nt-url">Webhook URL</label><input id="nt-url" name="endpoint" class="mono" type="url" placeholder="https://example.com/hooks/s3" required spellcheck="false"></div>
  <div class="field"><label for="nt-token">Secret token <span class="faint">(optional)</span></label><input id="nt-token" name="token" class="mono" type="password" autocomplete="new-password" data-lpignore="true" aria-describedby="nt-token-help"><span class="help" id="nt-token-help">Sent as a bearer token and used to sign each body.</span></div>
  <fieldset><legend>Send an event when an object is</legend>
    <label class="check"><input type="checkbox" name="ev[]" value="s3:ObjectCreated:*" checked><span>Created <span class="help">upload, copy or multipart upload</span></span></label>
    <label class="check"><input type="checkbox" name="ev[]" value="s3:ObjectRemoved:*" checked><span>Removed</span></label>
    <label class="check"><input type="checkbox" name="ev[]" value="s3:ObjectAccessed:*"><span>Downloaded</span></label>
  </fieldset>
  <div class="form-grid">
    <div class="field"><label for="nt-prefix">Keys starting with <span class="faint">(optional)</span></label><input id="nt-prefix" name="prefix" class="mono" spellcheck="false"></div>
    <div class="field"><label for="nt-suffix">Keys ending with <span class="faint">(optional)</span></label><input id="nt-suffix" name="suffix" class="mono" spellcheck="false" placeholder=".jpg"></div>
  </div>
  <div class="form-actions"><button class="btn btn-primary">Add webhook</button></div>
</form></details>
<p class="help">Events are sent as JSON in the S3 event format by a cron job running <code>php bin/s3store.php notify</code> every minute, and straight after each request on PHP-FPM or LiteSpeed. A failed delivery is retried with growing delays for about 13 hours. Later events for the same webhook wait their turn, so each webhook gets events in order.</p>
HTML;
        $notifications = self::section('events', 'webhook', 'Event notifications', 'Call a webhook when objects are created, removed or downloaded.',
            $ncfg['rules'] ? Ui::pill(count($ncfg['rules']) . ' webhook' . (count($ncfg['rules']) === 1 ? '' : 's'), 'accent') : Ui::pill('None'), $notificationsBody);
        $toc[] = ['events', 'Event notifications', (bool) $ncfg['rules']];

        // Bucket tags
        $btags = '';
        foreach (Tags::decode($b['tags'] ?? null) as $k => $v) {
            $btags .= $k . '=' . $v . "\n";
        }
        $hbt = self::h($btags);
        $tagAction = $this->link('/settings/tags');
        $tagCount = count(Tags::decode($b['tags'] ?? null));
        $bucketTags = self::section('tags', 'tag', 'Tags', 'Labels for your own bookkeeping, such as owner or cost centre.',
            $tagCount ? Ui::pill($tagCount . ' tag' . ($tagCount === 1 ? '' : 's'), 'accent') : Ui::pill('None'), <<<HTML
<form method="post" action="$tagAction" class="form">$hidden
  <div class="field"><label for="bt">Tags</label><textarea id="bt" name="tags" rows="4" class="mono" spellcheck="false" placeholder="team=finance" aria-describedby="bt-help">$hbt</textarea>
  <span class="help" id="bt-help">One <code>key=value</code> per line, up to 50.</span></div>
  <div class="form-actions"><button class="btn">Save tags</button></div>
</form>
HTML);
        $toc[] = ['tags', 'Tags', (bool) $tagCount];

        // Danger zone
        $delAction = $this->link('/buckets/delete');
        $danger = self::section('danger', 'alert', 'Delete bucket', 'Permanently delete this bucket and everything in it.', '', <<<HTML
<p>This deletes every object and every older version in <strong>$hb</strong>. It cannot be undone. Versions under object lock or legal hold cannot be deleted, so a bucket that holds them is kept.</p>
<form method="post" action="$delAction" class="form">$csrf
  <input type="hidden" name="name" value="$hb">
  <div class="field"><label for="confirm-name">Type <strong class="mono">$hb</strong> to confirm</label>
  <input id="confirm-name" name="confirm" class="mono" required autocomplete="off" spellcheck="false" autocapitalize="off" data-confirm-match="$hb"></div>
  <div class="form-actions"><button class="btn btn-danger" data-confirm-target>{$this->iconHtml('trash')}Delete this bucket</button></div>
</form>
HTML, 'is-danger');

        $tocHtml = '';
        foreach ($toc as [$id, $label, $active]) {
            $tocHtml .= '<a href="#' . $id . '"><span>' . $label . '</span>' . ($active ? '<span class="dot-on" title="On"><span class="sr-only">(on)</span></span>' : '') . '</a>';
        }
        $tocHtml .= '<a href="#danger" class="is-danger">Delete bucket</a>';
        $body = $this->bucketHeader($b, 'settings')
            . '<div class="settings-layout"><nav class="toc" aria-label="Settings sections">' . $tocHtml . '</nav>'
            . '<div class="settings-sections">' . $versioning . $lock . $encryption . $lifecycle . $replication . $notifications . $bucketTags . $danger . '</div></div>';
        $this->page($bucket . ' settings', $body, 'buckets');
    }

    /** Icon markup for use inside heredocs. */
    private function iconHtml(string $name): string
    {
        return Ui::icon($name);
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
        $msg = 'Replication added.';
        if ($this->post('existing') === '1') {
            @set_time_limit(0);
            $rule = end($cfg['rules']);
            [$n, $skipped] = Replicator::queueExisting($this->store, $bucket, [$rule], (string) $rule['prefix']);
            $msg .= ' ' . self::plural($n, 'existing object') . ' queued.'
                . ($skipped ? ' Skipped ' . self::plural($skipped, 'object') . ' stored with SSE-C (customer-provided keys), which the server cannot read.' : '');
        }
        $this->flash('ok', $msg);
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

    /** Breadcrumbs for an object or folder: Buckets / bucket / each folder / leaf. */
    private function crumbs(string $bucket, string $prefix, ?string $leaf = null): array
    {
        $out = [['Buckets', $this->link('/buckets')], [$bucket, $this->link('/browse', ['b' => $bucket])]];
        $acc = '';
        foreach (array_filter(explode('/', $prefix), 'strlen') as $part) {
            $acc .= $part . '/';
            $out[] = [$part, $this->link('/browse', ['b' => $bucket, 'p' => $acc])];
        }
        if ($leaf !== null) {
            $out[] = [$leaf, null];
        }
        return $out;
    }

    /** The folder path above the object list: bucket root / folder / folder. */
    private function pathBar(string $bucket, string $prefix): string
    {
        $parts = array_values(array_filter(explode('/', $prefix), 'strlen'));
        $root = $parts ? '<a href="' . $this->link('/browse', ['b' => $bucket]) . '">' . Ui::icon('bucket') . self::h($bucket) . '</a>'
            : '<span aria-current="location">' . Ui::icon('bucket') . self::h($bucket) . '</span>';
        $out = $root;
        $acc = '';
        foreach ($parts as $i => $part) {
            $acc .= $part . '/';
            $out .= '<span class="sep" aria-hidden="true">/</span>' . ($i === count($parts) - 1
                ? '<span aria-current="location">' . self::h($part) . '</span>'
                : '<a href="' . $this->link('/browse', ['b' => $bucket, 'p' => $acc]) . '">' . self::h($part) . '</a>');
        }
        return '<nav class="path" aria-label="Folder">' . $out . '</nav>';
    }

    private function browsePage(): void
    {
        $bucket = $this->q('b');
        $b = $this->bucketOrFail($bucket);
        $prefix = $this->q('p');
        $after = $this->q('after');
        $res = $this->store->list($bucket, $prefix, '/', $after, 500);
        $csrf = $this->csrfField();
        $hb = self::h($bucket);
        $hp = self::h($prefix);
        $del = $this->link('/browse/delete');
        $rows = '';
        $count = 0;
        foreach ($res['items'] as $it) {
            $name = substr($it['key'], strlen($prefix));
            $k = self::h($it['key']);
            $hidden = $csrf . '<input type="hidden" name="b" value="' . $hb . '"><input type="hidden" name="keys[]" value="' . $k . '">';
            $check = '<td class="col-check"><input type="checkbox" name="keys[]" value="' . $k . '" form="bulk" aria-label="Select ' . self::h($name) . '"></td>';
            if ($it['type'] === 'prefix') {
                $open = $this->link('/browse', ['b' => $bucket, 'p' => $it['key']]);
                $label = rtrim($name, '/');
                $menu = Ui::menu(Ui::icon('more'), [
                    Ui::menuLink($open, 'Open folder', 'folder'),
                    '<div class="menu-sep" role="separator"></div>',
                    Ui::menuForm($del, $hidden, 'Delete folder…', 'trash', true, 'Delete the folder ' . $label . ' and everything inside it?'),
                ], 'Actions for folder ' . $label);
                $rows .= '<tr data-name="' . self::h(strtolower($label)) . '">' . $check
                    . '<td><div class="cell-name"><span class="cell-icon is-folder">' . Ui::icon('folder') . '</span><div><a class="row-link" href="' . $open . '">' . self::h($label) . '</a></div></div></td>'
                    . '<td class="num muted">—</td><td class="hide-sm muted">Folder</td><td class="col-actions">' . $menu . '</td></tr>';
                $count++;
                continue;
            }
            if ($name === '') {
                continue; // the folder marker object itself
            }
            $row = $it['row'];
            $public = $row['acl'] === 'public-read' || $b['policy'] !== 'none';
            $details = $this->link('/object', ['b' => $bucket, 'k' => $it['key']]);
            $download = $this->link('/download', ['b' => $bucket, 'k' => $it['key']]);
            $menu = Ui::menu(Ui::icon('more'), [
                Ui::menuLink($download, 'Download', 'download'),
                Ui::menuLink($details, 'Details and sharing', 'info'),
                '<button type="button" role="menuitem" class="menu-item js-only" data-copy-text="' . $k . '">' . Ui::icon('copy') . '<span>Copy key</span></button>',
                '<div class="menu-sep" role="separator"></div>',
                Ui::menuForm($del, $hidden, 'Delete…', 'trash', true, 'Delete ' . $name . '?' . ($b['versioning'] === 'Enabled' ? ' Older versions are kept.' : ' This cannot be undone.')),
            ], 'Actions for ' . $name);
            $rows .= '<tr data-name="' . self::h(strtolower($name)) . '">' . $check
                . '<td><div class="cell-name"><span class="cell-icon">' . Ui::icon(Ui::fileIcon($name)) . '</span><div><a class="row-link" href="' . $details . '">' . self::h($name) . '</a>'
                . ($public ? Ui::pill('Public', 'info', 'globe') : '') . '</div></div></td>'
                . '<td class="num">' . self::bytes((int) $row['size']) . '</td>'
                . '<td class="hide-sm">' . Ui::relTime((int) $row['modified_at']) . '</td>'
                . '<td class="col-actions">' . $menu . '</td></tr>';
            $count++;
        }
        $foot = '';
        if ($after !== '' || ($res['truncated'] && $res['items'])) {
            $links = '';
            if ($after !== '') {
                $links .= '<a class="btn btn-sm" href="' . $this->link('/browse', ['b' => $bucket, 'p' => $prefix]) . '">Back to the start</a>';
            }
            if ($res['truncated'] && $res['items']) {
                $links .= '<a class="btn btn-sm" href="' . $this->link('/browse', ['b' => $bucket, 'p' => $prefix, 'after' => end($res['items'])['key']]) . '">Next 500' . Ui::icon('chevron-right') . '</a>';
            }
            $foot = '<div class="table-foot"><span>Showing ' . number_format($count) . ' items, 500 per page.</span><div class="form-actions">' . $links . '</div></div>';
        }
        $filter = $count > 1
            ? '<div class="filter js-only">' . Ui::icon('search') . '<label for="filter" class="sr-only">Filter this page</label><input id="filter" type="search" placeholder="Filter this page" data-filter="#objects" autocomplete="off"></div>'
            : '';
        $where = $prefix === '' ? 'this bucket' : 'this folder';
        if ($rows === '') {
            $list = Ui::empty('upload', $prefix === '' ? 'This bucket is empty' : 'This folder is empty',
                '<span class="js-text">Drag files or folders onto this page, or use <strong>Upload</strong>. </span>Apps can write here with any S3 client.');
        } else {
            $list = <<<HTML
<form id="bulk" method="post" action="$del" class="bulkbar" data-confirm="Delete the selected items? Folders are deleted with everything inside them.">
  $csrf<input type="hidden" name="b" value="$hb">
  <span class="bulk-count" data-bulk-count role="status">Delete the items you tick</span>
  <button type="button" class="btn btn-sm btn-ghost js-only" data-bulk-clear>Clear selection</button>
  <button class="btn btn-sm btn-danger">{$this->iconHtml('trash')}Delete selected</button>
</form>
<div class="table-wrap"><table id="objects">
<caption class="sr-only">Contents of $where</caption>
<thead><tr><th scope="col" class="col-check"><input type="checkbox" class="check-all js-only" aria-label="Select all on this page"></th><th scope="col">Name</th><th scope="col" class="num">Size</th><th scope="col" class="hide-sm">Modified</th><th scope="col"><span class="sr-only">Actions</span></th></tr></thead>
<tbody>$rows</tbody></table></div>
<p class="no-match" hidden data-no-match>No items on this page match the filter.</p>
$foot
HTML;
        }
        $presign = $this->link('/api/presign-upload');
        $mkdir = $this->link('/browse/mkdir');
        $uploadMenu = '<details class="menu"><summary class="btn btn-primary js-only">' . Ui::icon('upload') . 'Upload' . Ui::icon('chevron-down') . '</summary><div class="menu-list" role="menu" aria-label="Upload">'
            . '<label class="menu-item" role="menuitem">' . Ui::icon('file') . '<span>Upload files</span><input type="file" multiple class="upload-input file-input"></label>'
            . '<label class="menu-item" role="menuitem">' . Ui::icon('folder') . '<span>Upload a folder</span><input type="file" multiple webkitdirectory class="upload-input file-input"></label>'
            . '</div></details>';
        $folderForm = '<h2>New folder</h2><form method="post" action="' . $mkdir . '" class="form">' . $csrf
            . '<input type="hidden" name="b" value="' . $hb . '"><input type="hidden" name="p" value="' . $hp . '">'
            . '<div class="field"><label for="folder-name">Folder name</label><input id="folder-name" name="name" required spellcheck="false" autocomplete="off" aria-describedby="folder-help">'
            . '<span class="help" id="folder-help">Created inside ' . ($prefix === '' ? 'the bucket root' : '<span class="mono">' . $hp . '</span>') . '.</span></div>'
            . '<div class="form-actions"><button class="btn btn-primary">Create folder</button></div></form>';
        $actions = Ui::popover(Ui::icon('folder-plus') . 'New folder', $folderForm) . $uploadMenu;
        $dropTo = self::h($bucket . '/' . $prefix);
        $body = $this->bucketHeader($b, 'objects', $actions) . <<<HTML
<noscript><div class="banner banner-info" role="status">Uploading from the console needs JavaScript. Everything else works without it.</div></noscript>
<section class="card dropzone" aria-label="Objects" data-bucket="$hb" data-prefix="$hp" data-presign="$presign" data-drop-label="$dropTo">
  <div class="browser-bar">{$this->pathBar($bucket, $prefix)}$filter</div>
  $list
</section>
HTML;
        $this->page($prefix === '' ? $bucket : rtrim($prefix, '/') . ' · ' . $bucket, $body, 'buckets');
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
        $csrf = $this->csrfField();
        $hb = self::h($bucket);
        $hk = self::h($key);
        $hidden = $csrf . '<input type="hidden" name="b" value="' . $hb . '"><input type="hidden" name="k" value="' . $hk . '">';
        $ssec = ($o['ssec_md5'] ?? '') !== '';

        // Details
        $props = '<dt>Size</dt><dd>' . self::bytes((int) $o['size']) . ' <span class="muted">(' . number_format((int) $o['size']) . ' bytes)</span></dd>'
            . '<dt>Last modified</dt><dd>' . self::when((int) $o['modified_at']) . '</dd>'
            . '<dt>Content type</dt><dd class="mono">' . self::h($o['content_type']) . '</dd>'
            . '<dt>ETag</dt><dd class="mono">' . self::h($o['etag']) . '</dd>';
        if ($b['versioning'] !== '') {
            $props .= '<dt>Version</dt><dd class="mono">' . self::h($o['version_id']) . '</dd>';
        }
        $props .= '<dt>Encryption</dt><dd>' . ($ssec ? 'Customer-provided key (SSE-C). The console cannot read it.'
            : ($o['sse'] !== '' ? 'Encrypted at rest (AES-256)' : 'Not encrypted')) . '</dd>';
        if ($o['repl_status'] !== '') {
            $rs = strtoupper($o['repl_status']);
            $props .= '<dt>Replication</dt><dd>' . Ui::pill(ucfirst(strtolower($rs)), ['COMPLETED' => 'ok', 'FAILED' => 'danger', 'PENDING' => 'warn'][$rs] ?? 'neutral') . '</dd>';
        }
        $meta = '';
        foreach (json_decode($o['headers'], true) ?: [] as $mk => $mv) {
            $meta .= '<dt class="mono">' . self::h($mk) . '</dt><dd class="mono">' . self::h($mv) . '</dd>';
        }
        foreach (json_decode($o['meta'], true) ?: [] as $mk => $mv) {
            $meta .= '<dt class="mono">' . self::h($mk) . '</dt><dd class="mono">' . self::h($mv) . '</dd>';
        }
        $details = '<section class="card" aria-labelledby="details-h"><div class="card-head"><div><h2 id="details-h">' . Ui::icon('info') . 'Details</h2></div></div>'
            . '<div class="card-body"><dl class="kv">' . $props . '</dl>'
            . ($meta !== '' ? '<h3 class="label">Headers and metadata</h3><dl class="kv">' . $meta . '</dl>' : '') . '</div></section>';

        // Access
        $isPublic = $o['acl'] === 'public-read';
        $bucketPublic = $b['policy'] !== 'none';
        $publicUrl = $this->r->baseUrl() . SigV4::uriEncodePath('/' . $bucket . '/' . $key);
        if ($bucketPublic) {
            $accessBody = '<p>Anyone can download this object, because the bucket allows public read. Change that on the <a href="' . $this->link('/buckets') . '">Buckets</a> page.</p>'
                . Ui::copyField('public-url', $publicUrl, 'Public URL');
            $accessPill = Ui::pill('Public', 'info', 'globe');
        } else {
            $accessBody = $isPublic
                ? '<p>Anyone with this link can download the object.</p>' . Ui::copyField('public-url', $publicUrl, 'Public URL')
                : '<p class="muted">Only access keys and share links can download this object.</p>';
            $accessBody .= '<form method="post" action="' . $this->link('/object/acl') . '">' . $hidden
                . '<input type="hidden" name="acl" value="' . ($isPublic ? 'private' : 'public-read') . '">'
                . '<button class="btn btn-sm">' . Ui::icon($isPublic ? 'lock' : 'globe') . ($isPublic ? 'Make private' : 'Make public') . '</button></form>';
            $accessPill = $isPublic ? Ui::pill('Public', 'info', 'globe') : Ui::pill('Private', 'neutral', 'lock');
        }
        $access = '<section class="card" aria-labelledby="access-h"><div class="card-head"><div><h2 id="access-h">' . Ui::icon('globe') . 'Public access</h2></div>' . $accessPill . '</div>'
            . '<div class="card-body">' . $accessBody . '</div></section>';

        // Tags
        $otags = '';
        foreach (Tags::decode($o['tags'] ?? null) as $tk => $tv) {
            $otags .= $tk . '=' . $tv . "\n";
        }
        $hot = self::h($otags);
        $tagsAction = $this->link('/object/tags');
        $tags = <<<HTML
<section class="card" aria-labelledby="tags-h"><div class="card-head"><div><h2 id="tags-h">{$this->iconHtml('tag')}Tags</h2><p class="card-desc">Lifecycle and replication rules can select objects by tag.</p></div></div>
<div class="card-body"><form method="post" action="$tagsAction" class="form">$hidden
  <div class="field"><label for="ot" class="sr-only">Tags</label><textarea id="ot" name="tags" rows="3" class="mono" spellcheck="false" placeholder="type=invoice" aria-describedby="ot-help">$hot</textarea>
  <span class="help" id="ot-help">One <code>key=value</code> per line, up to 10.</span></div>
  <div class="form-actions"><button class="btn btn-sm">Save tags</button></div>
</form></div></section>
HTML;

        $lockCard = (int) $b['lock_enabled'] === 1 ? $this->lockCard($b, $o) : '';
        $versionsCard = $versions ? $this->versionsCard($b, $key, $versions) : '';

        // Share result (after "Create link")
        $shareBox = '';
        if ($shareUrl !== null) {
            $hours = $shareExpires / 3600;
            $label = $hours >= 24 ? ($hours / 24) . ($hours === 24 ? ' day' : ' days') : $hours . ($hours === 1 ? ' hour' : ' hours');
            $shareBox = '<section class="card is-highlight" aria-labelledby="share-h"><div class="card-head"><div><h2 id="share-h">' . Ui::icon('link') . 'Share link created</h2>'
                . '<p class="card-desc">Anyone with this link can download the object for the next ' . self::h($label) . ', without signing in.</p></div></div>'
                . '<div class="card-body">' . Ui::copyField('share-url', $shareUrl, 'Share link') . '</div></section>';
        }

        // Header actions
        $download = $this->link('/download', ['b' => $bucket, 'k' => $key]);
        $shareForm = '<h2>Share a link</h2><form method="post" action="' . $this->link('/object/share') . '" class="form">' . $hidden
            . '<p class="help">The link works without signing in, until it expires.</p>'
            . '<div class="field"><label for="expires">Valid for</label><select id="expires" name="expires">'
            . '<option value="3600">1 hour</option><option value="86400" selected>1 day</option><option value="259200">3 days</option><option value="604800">7 days</option></select></div>'
            . '<div class="form-actions"><button class="btn btn-primary">' . Ui::icon('link') . 'Create link</button></div></form>';
        $actions = ($ssec ? '' : '<a class="btn btn-primary" href="' . $download . '">' . Ui::icon('download') . 'Download</a>')
            . ($ssec ? '' : Ui::popover(Ui::icon('link') . 'Share', $shareForm))
            . Ui::menu(Ui::icon('more'), [
                '<button type="button" role="menuitem" class="menu-item js-only" data-copy-text="' . $hk . '">' . Ui::icon('copy') . '<span>Copy key</span></button>',
                Ui::menuLink($this->link('/browse', ['b' => $bucket, 'p' => $prefix]), 'Open folder', 'folder'),
                '<div class="menu-sep" role="separator"></div>',
                Ui::menuForm($this->link('/browse/delete'), $csrf . '<input type="hidden" name="b" value="' . $hb . '"><input type="hidden" name="keys[]" value="' . $hk . '">',
                    'Delete object…', 'trash', true, 'Delete ' . $leaf . '?' . ($b['versioning'] === 'Enabled' ? ' Older versions are kept, and you can restore it from them.' : ' This cannot be undone.')),
            ], 'More actions', 'btn btn-icon');
        $meta = '<span>' . self::bytes((int) $o['size']) . '</span><span class="dot"></span><span>Modified ' . Ui::relTime((int) $o['modified_at']) . '</span>'
            . ($isPublic || $bucketPublic ? Ui::pill('Public', 'info', 'globe') : '');
        $header = Ui::header($leaf, $this->crumbs($bucket, $prefix, $leaf), $meta, $actions, Ui::fileIcon($leaf));
        $body = $header . $shareBox
            . '<div class="split"><div class="stack">' . $details . $versionsCard . '</div><div class="stack">' . $access . $lockCard . $tags . '</div></div>';
        $this->page($leaf, $body, 'buckets');
    }

    private function deletedObjectPage(array $b, string $key, array $versions): void
    {
        $slash = strrpos(rtrim($key, '/'), '/');
        $prefix = $slash === false ? '' : substr($key, 0, $slash + 1);
        $leaf = $slash === false ? $key : substr($key, $slash + 1);
        $header = Ui::header($leaf, $this->crumbs($b['name'], $prefix, $leaf), Ui::pill('Deleted', 'danger', 'trash'), '', Ui::fileIcon($leaf));
        $body = $header . Ui::banner('info', '<strong>This object is deleted.</strong> Its latest version is a delete marker. Remove the marker below to bring back the version under it.')
            . $this->versionsCard($b, $key, $versions);
        $this->page($leaf, $body, 'buckets');
    }

    private function lockCard(array $b, array $o): string
    {
        $csrf = $this->csrfField();
        $hb = self::h($b['name']);
        $hk = self::h($o['object_key']);
        $hv = self::h($o['version_id']);
        $retained = $o['lock_mode'] !== '' && (int) $o['lock_until'] > time();
        $ret = $retained
            ? self::h(ucfirst(strtolower($o['lock_mode']))) . ' mode until ' . self::when((int) $o['lock_until'])
            : 'None';
        $hold = (int) $o['legal_hold'] === 1;
        $action = $this->link('/object/legal-hold');
        $btn = $hold ? 'Release legal hold' : 'Place legal hold';
        $val = $hold ? 'OFF' : 'ON';
        $holdText = $hold ? 'On. This version cannot be deleted until the hold is released.' : 'Off';
        $pill = $retained || $hold ? Ui::pill('Protected', 'warn', 'lock') : Ui::pill('Not protected');
        $icon = Ui::icon('lock');
        return <<<HTML
<section class="card" aria-labelledby="lock-h">
  <div class="card-head"><div><h2 id="lock-h">{$icon}Object lock</h2><p class="card-desc">For the current version.</p></div>$pill</div>
  <div class="card-body">
    <dl class="kv"><dt>Retention</dt><dd>$ret</dd><dt>Legal hold</dt><dd>$holdText</dd></dl>
    <form method="post" action="$action">
      $csrf<input type="hidden" name="b" value="$hb"><input type="hidden" name="k" value="$hk"><input type="hidden" name="v" value="$hv"><input type="hidden" name="status" value="$val">
      <button class="btn btn-sm">$btn</button>
    </form>
  </div>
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
            $pills = ((int) $v['is_latest'] === 1 ? Ui::pill('Latest', 'accent') : '')
                . ($marker ? Ui::pill('Delete marker', 'danger') : '')
                . (!$marker && ((int) $v['legal_hold'] === 1 || (int) $v['lock_until'] > time()) ? Ui::pill('Locked', 'warn', 'lock') : '');
            $dl = $marker ? '' : '<a class="btn btn-sm btn-icon btn-ghost" href="' . $this->link('/download', ['b' => $b['name'], 'k' => $key, 'v' => $v['version_id']]) . '" aria-label="Download version ' . $hv . '" title="Download">' . Ui::icon('download') . '</a>';
            $label = $marker ? 'Remove delete marker' : 'Delete version';
            $confirm = $marker ? 'Remove this delete marker? The version below it becomes current again.' : 'Permanently delete this version? This cannot be undone.';
            $rows .= '<tr><td><div class="cell-name"><div><span class="mono" title="' . $hv . '">' . self::h(strlen($v['version_id']) > 14 ? substr($v['version_id'], 0, 12) . '…' : $v['version_id']) . '</span>' . $pills . '</div></div></td>'
                . '<td class="num">' . ($marker ? '<span class="muted">—</span>' : self::bytes((int) $v['size'])) . '</td>'
                . '<td class="hide-sm">' . Ui::relTime((int) $v['modified_at']) . '</td>'
                . '<td class="col-actions">' . $dl
                . '<form method="post" action="' . $del . '" class="nowrap" data-confirm="' . self::h($confirm) . '">'
                . $csrf . '<input type="hidden" name="b" value="' . $hb . '"><input type="hidden" name="k" value="' . $hk . '"><input type="hidden" name="v" value="' . $hv . '">'
                . '<button class="btn btn-sm btn-icon btn-ghost" aria-label="' . $label . ' ' . $hv . '" title="' . $label . '">' . Ui::icon($marker ? 'refresh' : 'trash') . '</button></form></td></tr>';
        }
        return '<section class="card" aria-labelledby="versions-h"><div class="card-head"><div><h2 id="versions-h">' . Ui::icon('history') . 'Versions</h2>'
            . '<p class="card-desc">Newest first. Deleting a version is permanent; versions under retention or legal hold cannot be deleted.</p></div>'
            . Ui::pill(number_format(count($versions)), 'neutral') . '</div>'
            . '<div class="table-wrap"><table><caption class="sr-only">Versions of ' . $hk . '</caption><thead><tr><th scope="col">Version</th><th scope="col" class="num">Size</th><th scope="col" class="hide-sm">Modified</th><th scope="col"><span class="sr-only">Actions</span></th></tr></thead><tbody>'
            . $rows . '</tbody></table></div></section>';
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
        $keys = $this->store->db->all('SELECT * FROM access_keys ORDER BY created_at');
        $items = '';
        foreach ($keys as $k) {
            $ak = self::h($k['access_key']);
            $self = $k['access_key'] === $this->key['access_key'];
            $hidden = $csrf . '<input type="hidden" name="ak" value="' . $ak . '">';
            $role = $k['is_admin'] ? Ui::pill('Admin', 'accent', 'shield') : ($k['readonly'] ? Ui::pill('Read only', 'neutral', 'eye') : Ui::pill('Read and write', 'neutral', 'key'));
            $scope = trim($k['buckets']) === '*' ? 'All buckets' : self::h(str_replace(',', ', ', $k['buckets']));
            $status = $k['enabled'] ? Ui::pill('Active', 'ok', 'check') : Ui::pill('Disabled', 'danger');
            $hasPolicy = trim((string) ($k['policy'] ?? '')) !== '';
            $name = trim((string) $k['name']) !== '' ? self::h($k['name']) : '<span class="muted">Unnamed key</span>';
            $menu = $self ? '' : Ui::menu(Ui::icon('more'), [
                Ui::menuForm($this->link('/keys/toggle'), $hidden, $k['enabled'] ? 'Disable key' : 'Enable key', $k['enabled'] ? 'lock' : 'check'),
                '<div class="menu-sep" role="separator"></div>',
                Ui::menuForm($this->link('/keys/delete'), $hidden, 'Delete key…', 'trash', true, 'Delete this key? Apps using it will stop working straight away.'),
            ], 'Actions for key ' . $k['access_key']);
            $row = '<div class="key-row"><div class="key-id"><span class="key-name">' . $name . ($self ? Ui::pill('You', 'info') : '') . '</span>'
                . '<span class="key-ak">' . $ak . '<button type="button" class="btn btn-sm btn-icon btn-ghost js-only" data-copy-text="' . $ak . '" aria-label="Copy access key ' . $ak . '" title="Copy">' . Ui::icon('copy') . '</button></span></div>'
                . '<div class="key-meta">' . $role . ($hasPolicy && !$k['is_admin'] ? Ui::pill('Policy', 'warn', 'shield') : '') . $status
                . '<span>' . Ui::icon('bucket', null, 'sr-only') . $scope . '</span><span class="faint">Created ' . Ui::relTime((int) $k['created_at']) . '</span></div>'
                . '<div>' . $menu . '</div></div>';
            if ($k['is_admin']) {
                // Admin keys always have full access; a policy would only limit their API
                // requests and not the console, which is misleading. One saved by an older
                // version can still be removed.
                $extra = '<div class="key-extra key-note"><span>Admin keys have full access, so they take no policy. To limit an app, give it its own key that is not an admin key.</span>'
                    . ($hasPolicy ? '<form method="post" action="' . $this->link('/keys/policy') . '">' . $hidden . '<input type="hidden" name="policy" value=""><button class="btn btn-sm">Remove the old policy</button></form>' : '')
                    . '</div>';
            } else {
                $extra = '<div class="key-extra"><details class="key-policy"' . ($hasPolicy ? '' : '') . '><summary>' . Ui::icon('chevron-right') . ($hasPolicy ? 'Edit policy' : 'Add a policy') . '</summary>'
                    . '<form method="post" action="' . $this->link('/keys/policy') . '" class="form">' . $hidden
                    . '<div class="field"><label for="pol-' . $ak . '">IAM policy (JSON)</label>'
                    . '<textarea id="pol-' . $ak . '" name="policy" rows="10" class="mono" spellcheck="false" aria-describedby="polh-' . $ak . '" placeholder=\'{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::my-bucket/*"}]}\'>'
                    . self::h((string) ($k['policy'] ?? '')) . '</textarea>'
                    . '<span class="help" id="polh-' . $ak . '">Narrows what this key can do within its buckets: actions, key prefixes, IP ranges, tags. You can use <code>${aws:username}</code> (the key\'s name) in resources. Leave it empty to remove the policy.</span></div>'
                    . '<div class="form-actions"><button class="btn btn-sm btn-primary">Save policy</button></div></form></details></div>';
            }
            $items .= '<li>' . $row . $extra . '</li>';
        }
        $new = '';
        if (!empty($_SESSION['new_key'])) {
            [$nak, $nsk] = $_SESSION['new_key'];
            unset($_SESSION['new_key']);
            $env = "AWS_ACCESS_KEY_ID=$nak\nAWS_SECRET_ACCESS_KEY=$nsk";
            $new = '<section class="card is-highlight" aria-labelledby="newkey-h"><div class="card-head"><div><h2 id="newkey-h">' . Ui::icon('key') . 'Your new key is ready</h2>'
                . '<p class="card-desc">Copy the secret key now and keep it somewhere safe. For your security it is <strong>not shown again</strong>; if you lose it, delete the key and create a new one.</p></div></div>'
                . '<div class="card-body"><div class="secret-grid"><label for="nak">Access key</label>' . Ui::copyField('nak', $nak, 'access key')
                . '<label for="nsk">Secret key</label>' . Ui::copyField('nsk', $nsk, 'secret key') . '</div>'
                . Ui::code('new-env', $env, 'Both keys as environment variables') . '</div></section>';
        }
        $create = $this->link('/keys/create');
        $form = <<<HTML
<h2>Create an access key</h2>
<form method="post" action="$create" class="form">$csrf
  <div class="field"><label for="key-name">Name</label><input id="key-name" name="name" maxlength="60" placeholder="e.g. laravel-app" autocomplete="off" aria-describedby="key-name-help"><span class="help" id="key-name-help">Say what uses it, so you know what breaks if you delete it.</span></div>
  <fieldset><legend>Permission</legend>
    <div class="choice-cards">
      <label class="choice-card"><input type="radio" name="role" value="readwrite" checked><span>Read and write<small>Upload, download and delete objects.</small></span></label>
      <label class="choice-card"><input type="radio" name="role" value="readonly"><span>Read only<small>List and download objects.</small></span></label>
      <label class="choice-card"><input type="radio" name="role" value="admin"><span>Admin<small>All buckets, all keys, console sign-in.</small></span></label>
    </div>
  </fieldset>
  <div class="field"><label for="key-buckets">Buckets</label><input id="key-buckets" name="buckets" class="mono" spellcheck="false" autocomplete="off" placeholder="All buckets" aria-describedby="key-buckets-help"><span class="help" id="key-buckets-help">Leave empty for all buckets, or list them separated by commas. Ignored for admin keys.</span></div>
  <div class="form-actions"><button class="btn btn-primary">Create key</button></div>
</form>
HTML;
        $actions = Ui::popover(Ui::icon('plus') . 'Create key', $form, 'btn btn-primary', 'is-wide');
        $header = Ui::header('Access keys', [], 'Keys let apps and S3 tools sign requests. Give each app its own key, limited to the buckets it needs.', $actions);
        $list = '<section class="card" aria-labelledby="keys-h"><div class="card-head"><div><h2 id="keys-h">' . number_format(count($keys)) . ' ' . (count($keys) === 1 ? 'key' : 'keys') . '</h2>'
            . '<p class="card-desc">Only admin keys can sign in to this console.</p></div></div>'
            . '<ul class="key-list" role="list">' . $items . '</ul></section>';
        $this->page('Access keys', $header . $new . $list, 'keys');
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
        $total = @disk_total_space($dir);
        $stats = $this->store->bucketStats();
        $objects = array_sum(array_column($stats, 'objects'));
        $bytes = array_sum(array_column($stats, 'bytes'));
        $base = $this->r->baseUrl();
        $endpoint = self::h($base);
        $region = self::h($this->config['region']);

        // Tiles: storage, objects, data integrity, queues.
        if ($free === false || $total === false || $total <= 0) {
            $storage = '<div class="stat-value">Unknown</div><div class="stat-sub">The disk size could not be read.</div>';
        } else {
            $used = max(0.0, $total - $free);
            $storage = '<div class="stat-value">' . self::bytes($free) . ' free</div>'
                . '<meter min="0" max="1" low="0.75" high="0.9" optimum="0" value="' . round($used / $total, 4) . '" aria-label="Disk used"></meter>'
                . '<div class="stat-sub">' . self::bytes($used) . ' of ' . self::bytes($total) . ' used</div>';
        }
        $scrub = Scrub::lastReport($this->store);
        $bad = [];
        if ($scrub) {
            $bad = array_merge(array_map(fn ($x) => ['Corrupt'] + $x, $scrub['corrupt']), array_map(fn ($x) => ['Missing'] + $x, $scrub['missing']));
            $integrity = $bad ? Ui::pill(count($bad) . (count($bad) === 1 ? ' problem' : ' problems'), 'danger', 'alert')
                : (!empty($scrub['complete']) ? Ui::pill('No problems', 'ok', 'check') : Ui::pill('In progress', 'info', 'clock'));
            $integritySub = !empty($scrub['complete']) ? 'Checked ' . Ui::relTime((int) $scrub['finished_at']) : 'The next scrub run carries on';
        } else {
            $integrity = Ui::pill('Never checked', 'warn', 'alert');
            $integritySub = 'Run a scrub from cron';
        }
        $repl = (int) ($this->store->db->one('SELECT COUNT(*) AS n FROM repl_queue')['n'] ?? 0);
        $events = (int) ($this->store->db->one('SELECT COUNT(*) AS n FROM event_queue')['n'] ?? 0);
        $tiles = '<div class="stats">'
            . '<div class="stat"><div class="stat-label">' . Ui::icon('server') . 'Storage</div>' . $storage . '</div>'
            . '<div class="stat"><div class="stat-label">' . Ui::icon('file') . 'Objects</div><div class="stat-value">' . number_format($objects) . '</div>'
            . '<div class="stat-sub">' . self::bytes($bytes) . ' in ' . number_format(count($stats)) . ' ' . (count($stats) === 1 ? 'bucket' : 'buckets') . '</div></div>'
            . '<div class="stat"><div class="stat-label">' . Ui::icon('shield') . 'Data integrity</div><div class="stat-value">' . $integrity . '</div><div class="stat-sub">' . $integritySub . '</div></div>'
            . '<div class="stat"><div class="stat-label">' . Ui::icon('activity') . 'Queues</div><div class="stat-value">' . number_format($repl + $events) . '</div>'
            . '<div class="stat-sub">' . number_format($repl) . ' replication, ' . number_format($events) . ' notification</div></div>'
            . '</div>';

        $kv = static function (array $rows): string {
            $out = '';
            foreach ($rows as $k => $v) {
                $out .= '<dt>' . self::h($k) . '</dt><dd>' . $v . '</dd>';
            }
            return '<dl class="kv">' . $out . '</dl>';
        };
        $connection = $kv([
            'S3 endpoint' => '<span class="mono">' . $endpoint . '</span>',
            'Region' => '<span class="mono">' . $region . '</span>',
            'Addressing' => 'Path style' . ($this->config['virtual_host_domain'] ? ' and virtual-host style' : ''),
            'Version' => self::h(S3S_VERSION),
        ]);
        $limits = $kv([
            'Largest upload' => self::bytes((int) $this->config['max_object_size']) . ' per PUT or part',
            'Time limit' => ((int) ini_get('max_execution_time') === 0 ? 'None' : self::h(ini_get('max_execution_time')) . ' s') . ' per request',
            'PHP' => self::h(PHP_VERSION . ' (' . PHP_SAPI . ')'),
        ]);
        $metrics = $this->config['metrics_token'] ? Ui::pill('On', 'ok') . ' <span class="mono">' . self::h($base) . '/minio/v2/metrics/cluster</span> with the bearer token from config.php'
            : Ui::pill('Off', 'neutral') . ' Set <span class="mono">metrics_token</span> in config.php to turn it on.';
        $audit = $this->config['audit_log'] ? Ui::pill('On', 'ok') . ' <span class="mono">' . self::h($this->config['audit_log']) . '</span>'
            : Ui::pill('Off', 'neutral') . ' Set <span class="mono">audit_log</span> in config.php to a file path.';
        $monitoring = $kv([
            'Health checks' => '<span class="mono">/minio/health/live</span>, <span class="mono">/minio/health/ready</span>',
            'Prometheus' => $metrics,
            'Audit log' => $audit,
        ]);

        if ($scrub) {
            $summary = (!empty($scrub['complete']) ? 'Last check finished ' . self::h(self::when((int) $scrub['finished_at'])) . ': '
                    : 'A check is in progress. So far: ') . number_format((int) $scrub['checked']) . ' files, ' . self::bytes((int) $scrub['bytes']) . '.'
                . ((int) $scrub['skipped'] > 0 ? ' ' . number_format((int) $scrub['skipped']) . ' older files have no checksum yet; run scrub with <span class="mono">--backfill</span>.' : '');
            $list = '';
            foreach (array_slice($bad, 0, 20) as $x) {
                $list .= '<li>' . Ui::pill($x[0], 'danger') . '<span class="mono">' . self::h($x['bucket'] . '/' . $x['key']) . '</span>'
                    . ($x['version_id'] !== 'null' ? '<span class="faint">version ' . self::h($x['version_id']) . '</span>' : '') . '</li>';
            }
            $scrubBody = '<p>' . $summary . '</p>'
                . ($list !== '' ? '<ul class="problem-list" role="list">' . $list . '</ul>'
                    . (count($bad) > 20 ? '<p class="help">Showing the first 20 of ' . number_format(count($bad)) . '.</p>' : '')
                    . Ui::banner('warn', 'Upload these objects again from a replica or a backup.') : '');
        } else {
            $scrubBody = '<p>The data has not been checked yet.</p>';
        }
        $scrubBody .= '<p class="help">Run <span class="mono">php bin/s3store.php scrub</span> weekly from cron to catch disk corruption (bitrot).</p>';

        $laravel = "AWS_ACCESS_KEY_ID=your-access-key\nAWS_SECRET_ACCESS_KEY=your-secret-key\nAWS_DEFAULT_REGION={$this->config['region']}\nAWS_BUCKET=your-bucket\nAWS_ENDPOINT=$base\nAWS_USE_PATH_STYLE_ENDPOINT=true";
        $rclone = "[mystore]\ntype = s3\nprovider = Other\naccess_key_id = your-access-key\nsecret_access_key = your-secret-key\nendpoint = $base\nregion = {$this->config['region']}\nforce_path_style = true";
        $card = static fn (string $id, string $icon, string $title, string $desc, string $body): string =>
            '<section class="card" aria-labelledby="' . $id . '"><div class="card-head"><div><h2 id="' . $id . '">' . Ui::icon($icon) . self::h($title) . '</h2>'
            . ($desc !== '' ? '<p class="card-desc">' . $desc . '</p>' : '') . '</div></div><div class="card-body">' . $body . '</div></section>';

        $body = Ui::header('Server', [], 'Health, limits and how to connect apps and tools to this store.')
            . $tiles
            . '<div class="split">'
            . '<div class="stack">'
            . $card('conn-h', 'globe', 'Connection', 'Point S3 clients at this endpoint.', $connection)
            . $card('integrity-h', 'shield', 'Data integrity', '', $scrubBody)
            . $card('mon-h', 'activity', 'Monitoring', '', $monitoring)
            . $card('limits-h', 'settings', 'Limits', 'Set by config.php and PHP.', $limits)
            . '</div><div class="stack">'
            . $card('laravel-h', 'file-code', 'Laravel', 'Add these to <span class="mono">.env</span> and use the <span class="mono">s3</span> disk.', Ui::code('laravel-env', $laravel, 'Laravel .env settings'))
            . $card('rclone-h', 'file-code', 'rclone', 'Add this remote to <span class="mono">rclone.conf</span>.', Ui::code('rclone-conf', $rclone, 'rclone remote'))
            . '</div></div>';
        $this->page('Server', $body, 'server');
    }
}
