<?php
declare(strict_types=1);

namespace S3Store\Console;

/**
 * Small view helpers for the console: escaping, icons, pills, menus, popovers, page
 * headers and empty states. Everything returns HTML strings and escapes what it is given,
 * except arguments named $html, which must already be safe markup.
 *
 * Icons are line icons drawn in the style of Lucide (https://lucide.dev, ISC licence),
 * output once per page as an inline SVG sprite and used with <use href="#i-name">.
 */
final class Ui
{
    private const ICONS = [
        'logo' => '<rect x="3" y="3" width="18" height="18" rx="5" fill="currentColor" stroke="none"/><path d="M8 9.5h8M8 12.5h8M8 15.5h5" stroke="#fff" stroke-width="1.8"/>',
        'bucket' => '<ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M3 5v14a9 3 0 0 0 18 0V5"/><path d="M3 12a9 3 0 0 0 18 0"/>',
        'key' => '<circle cx="7.5" cy="15.5" r="5.5"/><path d="m21 2-9.6 9.6"/><path d="m15.5 7.5 3 3L22 7l-3-3"/>',
        'server' => '<rect width="20" height="8" x="2" y="2" rx="2"/><rect width="20" height="8" x="2" y="14" rx="2"/><path d="M6 6h.01M6 18h.01"/>',
        'folder' => '<path d="M20 20a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9a2 2 0 0 1-1.69-.9L9.6 3.9A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2Z"/>',
        'folder-plus' => '<path d="M20 20a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9a2 2 0 0 1-1.69-.9L9.6 3.9A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2Z"/><path d="M12 10v6M9 13h6"/>',
        'file' => '<path d="M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z"/><path d="M14 2v4a2 2 0 0 0 2 2h4"/>',
        'file-text' => '<path d="M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z"/><path d="M14 2v4a2 2 0 0 0 2 2h4"/><path d="M8 13h8M8 17h5"/>',
        'file-code' => '<path d="M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z"/><path d="M14 2v4a2 2 0 0 0 2 2h4"/><path d="m10 13-2 2 2 2M14 17l2-2-2-2"/>',
        'image' => '<rect width="18" height="18" x="3" y="3" rx="2"/><circle cx="9" cy="9" r="2"/><path d="m21 15-3.09-3.09a2 2 0 0 0-2.82 0L6 21"/>',
        'video' => '<path d="m16 13 5.2 3.5a.5.5 0 0 0 .8-.4V7.9a.5.5 0 0 0-.8-.4L16 11"/><rect x="2" y="6" width="14" height="12" rx="2"/>',
        'audio' => '<path d="M9 18V5l12-2v13"/><circle cx="6" cy="18" r="3"/><circle cx="18" cy="16" r="3"/>',
        'archive' => '<rect width="20" height="5" x="2" y="3" rx="1"/><path d="M4 8v11a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8"/><path d="M10 12h4"/>',
        'upload' => '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><path d="m17 8-5-5-5 5"/><path d="M12 3v12"/>',
        'download' => '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><path d="m7 10 5 5 5-5"/><path d="M12 15V3"/>',
        'link' => '<path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/>',
        'lock' => '<rect width="18" height="11" x="3" y="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>',
        'shield' => '<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/>',
        'trash' => '<path d="M3 6h18"/><path d="M19 6v14c0 1-1 2-2 2H7c-1 0-2-1-2-2V6"/><path d="M8 6V4c0-1 1-2 2-2h4c1 0 2 1 2 2v2"/>',
        'more' => '<circle cx="12" cy="12" r="1"/><circle cx="19" cy="12" r="1"/><circle cx="5" cy="12" r="1"/>',
        'copy' => '<rect width="14" height="14" x="8" y="8" rx="2"/><path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"/>',
        'check' => '<path d="M20 6 9 17l-5-5"/>',
        'x' => '<path d="M18 6 6 18M6 6l12 12"/>',
        'chevron-right' => '<path d="m9 18 6-6-6-6"/>',
        'chevron-down' => '<path d="m6 9 6 6 6-6"/>',
        'search' => '<circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/>',
        'plus' => '<path d="M5 12h14M12 5v14"/>',
        'refresh' => '<path d="M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8"/><path d="M21 3v5h-5"/><path d="M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16"/><path d="M8 16H3v5"/>',
        'settings' => '<path d="M20 7h-9M14 17H5"/><circle cx="17" cy="17" r="3"/><circle cx="7" cy="7" r="3"/>',
        'external' => '<path d="M15 3h6v6M10 14 21 3M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/>',
        'menu' => '<path d="M4 6h16M4 12h16M4 18h16"/>',
        'logout' => '<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><path d="m16 17 5-5-5-5"/><path d="M21 12H9"/>',
        'eye' => '<path d="M2.06 12.35a1 1 0 0 1 0-.7 10.75 10.75 0 0 1 19.88 0 1 1 0 0 1 0 .7 10.75 10.75 0 0 1-19.88 0"/><circle cx="12" cy="12" r="3"/>',
        'info' => '<circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/>',
        'alert' => '<path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3"/><path d="M12 9v4M12 17h.01"/>',
        'check-circle' => '<circle cx="12" cy="12" r="10"/><path d="m9 12 2 2 4-4"/>',
        'globe' => '<circle cx="12" cy="12" r="10"/><path d="M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20M2 12h20"/>',
        'history' => '<path d="M3 12a9 9 0 1 0 9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"/><path d="M3 3v5h5"/><path d="M12 7v5l4 2"/>',
        'tag' => '<path d="M12.586 2.586A2 2 0 0 0 11.172 2H4a2 2 0 0 0-2 2v7.172a2 2 0 0 0 .586 1.414l8.704 8.704a2.426 2.426 0 0 0 3.42 0l6.58-6.58a2.426 2.426 0 0 0 0-3.42z"/><circle cx="7.5" cy="7.5" r="1"/>',
        'activity' => '<path d="M22 12h-4l-3 9L9 3l-3 9H2"/>',
        'webhook' => '<path d="M18 16.98h-5.99c-1.1 0-1.95.94-2.48 1.9A4 4 0 0 1 2 17c.01-.7.2-1.4.57-2"/><path d="m6 17 3.13-5.78c.53-.97.1-2.18-.5-3.1a4 4 0 1 1 6.89-4.06"/><path d="m12 6 3.13 5.73C15.66 12.7 16.9 13 18 13a4 4 0 0 1 0 8"/>',
        'clock' => '<circle cx="12" cy="12" r="10"/><path d="M12 6v6l4 2"/>',
    ];

    /** Extension => icon, for the object browser. */
    private const KINDS = [
        'image' => ['jpg', 'jpeg', 'png', 'gif', 'webp', 'svg', 'avif', 'bmp', 'ico', 'heic', 'tif', 'tiff'],
        'video' => ['mp4', 'mov', 'webm', 'mkv', 'avi', 'm4v'],
        'audio' => ['mp3', 'wav', 'ogg', 'flac', 'm4a', 'aac', 'opus'],
        'archive' => ['zip', 'gz', 'tgz', 'tar', 'bz2', 'xz', '7z', 'rar', 'zst'],
        'file-code' => ['js', 'ts', 'json', 'php', 'py', 'rb', 'go', 'rs', 'java', 'css', 'html', 'xml', 'yml', 'yaml', 'sh', 'sql', 'toml'],
        'file-text' => ['txt', 'md', 'csv', 'log', 'pdf', 'doc', 'docx', 'rtf', 'odt', 'xls', 'xlsx', 'ppt', 'pptx'],
    ];

    public static function h(string|int|float|null $s): string
    {
        return htmlspecialchars((string) $s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    }

    /** The icon sprite, output once at the top of <body>. */
    public static function sprite(): string
    {
        $out = '';
        foreach (self::ICONS as $name => $paths) {
            $out .= '<symbol id="i-' . $name . '" viewBox="0 0 24 24">' . $paths . '</symbol>';
        }
        return '<svg class="sprite" aria-hidden="true" focusable="false" xmlns="http://www.w3.org/2000/svg">' . $out . '</svg>';
    }

    /** An icon. Decorative unless a $label is given, which screen readers then read. */
    public static function icon(string $name, ?string $label = null, string $class = ''): string
    {
        $a11y = $label === null ? ' aria-hidden="true"' : ' role="img" aria-label="' . self::h($label) . '"';
        return '<svg class="icon' . ($class !== '' ? ' ' . $class : '') . '"' . $a11y . ' focusable="false"><use href="#i-' . self::h($name) . '"/></svg>';
    }

    /** The icon for an object key, by its extension. */
    public static function fileIcon(string $key): string
    {
        $ext = strtolower(pathinfo($key, PATHINFO_EXTENSION));
        foreach (self::KINDS as $icon => $exts) {
            if (in_array($ext, $exts, true)) {
                return $icon;
            }
        }
        return 'file';
    }

    /** A status pill. $tone: neutral, accent, ok, warn, danger, info. */
    public static function pill(string $text, string $tone = 'neutral', ?string $icon = null): string
    {
        return '<span class="pill pill-' . self::h($tone) . '">' . ($icon !== null ? self::icon($icon) : '') . self::h($text) . '</span>';
    }

    /** "3 days ago", with the exact UTC time as a tooltip and machine-readable datetime. */
    public static function relTime(int $ts): string
    {
        $d = time() - $ts;
        $text = match (true) {
            $d < 0 => gmdate('j M Y', $ts),
            $d < 60 => 'just now',
            $d < 3600 => intdiv($d, 60) . ' min ago',
            $d < 86400 => intdiv($d, 3600) . ' h ago',
            $d < 86400 * 2 => 'yesterday',
            $d < 86400 * 30 => intdiv($d, 86400) . ' days ago',
            default => gmdate('j M Y', $ts),
        };
        return '<time datetime="' . gmdate('Y-m-d\TH:i:s\Z', $ts) . '" title="' . gmdate('j M Y, H:i', $ts) . ' UTC">' . $text . '</time>';
    }

    /**
     * The page header: breadcrumbs ($crumbs as [label, href|null] pairs), the <h1>,
     * an optional line under it and action buttons on the right.
     */
    public static function header(string $title, array $crumbs = [], string $metaHtml = '', string $actionsHtml = '', string $iconName = ''): string
    {
        $c = '';
        if ($crumbs) {
            $items = [];
            foreach ($crumbs as [$label, $href]) {
                $items[] = $href === null
                    ? '<li><span aria-current="page">' . self::h($label) . '</span></li>'
                    : '<li><a href="' . $href . '">' . self::h($label) . '</a></li>';
            }
            $c = '<nav class="crumbs" aria-label="Breadcrumb"><ol>' . implode('', $items) . '</ol></nav>';
        }
        $icon = $iconName !== '' ? '<span class="title-icon">' . self::icon($iconName) . '</span>' : '';
        return '<header class="page-header">' . $c
            . '<div class="title-row"><div class="title-main">' . $icon . '<div class="title-text"><h1>' . self::h($title) . '</h1>'
            . ($metaHtml !== '' ? '<p class="page-meta">' . $metaHtml . '</p>' : '') . '</div></div>'
            . ($actionsHtml !== '' ? '<div class="page-actions">' . $actionsHtml . '</div>' : '') . '</div></header>';
    }

    /**
     * A dropdown menu. Works without JavaScript (it is a <details>); app.js adds closing
     * on Escape or a click outside, arrow-key movement and positioning.
     * $itemsHtml are menu entries built with menuLink() / menuForm().
     */
    public static function menu(string $summaryHtml, array $itemsHtml, string $label, string $summaryClass = 'btn btn-icon btn-ghost'): string
    {
        return '<details class="menu"><summary class="' . $summaryClass . '" aria-label="' . self::h($label) . '" title="' . self::h($label) . '">'
            . $summaryHtml . '</summary><div class="menu-list" role="menu" aria-label="' . self::h($label) . '">' . implode('', $itemsHtml) . '</div></details>';
    }

    public static function menuLink(string $href, string $label, string $icon = '', bool $danger = false): string
    {
        return '<a role="menuitem" class="menu-item' . ($danger ? ' is-danger' : '') . '" href="' . $href . '">'
            . ($icon !== '' ? self::icon($icon) : '') . '<span>' . self::h($label) . '</span></a>';
    }

    /** A menu entry that POSTs: $hiddenHtml holds the CSRF field and hidden inputs. */
    public static function menuForm(string $action, string $hiddenHtml, string $label, string $icon = '', bool $danger = false, string $confirm = '', bool $current = false): string
    {
        return '<form method="post" action="' . $action . '"' . ($confirm !== '' ? ' data-confirm="' . self::h($confirm) . '"' : '') . '>' . $hiddenHtml
            . '<button role="menuitem" class="menu-item' . ($danger ? ' is-danger' : '') . ($current ? ' is-current' : '') . '"'
            . ($current ? ' aria-current="true"' : '') . '>'
            . ($icon !== '' ? self::icon($icon) : '') . '<span>' . self::h($label) . '</span>'
            . ($current ? self::icon('check', null, 'menu-check') : '') . '</button></form>';
    }

    /** A popover panel holding a small form, opened by a button (a <details>, like menu()). */
    public static function popover(string $summaryHtml, string $panelHtml, string $summaryClass = 'btn', string $panelClass = ''): string
    {
        return '<details class="popover"><summary class="' . $summaryClass . '">' . $summaryHtml . '</summary>'
            . '<div class="popover-panel' . ($panelClass !== '' ? ' ' . $panelClass : '') . '">' . $panelHtml . '</div></details>';
    }

    public static function empty(string $icon, string $title, string $textHtml, string $actionHtml = ''): string
    {
        return '<div class="empty"><div class="empty-icon">' . self::icon($icon) . '</div><h2>' . self::h($title) . '</h2>'
            . '<p>' . $textHtml . '</p>' . ($actionHtml !== '' ? '<div class="empty-action">' . $actionHtml . '</div>' : '') . '</div>';
    }

    /** A read-only value with a copy button (app.js copies it; without JS it can be selected). */
    public static function copyField(string $id, string $value, string $label, bool $mono = true): string
    {
        $hid = self::h($id);
        return '<div class="copy-field"><label for="' . $hid . '" class="sr-only">' . self::h($label) . '</label>'
            . '<input id="' . $hid . '" readonly value="' . self::h($value) . '"' . ($mono ? ' class="mono"' : '') . ' spellcheck="false">'
            . '<button type="button" class="btn btn-icon js-only" data-copy="#' . $hid . '" aria-label="Copy ' . self::h($label) . '" title="Copy">'
            . self::icon('copy') . '</button></div>';
    }

    /** A code block with a copy button. */
    public static function code(string $id, string $text, string $label): string
    {
        $hid = self::h($id);
        return '<div class="code"><pre id="' . $hid . '" tabindex="0" aria-label="' . self::h($label) . '">' . self::h($text) . '</pre>'
            . '<button type="button" class="btn btn-sm btn-ghost js-only" data-copy="#' . $hid . '">' . self::icon('copy') . '<span>Copy</span></button></div>';
    }

    /** A status banner. $tone: ok, error, info, warn. */
    public static function banner(string $tone, string $textHtml, bool $dismiss = false): string
    {
        $icon = ['ok' => 'check-circle', 'error' => 'alert', 'warn' => 'alert', 'info' => 'info'][$tone] ?? 'info';
        $role = $tone === 'error' ? 'alert' : 'status';
        return '<div class="banner banner-' . self::h($tone) . '" role="' . $role . '">' . self::icon($icon) . '<div class="banner-text">' . $textHtml . '</div>'
            . ($dismiss ? '<button type="button" class="btn btn-icon btn-ghost js-only" data-dismiss aria-label="Dismiss">' . self::icon('x') . '</button>' : '')
            . '</div>';
    }
}
