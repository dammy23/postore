/*
 * S3 store console: progressive enhancement only. Every action is a real form POST that
 * works without this file; this adds dialogs, menus, copy buttons, filtering, bulk
 * selection, the mobile nav drawer and the upload tray. No inline handlers (strict CSP).
 */
(function () {
  'use strict';

  var doc = document;
  doc.documentElement.classList.add('js');
  var csrfMeta = doc.querySelector('meta[name="csrf"]');
  var csrf = csrfMeta ? csrfMeta.content : '';
  var reduceMotion = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  function $(sel, ctx) { return (ctx || doc).querySelector(sel); }
  function $$(sel, ctx) { return Array.prototype.slice.call((ctx || doc).querySelectorAll(sel)); }
  function closest(node, sel) { return node && node.closest ? node.closest(sel) : null; }

  function el(tag, cls, text) {
    var n = doc.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = text;
    return n;
  }

  function icon(name) {
    var ns = 'http://www.w3.org/2000/svg';
    var svg = doc.createElementNS(ns, 'svg');
    svg.setAttribute('class', 'icon');
    svg.setAttribute('aria-hidden', 'true');
    svg.setAttribute('focusable', 'false');
    var use = doc.createElementNS(ns, 'use');
    use.setAttribute('href', '#i-' + name);
    svg.appendChild(use);
    return svg;
  }

  function setIcon(container, name) {
    var use = container && $('use', container);
    if (use) use.setAttribute('href', '#i-' + name);
  }

  /** Tell screen-reader users something through the page's polite live region. */
  function announce(msg) {
    var live = $('#live');
    if (!live) return;
    live.textContent = '';
    setTimeout(function () { live.textContent = msg; }, 30);
  }

  function ready(fn) {
    if (doc.readyState === 'loading') doc.addEventListener('DOMContentLoaded', fn);
    else fn();
  }

  // ------------------------------------------------------------ confirm dialog

  var dialog = null;

  function buildDialog() {
    if (dialog || typeof HTMLDialogElement !== 'function') return dialog;
    dialog = el('dialog', 'dialog');
    dialog.setAttribute('aria-labelledby', 'confirm-title');
    dialog.setAttribute('aria-describedby', 'confirm-text');
    var body = el('div', 'dialog-body');
    var ic = el('div', 'dialog-icon');
    ic.appendChild(icon('alert'));
    var txt = el('div');
    var h = el('h2', null, 'Are you sure?');
    h.id = 'confirm-title';
    var p = el('p');
    p.id = 'confirm-text';
    txt.append(h, p);
    body.append(ic, txt);
    var foot = el('div', 'dialog-foot');
    var cancel = el('button', 'btn', 'Cancel');
    cancel.type = 'button';
    var ok = el('button', 'btn btn-danger', 'Delete');
    ok.type = 'button';
    foot.append(cancel, ok);
    dialog.append(body, foot);
    cancel.addEventListener('click', function () { dialog.close('cancel'); });
    ok.addEventListener('click', function () { dialog.close('ok'); });
    doc.body.appendChild(dialog);
    return dialog;
  }

  /** Ask before a destructive action; calls done(true) only if the person confirms. */
  function askConfirm(message, actionLabel, done) {
    var d = buildDialog();
    if (!d) { done(window.confirm(message)); return; }
    var opener = doc.activeElement;
    // "Delete x? More detail." becomes a title and a description.
    var q = message.indexOf('?');
    var split = q > 0 && q < 100;
    $('#confirm-title', d).textContent = split ? message.slice(0, q + 1) : 'Are you sure?';
    $('#confirm-text', d).textContent = split ? (message.slice(q + 1).trim() || 'This cannot be undone.') : message;
    $('.btn-danger', d).textContent = actionLabel || 'Delete';
    d.returnValue = '';
    var onClose = function () {
      d.removeEventListener('close', onClose);
      // An item in a menu is hidden once the menu closes: return focus to the menu button.
      var back = opener;
      if (back && back.offsetParent === null) back = back.closest('details') ? $('summary', back.closest('details')) : null;
      // After the browser's own focus restore, which can land on the hidden item.
      setTimeout(function () { if (back && back.focus && doc.contains(back)) back.focus(); }, 0);
      done(d.returnValue === 'ok');
    };
    d.addEventListener('close', onClose);
    d.showModal();
    // Safe default: Cancel has focus, so pressing Enter does not destroy anything.
    $('.btn:not(.btn-danger)', d).focus();
  }

  doc.addEventListener('submit', function (e) {
    var form = e.target;
    if (!(form instanceof HTMLFormElement) || !form.hasAttribute('data-confirm')) return;
    if (form.dataset.confirmed === '1') { form.dataset.confirmed = ''; return; }
    e.preventDefault();
    var submitter = e.submitter || null;
    var label = submitter ? (submitter.textContent || '').replace(/…/g, '').trim() : '';
    if (!/delete|remove|disable|stop/i.test(label)) label = 'Delete';
    askConfirm(form.dataset.confirm, label, function (yes) {
      if (!yes) return;
      form.dataset.confirmed = '1';
      if (form.requestSubmit) form.requestSubmit(submitter && submitter.form === form ? submitter : undefined);
      else form.submit();
    });
  });

  // Type-to-confirm: the button stays disabled until the typed text matches.
  function syncMatch(input) {
    var target = input.form && $('[data-confirm-target]', input.form);
    if (target) target.disabled = input.value.trim() !== input.dataset.confirmMatch;
  }
  doc.addEventListener('input', function (e) {
    if (e.target.matches && e.target.matches('[data-confirm-match]')) syncMatch(e.target);
  });
  ready(function () { $$('[data-confirm-match]').forEach(syncMatch); });

  // ----------------------------------------------------------- menus, popovers

  function openDetails() { return $$('details.menu[open], details.popover[open]'); }

  function closeAll(except) {
    openDetails().forEach(function (d) { if (d !== except && !(except && d.contains(except))) d.open = false; });
  }

  /** Keep an open panel on screen: fixed position, so tables don't clip it; flips up when needed. */
  function place(d) {
    var panel = $('.menu-list, .popover-panel', d);
    var summary = $('summary', d);
    if (!panel || !summary) return;
    panel.style.position = 'fixed';
    panel.style.right = 'auto';
    panel.style.top = '0px';
    panel.style.left = '0px';
    var s = summary.getBoundingClientRect();
    var pw = panel.offsetWidth;
    var ph = panel.offsetHeight;
    var vw = doc.documentElement.clientWidth;
    var vh = doc.documentElement.clientHeight;
    var left = panel.classList.contains('align-left') ? s.left : s.right - pw;
    left = Math.max(8, Math.min(left, vw - pw - 8));
    var top = s.bottom + 4;
    if (top + ph > vh - 8 && s.top - ph - 4 >= 8) top = s.top - ph - 4;
    panel.style.left = left + 'px';
    panel.style.top = Math.max(8, top) + 'px';
    panel.style.maxHeight = (vh - Math.max(8, top) - 8) + 'px';
    panel.style.overflowY = 'auto';
  }

  function unplace(d) {
    var panel = $('.menu-list, .popover-panel', d);
    if (!panel) return;
    ['position', 'top', 'left', 'right', 'maxHeight', 'overflowY'].forEach(function (p) { panel.style[p] = ''; });
  }

  function menuItems(d) {
    return $$('.menu-list [role="menuitem"]', d).filter(function (i) { return i.offsetParent !== null && !i.disabled; });
  }

  doc.addEventListener('toggle', function (e) {
    var d = e.target;
    if (!(d instanceof HTMLDetailsElement) || !d.matches('.menu, .popover')) return;
    var summary = $('summary', d);
    if (summary) summary.setAttribute('aria-expanded', d.open ? 'true' : 'false');
    if (d.open) {
      closeAll(d);
      place(d);
      if (d.classList.contains('menu')) {
        if (d.dataset.kbd === '1') { var first = menuItems(d)[0]; if (first) first.focus(); }
      } else {
        var field = $('input:not([type="hidden"]), textarea, select', d);
        if (field) field.focus();
      }
    } else {
      unplace(d);
    }
    d.dataset.kbd = '';
  }, true);

  doc.addEventListener('keydown', function (e) {
    var t = e.target;
    // A keyboard open moves focus to the first item; a mouse open leaves it on the button.
    if ((e.key === 'Enter' || e.key === ' ' || e.key === 'ArrowDown') && t.matches && t.matches('details.menu > summary')) {
      var d0 = t.parentNode;
      d0.dataset.kbd = '1';
      if (e.key === 'ArrowDown') {
        e.preventDefault();
        if (!d0.open) d0.open = true;
        else { var f = menuItems(d0)[0]; if (f) f.focus(); }
      }
      return;
    }
    if (e.key === 'Escape') {
      if ($('dialog[open]')) return; // the dialog handles its own Escape
      if (doc.body.classList.contains('nav-open')) { setNav(false); return; }
      var open = openDetails();
      if (!open.length) return;
      var inner = open[open.length - 1];
      inner.open = false;
      var s = $('summary', inner);
      if (s) s.focus();
      return;
    }
    var menu = closest(t, 'details.menu[open]');
    var cur = closest(t, '[role="menuitem"]');
    if (!menu || !cur) return;
    var items = menuItems(menu);
    var i = items.indexOf(cur);
    var next = null;
    if (e.key === 'ArrowDown') next = items[(i + 1) % items.length];
    else if (e.key === 'ArrowUp') next = items[(i - 1 + items.length) % items.length];
    else if (e.key === 'Home') next = items[0];
    else if (e.key === 'End') next = items[items.length - 1];
    else if (e.key === 'Tab') { menu.open = false; return; }
    else if ((e.key === 'Enter' || e.key === ' ') && cur.tagName === 'LABEL') { e.preventDefault(); cur.click(); return; }
    if (next) { e.preventDefault(); next.focus(); }
  });

  ready(function () {
    // Labels that hold a hidden file input act as menu items, so they need to take focus.
    $$('label.menu-item[role="menuitem"]').forEach(function (l) { l.tabIndex = 0; });
    $$('details.menu > summary, details.popover > summary').forEach(function (s) {
      s.setAttribute('aria-expanded', s.parentNode.open ? 'true' : 'false');
      if (s.parentNode.classList.contains('menu')) s.setAttribute('aria-haspopup', 'menu');
    });
  });

  doc.addEventListener('click', function (e) {
    if (closest(e.target, 'dialog')) return; // the confirm dialog: leave the menu that opened it alone
    closeAll(closest(e.target, 'details.menu, details.popover'));
    // A link or button in a menu closes the menu once used (form items submit as normal).
    var item = closest(e.target, 'details.menu [role="menuitem"]');
    if (item && item.tagName !== 'LABEL' && !item.closest('form')) {
      var d = item.closest('details.menu');
      setTimeout(function () { d.open = false; }, 0);
    }
  });

  var queued = false;
  function reposition() {
    if (queued) return;
    queued = true;
    requestAnimationFrame(function () { queued = false; openDetails().forEach(place); });
  }
  window.addEventListener('resize', reposition);
  window.addEventListener('scroll', reposition, true);

  // ------------------------------------------------------- copy, reveal, dismiss

  function copyText(text, btn) {
    var done = function () {
      announce('Copied to the clipboard');
      if (!btn) return;
      btn.classList.add('is-copied');
      setIcon(btn, 'check');
      clearTimeout(btn._copyTimer);
      btn._copyTimer = setTimeout(function () { btn.classList.remove('is-copied'); setIcon(btn, 'copy'); }, 1500);
    };
    var fallback = function () {
      var ta = el('textarea', 'sr-only');
      ta.value = text;
      ta.setAttribute('readonly', '');
      doc.body.appendChild(ta);
      ta.select();
      var ok = false;
      try { ok = doc.execCommand('copy'); } catch (err) { ok = false; }
      ta.remove();
      if (btn) btn.focus();
      if (ok) done(); else announce('Copy failed. Select the text and copy it yourself.');
    };
    if (navigator.clipboard && window.isSecureContext) navigator.clipboard.writeText(text).then(done, fallback);
    else fallback();
  }

  doc.addEventListener('click', function (e) {
    var b = closest(e.target, '[data-copy], [data-copy-text]');
    if (b) {
      var text = b.getAttribute('data-copy-text');
      if (text === null) {
        var src = $(b.getAttribute('data-copy'));
        if (!src) return;
        text = src.tagName === 'INPUT' || src.tagName === 'TEXTAREA' ? src.value : src.textContent;
      }
      copyText(text, b);
      var m = b.closest('details.menu');
      if (m) m.open = false;
      return;
    }
    var r = closest(e.target, '[data-reveal]');
    if (r) {
      var input = $(r.getAttribute('data-reveal'));
      if (!input) return;
      var show = input.type === 'password';
      input.type = show ? 'text' : 'password';
      r.setAttribute('aria-pressed', show ? 'true' : 'false');
      r.title = show ? 'Hide' : 'Show';
      return;
    }
    var x = closest(e.target, '[data-dismiss]');
    if (x) {
      var banner = x.closest('.banner');
      if (banner) banner.remove();
      var main = $('#main');
      if (main) main.focus();
    }
  });

  // ------------------------------------------------------------------ nav drawer

  function setNav(open) {
    doc.body.classList.toggle('nav-open', open);
    // While the drawer is open the page behind it is out of reach, so Tab stays in the drawer.
    var main = $('#main');
    var top = $('.topbar');
    if (main) main.inert = open;
    if (top) top.inert = open;
    var skip = $('.skip');
    if (skip) skip.inert = open;
    var btn = $('[data-nav-open]');
    if (btn) btn.setAttribute('aria-expanded', open ? 'true' : 'false');
    var side = $('#sidebar');
    if (open && side) {
      var first = $$('a, button', side).filter(function (n) { return n.offsetParent !== null; })[0];
      if (first) first.focus();
    } else if (btn && side && side.contains(doc.activeElement)) {
      btn.focus();
    }
  }
  doc.addEventListener('click', function (e) {
    if (closest(e.target, '[data-nav-open]')) { setNav(!doc.body.classList.contains('nav-open')); return; }
    if (closest(e.target, '[data-nav-close]')) setNav(false);
  });
  window.addEventListener('resize', function () {
    if (window.innerWidth >= 1024 && doc.body.classList.contains('nav-open')) setNav(false);
  });

  // ---------------------------------------------------------- bulk select, filter

  ready(function () {
    var bulk = $('#bulk');
    if (!bulk) return;
    var boxes = $$('input[type="checkbox"][form="bulk"]');
    var all = $('.check-all');
    var count = $('[data-bulk-count]', bulk);
    function visible(b) { var tr = b.closest('tr'); return !tr || !tr.hidden; }
    function sync() {
      var n = 0;
      boxes.forEach(function (b) {
        var tr = b.closest('tr');
        if (tr) tr.classList.toggle('is-selected', b.checked);
        if (b.checked) n++;
      });
      bulk.classList.toggle('is-active', n > 0);
      if (count) count.textContent = n + (n === 1 ? ' item selected' : ' items selected');
      if (all) {
        var vis = boxes.filter(visible);
        var on = vis.filter(function (b) { return b.checked; }).length;
        all.checked = vis.length > 0 && on === vis.length;
        all.indeterminate = on > 0 && on < vis.length;
      }
    }
    boxes.forEach(function (b) { b.addEventListener('change', sync); });
    if (all) all.addEventListener('change', function () {
      boxes.filter(visible).forEach(function (b) { b.checked = all.checked; });
      sync();
      announce(all.checked ? 'All items on this page selected' : 'Selection cleared');
    });
    var clear = $('[data-bulk-clear]', bulk);
    if (clear) clear.addEventListener('click', function () {
      boxes.forEach(function (b) { b.checked = false; });
      sync();
      announce('Selection cleared');
      if (all) all.focus();
    });
    sync();
    // Hidden rows must not be deleted by accident: untick them when the filter hides them.
    bulk.addEventListener('submit', function () { boxes.forEach(function (b) { if (!visible(b)) b.checked = false; }); }, true);
  });

  ready(function () {
    $$('input[data-filter]').forEach(function (input) {
      var table = $(input.dataset.filter);
      if (!table) return;
      var rows = $$('tbody tr', table);
      var none = $('[data-no-match]');
      var timer;
      input.addEventListener('input', function () {
        clearTimeout(timer);
        timer = setTimeout(function () {
          var q = input.value.trim().toLowerCase();
          var shown = 0;
          rows.forEach(function (r) {
            var hit = !q || (r.dataset.name || r.textContent.toLowerCase()).indexOf(q) !== -1;
            r.hidden = !hit;
            if (hit) shown++;
          });
          if (none) none.hidden = shown > 0;
          announce(q ? shown + (shown === 1 ? ' item matches' : ' items match') : 'Filter cleared');
        }, 120);
      });
      input.addEventListener('keydown', function (e) {
        if (e.key === 'Escape' && input.value) {
          e.stopPropagation();
          input.value = '';
          input.dispatchEvent(new Event('input'));
        }
      });
    });
  });

  // ---------------------------------------------------------------- uploads

  ready(function () {
    var zone = $('.dropzone[data-presign]');
    if (!zone) return;

    var queue = [];
    var jobs = [];
    var active = 0;
    var tray = null;
    var ui = {};
    var stopped = false;

    function fmt(n) {
      var u = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
      var i = 0;
      while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
      return (i ? n.toFixed(1) : String(n)) + ' ' + u[i];
    }

    function button(cls, text, label) {
      var b = el('button', cls, text);
      b.type = 'button';
      if (label) b.setAttribute('aria-label', label);
      return b;
    }

    function buildTray() {
      if (tray) return;
      tray = el('section', 'tray');
      tray.setAttribute('aria-label', 'Uploads');
      var head = el('div', 'tray-head');
      var title = el('div', 'tray-title');
      ui.title = el('strong', null, 'Uploading');
      ui.sub = el('span');
      title.append(ui.title, ui.sub);
      ui.toggle = button('btn btn-icon btn-ghost btn-sm', null, 'Collapse uploads');
      ui.toggle.setAttribute('aria-expanded', 'true');
      ui.toggle.appendChild(icon('chevron-down'));
      ui.close = button('btn btn-icon btn-ghost btn-sm', null, 'Close uploads');
      ui.close.appendChild(icon('x'));
      head.append(title, ui.toggle, ui.close);
      ui.total = el('progress', 'tray-total');
      ui.total.max = 100;
      ui.total.value = 0;
      ui.total.setAttribute('aria-label', 'Total upload progress');
      ui.list = el('ul', 'tray-list');
      ui.list.setAttribute('role', 'list');
      var actions = el('div', 'tray-actions');
      ui.retry = button('btn btn-sm', 'Retry failed');
      ui.reload = button('btn btn-sm btn-primary', 'Refresh the list');
      ui.retry.hidden = ui.reload.hidden = true;
      actions.append(ui.retry, ui.reload);
      tray.append(head, ui.total, ui.list, actions);
      doc.body.appendChild(tray);

      ui.toggle.addEventListener('click', function () {
        var collapsed = tray.classList.toggle('is-collapsed');
        ui.toggle.setAttribute('aria-expanded', collapsed ? 'false' : 'true');
        ui.toggle.setAttribute('aria-label', collapsed ? 'Expand uploads' : 'Collapse uploads');
        setIcon(ui.toggle, collapsed ? 'chevron-right' : 'chevron-down');
      });
      ui.close.addEventListener('click', function () {
        if (!active && !queue.length) { removeTray(); return; }
        askConfirm('Stop the uploads? Files that have not finished are not saved.', 'Stop uploads', function (yes) {
          if (!yes) return;
          stopped = true;
          queue.length = 0;
          jobs.forEach(function (j) { j.cancelled = true; if (j.xhr) j.xhr.abort(); });
          removeTray();
        });
      });
      ui.retry.addEventListener('click', function () {
        jobs.forEach(function (j) { if (j.status === 'failed') enqueue(j); });
        pump();
      });
      ui.reload.addEventListener('click', function () { window.location.reload(); });
    }

    function removeTray() {
      var anyDone = jobs.some(function (j) { return j.status === 'done'; });
      if (tray) tray.remove();
      tray = null;
      ui = {};
      jobs = [];
      if (anyDone) window.location.reload();
    }

    function setState(job, status, text) {
      job.status = status;
      job.item.classList.toggle('is-done', status === 'done');
      job.item.classList.toggle('is-failed', status === 'failed');
      job.state.textContent = text;
      setIcon(job.icon, status === 'done' ? 'check-circle' : status === 'failed' ? 'alert' : 'file');
      job.retry.hidden = status !== 'failed';
      summary();
    }

    function enqueue(job) {
      job.loaded = 0;
      job.bar.value = 0;
      setState(job, 'waiting', 'Waiting · ' + fmt(job.file.size));
      queue.push(job);
    }

    function summary() {
      if (!tray) return;
      var done = 0, failed = 0, loaded = 0, size = 0;
      jobs.forEach(function (j) {
        var s = j.file.size || 1;
        size += s;
        loaded += j.status === 'done' ? s : j.loaded;
        if (j.status === 'done') done++;
        if (j.status === 'failed') failed++;
      });
      var busy = active > 0 || queue.length > 0;
      ui.total.value = size ? Math.round(loaded / size * 100) : 0;
      ui.title.textContent = busy ? 'Uploading ' + jobs.length + (jobs.length === 1 ? ' file' : ' files')
        : failed ? failed + (failed === 1 ? ' upload failed' : ' uploads failed') : 'Uploads complete';
      ui.sub.textContent = done + ' of ' + jobs.length + ' done' + (failed ? ' · ' + failed + ' failed' : '');
      ui.retry.hidden = busy || failed < 2;
      ui.reload.hidden = busy || failed === 0 || done === 0;
    }

    function addFiles(files) {
      var list = Array.prototype.slice.call(files || []);
      if (!list.length) return;
      buildTray();
      stopped = false;
      // A new batch clears the uploads that finished. Earlier failures stay listed so
      // they can be retried; while one is listed the page does not refresh by itself,
      // and the tray offers "Refresh the list" instead.
      if (!active && !queue.length) {
        jobs.forEach(function (j) { if (j.status !== 'failed') j.item.remove(); });
        jobs = jobs.filter(function (j) { return j.status === 'failed'; });
      }
      tray.classList.remove('is-collapsed');
      list.forEach(function (file) {
        var rel = file.webkitRelativePath || file.relPath || file.name;
        var item = el('li', 'tray-item');
        var ic = icon('file');
        var name = el('span', 'tray-name', rel);
        name.title = rel;
        var state = el('span', 'tray-state');
        var bar = el('progress');
        bar.max = 100;
        bar.setAttribute('aria-label', 'Progress for ' + rel);
        var retry = button('btn btn-sm btn-ghost', 'Retry', 'Retry ' + rel);
        item.append(ic, name, state, bar, retry);
        ui.list.appendChild(item);
        var job = { file: file, key: zone.dataset.prefix + rel, item: item, icon: ic, state: state, bar: bar, retry: retry, status: 'waiting', loaded: 0, xhr: null };
        retry.addEventListener('click', function () { enqueue(job); pump(); });
        jobs.push(job);
        enqueue(job);
      });
      announce(list.length + (list.length === 1 ? ' file added to the uploads' : ' files added to the uploads'));
      pump();
    }

    function finish() {
      if (active || queue.length || !tray) return;
      var failed = jobs.filter(function (j) { return j.status === 'failed'; }).length;
      if (failed === 0) {
        announce('All uploads are complete. Refreshing the list.');
        setTimeout(function () { window.location.reload(); }, reduceMotion ? 300 : 900);
      } else {
        announce(failed + (failed === 1 ? ' upload failed.' : ' uploads failed.') + ' You can retry from the uploads panel.');
      }
    }

    function fail(job, msg) {
      job.loaded = 0;
      job.bar.value = 0;
      setState(job, 'failed', msg);
    }

    function pump() {
      while (active < 3 && queue.length) start(queue.shift());
      summary();
      finish();
    }

    /** Read the presign reply without turning an HTML error page into a SyntaxError. */
    function readJson(r) {
      return r.text().then(function (t) {
        var j = null;
        try { j = JSON.parse(t); } catch (err) { j = null; }
        if (!r.ok || !j || !j.url) {
          throw new Error(j && j.error ? j.error
            : r.status === 401 ? 'Your session has ended. Sign in again.'
            : r.status === 403 ? 'The page expired. Reload it and try again.'
            : 'Could not start the upload (the server answered ' + r.status + ').');
        }
        return j;
      });
    }

    function start(job) {
      active++;
      setState(job, 'up', 'Starting…');
      fetch(zone.dataset.presign, {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
        body: JSON.stringify({ bucket: zone.dataset.bucket, key: job.key })
      }).then(readJson).then(function (j) {
        if (job.cancelled) throw new Error('Stopped.');
        if (job.file.size > j.max) throw new Error('Too large: the server takes up to ' + fmt(j.max) + ' per file.');
        var xhr = new XMLHttpRequest();
        job.xhr = xhr;
        var settled = function () { active--; job.xhr = null; };
        xhr.open('PUT', j.url);
        xhr.setRequestHeader('Content-Type', job.file.type || 'application/octet-stream');
        xhr.upload.onprogress = function (e) {
          if (!e.lengthComputable) return;
          job.loaded = e.loaded;
          job.bar.value = Math.round(e.loaded / e.total * 100);
          job.state.textContent = job.bar.value + '% · ' + fmt(e.loaded) + ' of ' + fmt(e.total);
          summary();
        };
        xhr.onload = function () {
          settled();
          if (xhr.status >= 200 && xhr.status < 300) {
            job.bar.value = 100;
            setState(job, 'done', 'Uploaded · ' + fmt(job.file.size));
          } else {
            var m = /<Message>([^<]*)<\/Message>/.exec(xhr.responseText || '');
            fail(job, m ? m[1] : 'The server answered ' + xhr.status + '.');
          }
          pump();
        };
        xhr.onerror = function () { settled(); fail(job, 'Network error. The server may limit the request size.'); pump(); };
        xhr.onabort = function () { settled(); fail(job, 'Stopped.'); pump(); };
        job.state.textContent = '0%';
        xhr.send(job.file);
      }).catch(function (e) { active--; fail(job, e.message || 'Could not start the upload.'); pump(); });
    }

    $$('.upload-input').forEach(function (input) {
      input.addEventListener('change', function () {
        var d = input.closest('details');
        if (d) d.open = false;
        addFiles(input.files);
        input.value = '';
      });
    });

    window.addEventListener('beforeunload', function (e) {
      if (!stopped && (active || queue.length)) { e.preventDefault(); e.returnValue = ''; }
    });

    // Drag and drop anywhere on the page, including whole folders.
    var overlay = el('div', 'drop-overlay');
    overlay.setAttribute('aria-hidden', 'true');
    var box = el('div');
    box.append(icon('upload'), el('strong', null, 'Drop files or folders to upload'), el('span', 'mono', 'to ' + (zone.dataset.dropLabel || zone.dataset.bucket)));
    overlay.appendChild(box);
    doc.body.appendChild(overlay);

    function hasFiles(e) {
      var types = e.dataTransfer && e.dataTransfer.types;
      return !!types && Array.prototype.indexOf.call(types, 'Files') !== -1;
    }
    var depth = 0;
    doc.addEventListener('dragenter', function (e) { if (!hasFiles(e)) return; e.preventDefault(); depth++; doc.body.classList.add('is-dragging'); });
    doc.addEventListener('dragleave', function (e) { if (!hasFiles(e)) return; depth = Math.max(0, depth - 1); if (!depth) doc.body.classList.remove('is-dragging'); });
    doc.addEventListener('dragover', function (e) { if (!hasFiles(e)) return; e.preventDefault(); e.dataTransfer.dropEffect = 'copy'; });
    doc.addEventListener('drop', function (e) {
      if (!hasFiles(e)) return;
      e.preventDefault();
      depth = 0;
      doc.body.classList.remove('is-dragging');
      var items = e.dataTransfer.items;
      if (!items || !items[0] || !items[0].webkitGetAsEntry) { addFiles(e.dataTransfer.files); return; }
      var files = [];
      var pending = 0;
      var settle = function () { if (--pending === 0) addFiles(files); };
      function walk(entry, path) {
        pending++;
        if (entry.isFile) {
          entry.file(function (f) { f.relPath = path + f.name; files.push(f); settle(); }, settle);
        } else if (entry.isDirectory) {
          var reader = entry.createReader();
          var read = function () {
            reader.readEntries(function (ents) {
              if (ents.length) { ents.forEach(function (en) { walk(en, path + entry.name + '/'); }); read(); }
              else settle();
            }, settle);
          };
          read();
        } else {
          settle();
        }
      }
      var entries = Array.prototype.map.call(items, function (it) { return it.webkitGetAsEntry && it.webkitGetAsEntry(); }).filter(Boolean);
      // Some browsers give no entries (e.g. files from another app): upload the plain file list.
      if (!entries.length) { addFiles(e.dataTransfer.files); return; }
      entries.forEach(function (en) { walk(en, ''); });
    });
  });
})();
