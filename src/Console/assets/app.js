(function () {
  'use strict';
  document.documentElement.classList.add('js');
  var csrfMeta = document.querySelector('meta[name="csrf"]');
  var csrf = csrfMeta ? csrfMeta.content : '';

  // Confirmations.
  document.querySelectorAll('form[data-confirm]').forEach(function (f) {
    f.addEventListener('submit', function (e) {
      if (!window.confirm(f.dataset.confirm)) e.preventDefault();
    });
  });
  document.querySelectorAll('form[data-confirm-type]').forEach(function (f) {
    f.addEventListener('submit', function (e) {
      var name = f.dataset.confirmType;
      var typed = window.prompt('This deletes the bucket and every object in it.\nType the bucket name to confirm: ' + name);
      if (typed === null) { e.preventDefault(); return; }
      f.querySelector('input[name="confirm"]').value = typed;
    });
  });

  // Submit access-level selects on change.
  document.querySelectorAll('form.auto-submit select').forEach(function (s) {
    s.addEventListener('change', function () { s.form.submit(); });
  });

  // Copy buttons.
  document.querySelectorAll('[data-copy]').forEach(function (b) {
    b.addEventListener('click', function () {
      var input = document.querySelector(b.dataset.copy);
      input.select();
      var done = function () { b.textContent = 'Copied'; setTimeout(function () { b.textContent = 'Copy'; }, 1500); };
      if (navigator.clipboard) navigator.clipboard.writeText(input.value).then(done, function () { document.execCommand('copy'); done(); });
      else { document.execCommand('copy'); done(); }
    });
  });

  // Selection and bulk delete.
  var bulk = document.getElementById('bulk');
  if (bulk) {
    var boxes = Array.prototype.slice.call(document.querySelectorAll('input[name="keys[]"][form="bulk"]'));
    var sync = function () { bulk.classList.toggle('show', boxes.some(function (b) { return b.checked; })); };
    boxes.forEach(function (b) { b.addEventListener('change', sync); });
    var all = document.querySelector('.check-all');
    if (all) all.addEventListener('change', function () { boxes.forEach(function (b) { b.checked = all.checked; }); sync(); });
  }

  // Uploads: ask the console for a presigned URL, then PUT the file straight to the S3 API.
  var zone = document.querySelector('.dropzone');
  if (!zone) return;
  var list = zone.querySelector('.uploads');
  var queue = [];
  var active = 0;
  var failed = 0;

  function fmt(n) {
    var u = ['B', 'KiB', 'MiB', 'GiB']; var i = 0;
    while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
    return (i ? n.toFixed(1) : n) + ' ' + u[i];
  }

  function addFiles(files) {
    Array.prototype.forEach.call(files, function (file) {
      var rel = file.webkitRelativePath || file.relPath || file.name;
      var row = document.createElement('div');
      row.className = 'up';
      var name = document.createElement('span'); name.className = 'name'; name.textContent = rel + ' (' + fmt(file.size) + ')';
      var bar = document.createElement('progress'); bar.max = 100; bar.value = 0;
      var state = document.createElement('span'); state.className = 'state'; state.textContent = 'Waiting';
      row.append(name, bar, state);
      list.appendChild(row);
      queue.push({ file: file, key: zone.dataset.prefix + rel, row: row, bar: bar, state: state });
    });
    pump();
  }

  function finish() {
    if (active === 0 && queue.length === 0) {
      if (failed === 0) setTimeout(function () { window.location.reload(); }, 600);
    }
  }

  function fail(job, msg) {
    failed++;
    job.row.classList.add('failed');
    job.state.textContent = 'Failed';
    job.state.title = msg;
    job.name = msg;
    var note = document.createElement('span'); note.className = 'muted'; note.textContent = msg;
    job.row.appendChild(note);
  }

  function pump() {
    while (active < 3 && queue.length) start(queue.shift());
    finish();
  }

  function start(job) {
    active++;
    job.state.textContent = 'Starting';
    fetch(zone.dataset.presign, {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
      body: JSON.stringify({ bucket: zone.dataset.bucket, key: job.key })
    }).then(function (r) {
      return r.json().then(function (j) { if (!r.ok) throw new Error(j.error || 'Could not start the upload'); return j; });
    }).then(function (j) {
      if (job.file.size > j.max) throw new Error('The file is larger than the server allows');
      var xhr = new XMLHttpRequest();
      xhr.open('PUT', j.url);
      xhr.setRequestHeader('Content-Type', job.file.type || 'application/octet-stream');
      xhr.upload.onprogress = function (e) { if (e.lengthComputable) { job.bar.value = Math.round(e.loaded / e.total * 100); job.state.textContent = job.bar.value + '%'; } };
      xhr.onload = function () {
        active--;
        if (xhr.status >= 200 && xhr.status < 300) {
          job.bar.value = 100; job.row.classList.add('done'); job.state.textContent = 'Done';
        } else {
          var m = /<Message>([^<]*)<\/Message>/.exec(xhr.responseText || '');
          fail(job, m ? m[1] : 'The server answered ' + xhr.status);
        }
        pump();
      };
      xhr.onerror = function () { active--; fail(job, 'Network error. The server may limit request size.'); pump(); };
      job.state.textContent = '0%';
      xhr.send(job.file);
    }).catch(function (e) { active--; fail(job, e.message); pump(); });
  }

  document.querySelectorAll('.upload-input').forEach(function (input) {
    input.addEventListener('change', function () { addFiles(input.files); input.value = ''; });
  });

  // Drag and drop, including folders.
  var depth = 0;
  zone.addEventListener('dragenter', function (e) { e.preventDefault(); depth++; zone.classList.add('drag'); });
  zone.addEventListener('dragleave', function () { depth = Math.max(0, depth - 1); if (!depth) zone.classList.remove('drag'); });
  zone.addEventListener('dragover', function (e) { e.preventDefault(); });
  zone.addEventListener('drop', function (e) {
    e.preventDefault(); depth = 0; zone.classList.remove('drag');
    var items = e.dataTransfer.items;
    if (!items || !items[0] || !items[0].webkitGetAsEntry) { addFiles(e.dataTransfer.files); return; }
    var files = []; var pending = 0;
    function walk(entry, path) {
      pending++;
      if (entry.isFile) {
        entry.file(function (f) { f.relPath = path + f.name; files.push(f); if (--pending === 0) addFiles(files); }, function () { if (--pending === 0) addFiles(files); });
      } else if (entry.isDirectory) {
        var reader = entry.createReader();
        var read = function () {
          reader.readEntries(function (ents) {
            if (ents.length) { ents.forEach(function (en) { walk(en, path + entry.name + '/'); }); read(); }
            else if (--pending === 0) addFiles(files);
          });
        };
        read();
      } else if (--pending === 0) addFiles(files);
    }
    Array.prototype.forEach.call(items, function (it) { var en = it.webkitGetAsEntry(); if (en) walk(en, ''); });
  });
})();
