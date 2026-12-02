/* PDFVault Web App Controller — 100% Client-Side WebAssembly */
(function () {
  'use strict';

  const $ = (id) => document.getElementById(id);

  const state = {
    ready: false,
    busy: false,
    worker: null,
    directEngine: null,
    nextRpcId: 1,
    pending: new Map(),
    queue: [],
    nextFileId: 1,
    lastAnalysis: null,
    inspectFile: null,
    decryptFile: null,
    clipTimer: null,
    clipCountdown: null,
    pwVisible: false,
    decPwVisible: false
  };

  /* ---------- Utilities ---------- */

  function formatBytes(n) {
    if (n < 1024) return n + ' B';
    if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' KB';
    return (n / (1024 * 1024)).toFixed(2) + ' MB';
  }

  function decodeBase64(b64) {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function setStatus(el, kind, msg) {
    el.className = 'status-bar';
    if (!msg) {
      el.textContent = '';
      return;
    }
    el.classList.add('show', kind);
    el.textContent = msg;
  }

  function triggerDownload(bytes, filename) {
    const isVault = filename.toLowerCase().endsWith('.pdfvault');
    const blob = new Blob([bytes], { type: isVault ? 'application/octet-stream' : 'application/pdf' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.rel = 'noopener';
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
  }

  function stripExt(name) {
    return name.replace(/\.(pdfvault|pdf)$/i, '') || 'document';
  }

  function makeBatchFilename(origName, vaultMode) {
    const base = stripExt(origName);
    return vaultMode ? base + '.pdfvault' : base + '_protected.pdf';
  }

  function ratingBadgeInfo(rep) {
    if (!rep) return { cls: 'badge-neutral', text: 'Checking…' };
    if (rep.is_vault) return { cls: 'badge-pq', text: 'Argon2id Vault' };
    if (!rep.encrypted) return { cls: 'badge-neutral', text: 'Unencrypted' };
    if (rep.rating === 'MAXIMUM') return { cls: 'badge-ok', text: 'AES-256 R=6' };
    if (rep.rating === 'OUTDATED') return { cls: 'badge-warn', text: 'Legacy R=5' };
    if (rep.rating === 'MODERATE') return { cls: 'badge-warn', text: 'AES-128' };
    return { cls: 'badge-danger', text: rep.rating === 'BROKEN' ? 'BROKEN RC4-40' : 'WEAK ' + (rep.cfm || 'RC4') };
  }

  /* ---------- WASM RPC (Web Worker with graceful direct fallback) ---------- */

  function rpc(cmd, payload) {
    if (state.worker) {
      return new Promise((resolve, reject) => {
        const id = state.nextRpcId++;
        state.pending.set(id, { resolve, reject });
        state.worker.postMessage(Object.assign({ id, cmd }, payload || {}));
      });
    }
    if (state.directEngine) {
      return Promise.resolve().then(() => runDirect(cmd, payload || {}));
    }
    return Promise.reject(new Error('WASM engine is not initialized yet.'));
  }

  function runDirect(cmd, msg) {
    const eng = state.directEngine;
    if (cmd === 'generate') {
      const password = eng.generatePreset(msg.presetId);
      const analysis = eng.analyzePassword(password);
      return { password, analysis };
    }
    if (cmd === 'analyze') {
      return eng.analyzePassword(msg.password || '');
    }
    if (cmd === 'inspect') {
      return eng.inspect(new Uint8Array(msg.bytes), msg.testPassword || '');
    }
    if (cmd === 'decrypt') {
      const res = eng.decrypt(new Uint8Array(msg.bytes), msg.password || '');
      return { info: res.info, bytes: res.bytes.buffer };
    }
    if (cmd === 'combine') {
      const inputs = (msg.inputs || []).map((it) => ({
        bytes: new Uint8Array(it.bytes),
        name: it.name,
        pages: it.pages,
        unlockPassword: it.unlockPassword
      }));
      const res = eng.combineAndEncrypt(inputs, msg.opts || {});
      return { info: res.info, bytes: res.bytes.buffer };
    }
    if (cmd === 'pageBoxes') {
      return eng.pageBoxes(new Uint8Array(msg.bytes), msg.unlockPassword || '');
    }
    if (cmd === 'applyEdits') {
      const res = eng.applyEdits(new Uint8Array(msg.bytes), msg.unlockPassword || '', msg.edits || []);
      return { info: res.info, bytes: res.bytes.buffer };
    }
    throw new Error('Unknown command: ' + cmd);
  }

  async function initEngine() {
    const statusText = $('engineStatusText');
    let presets = null;
    let modeLabel = 'Web Worker';

    const embeddedB64 = typeof window.__PDFVAULT_WASM_B64__ === 'string' ? window.__PDFVAULT_WASM_B64__ : null;
    const embeddedWasm = embeddedB64 ? decodeBase64(embeddedB64) : null;

    /* Try Web Worker first so Argon2id (64 MiB) never blocks the UI thread */
    try {
      let worker = null;
      if (embeddedWasm && typeof window.__PDFVAULT_WORKER_SRC__ === 'string') {
        const blob = new Blob([window.__PDFVAULT_WORKER_SRC__], { type: 'application/javascript' });
        const url = URL.createObjectURL(blob);
        worker = new Worker(url);
        setTimeout(() => URL.revokeObjectURL(url), 5000);
      } else if (!embeddedWasm) {
        worker = new Worker('./worker.js');
      }

      if (worker) {
        worker.onmessage = (ev) => {
          const msg = ev.data || {};
          const p = state.pending.get(msg.id);
          if (!p) return;
          state.pending.delete(msg.id);
          if (msg.ok) p.resolve(msg.result);
          else p.reject(new Error(msg.error || 'Worker error'));
        };
        worker.onerror = () => {
          for (const [, p] of state.pending) p.reject(new Error('Worker failed to load'));
          state.pending.clear();
        };
        state.worker = worker;
        const initRes = await rpc('init', embeddedWasm ? { wasmBytes: embeddedWasm.slice().buffer } : {});
        presets = initRes.presets;
      }
    } catch (_) {
      if (state.worker) {
        try { state.worker.terminate(); } catch (__) {}
        state.worker = null;
      }
      state.pending.clear();
    }

    /* Fallback to direct main-thread WASM (e.g., opening standalone PDFVault.html from file://) */
    if (!presets) {
      modeLabel = 'Local Offline';
      let bytes = embeddedWasm;
      if (!bytes) {
        const resp = await fetch('./pdfvault.wasm', { credentials: 'omit', cache: 'no-store' });
        if (!resp.ok) throw new Error('Failed to load pdfvault.wasm (HTTP ' + resp.status + ')');
        bytes = new Uint8Array(await resp.arrayBuffer());
      }
      const eng = window.PDFVaultEngine.createEngine(bytes);
      await eng.init();
      state.directEngine = eng;
      presets = eng.getPresets();
    }

    const sel = $('presetSelect');
    sel.textContent = '';
    for (const pr of presets) {
      const opt = document.createElement('option');
      opt.value = String(pr.id);
      opt.textContent = pr.label;
      sel.appendChild(opt);
    }

    state.ready = true;
    statusText.textContent = '100% Local WASM (' + modeLabel + ') • Zero Uploads';
    updateProtectButton();
  }

  /* ---------- Tabs ---------- */

  function switchTab(name) {
    document.querySelectorAll('.tab-btn').forEach((btn) => {
      const on = btn.dataset.tab === name;
      btn.classList.toggle('active', on);
      btn.setAttribute('aria-selected', on ? 'true' : 'false');
    });
    document.querySelectorAll('.tab-panel').forEach((panel) => {
      panel.classList.toggle('active', panel.id === 'tab-' + name);
    });
  }

  document.querySelectorAll('.tab-btn').forEach((btn) => {
    btn.addEventListener('click', () => switchTab(btn.dataset.tab));
  });

  /* ---------- Drag & Drop Helper ---------- */

  function bindDropzone(zoneEl, inputEl, onFiles) {
    zoneEl.addEventListener('click', () => inputEl.click());
    zoneEl.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        inputEl.click();
      }
    });
    inputEl.addEventListener('change', () => {
      if (inputEl.files && inputEl.files.length) {
        onFiles(Array.from(inputEl.files));
      }
      inputEl.value = '';
    });
    zoneEl.addEventListener('dragover', (e) => {
      e.preventDefault();
      zoneEl.classList.add('dragover');
    });
    zoneEl.addEventListener('dragleave', () => zoneEl.classList.remove('dragover'));
    zoneEl.addEventListener('drop', (e) => {
      e.preventDefault();
      zoneEl.classList.remove('dragover');
      if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length) {
        onFiles(Array.from(e.dataTransfer.files));
      }
    });
  }

  /* ---------- Protect Queue ---------- */

  function getOutMode() {
    const el = document.querySelector('input[name="outMode"]:checked');
    return el ? el.value : 'combine';
  }

  function syncOutputNameExtension() {
    const vault = $('optVaultMode').checked;
    const inp = $('outputName');
    const val = (inp.value || 'combined_protected.pdf').trim();
    const base = stripExt(val);
    inp.value = vault ? base + '.pdfvault' : base + '.pdf';
    $('vaultBox').classList.toggle('active', vault);
    updateProtectButton();
  }

  function updateProtectButton() {
    const hasFiles = state.queue.length > 0;
    const vault = $('optVaultMode').checked;
    const batch = getOutMode() === 'batch';

    $('btnClearFiles').disabled = !hasFiles || state.busy;
    $('btnProtect').disabled = !state.ready || !hasFiles || state.busy;
    $('outputName').disabled = batch;

    if (state.busy) {
      $('btnProtect').textContent = vault ? 'Encrypting (Argon2id 64 MiB)…' : 'Encrypting (AES-256 R=6)…';
    } else if (batch) {
      $('btnProtect').textContent = vault
        ? 'Batch Protect ' + state.queue.length + ' File(s) → .pdfvault'
        : 'Batch Protect ' + state.queue.length + ' PDF(s)';
    } else if (state.queue.length > 1) {
      $('btnProtect').textContent = vault
        ? 'Combine & Create .pdfvault (' + state.queue.length + ' files)'
        : 'Combine & Protect ' + state.queue.length + ' PDFs';
    } else {
      $('btnProtect').textContent = vault ? 'Create .pdfvault Container' : 'Protect & Save PDF';
    }

    $('actionHint').textContent = vault
      ? 'Paranoid Vault: Argon2id (64 MiB, 4 passes) + AES-256-GCM'
      : 'PDF 2.0 Standard: AES-256 (V=5, R=6, Algorithm 2.B)';

    let totalPages = 0;
    let unknownPages = false;
    for (const it of state.queue) {
      if (it.inspect && it.inspect.page_count >= 0) totalPages += it.inspect.page_count;
      else unknownPages = true;
    }
    if (!hasFiles) {
      $('queueSummary').textContent = 'Drop one or more PDFs (or .pdfvault files). Order = output order.';
    } else {
      const pgTxt = unknownPages ? (totalPages > 0 ? totalPages + '+ pages' : 'locked pages') : (totalPages + ' pages total');
      $('queueSummary').textContent = state.queue.length + ' file(s) queued • ' + pgTxt;
    }
  }

  function renderQueue() {
    const list = $('fileList');
    list.textContent = '';

    state.queue.forEach((item, idx) => {
      const row = document.createElement('div');
      row.className = 'file-row';

      /* File metadata */
      const meta = document.createElement('div');
      meta.className = 'file-meta';

      const nameEl = document.createElement('div');
      nameEl.className = 'file-name';
      nameEl.title = item.name;
      nameEl.textContent = (idx + 1) + '. ' + item.name;

      const sub = document.createElement('div');
      sub.className = 'file-sub';

      const bInfo = ratingBadgeInfo(item.inspect);
      const badge = document.createElement('span');
      badge.className = 'badge ' + bInfo.cls;
      badge.textContent = item.inspectErr ? 'Error' : bInfo.text;
      sub.appendChild(badge);

      const infoSpan = document.createElement('span');
      const pgLabel = item.inspect && item.inspect.page_count >= 0
        ? item.inspect.page_count + ' pg'
        : (item.inspect && item.inspect.encrypted ? 'locked' : '…');
      infoSpan.textContent = formatBytes(item.size) + ' • ' + pgLabel;
      sub.appendChild(infoSpan);

      meta.appendChild(nameEl);
      meta.appendChild(sub);
      row.appendChild(meta);

      /* Page range */
      const pgWrap = document.createElement('div');
      pgWrap.className = 'file-field';
      const pgLbl = document.createElement('label');
      pgLbl.textContent = 'Pages (optional)';
      const pgInp = document.createElement('input');
      pgInp.type = 'text';
      pgInp.placeholder = 'all (e.g. 1-3, 5)';
      pgInp.value = item.pages;
      pgInp.addEventListener('input', () => { item.pages = pgInp.value; });
      pgWrap.appendChild(pgLbl);
      pgWrap.appendChild(pgInp);
      row.appendChild(pgWrap);

      /* Unlock password (if source is encrypted) */
      const ukWrap = document.createElement('div');
      ukWrap.className = 'file-field';
      const ukLbl = document.createElement('label');
      const needsUnlock = item.inspect && item.inspect.encrypted;
      ukLbl.textContent = needsUnlock ? 'Unlock Password (required)' : 'Source Password';
      const ukInp = document.createElement('input');
      ukInp.type = 'password';
      ukInp.className = 'mono';
      ukInp.autocomplete = 'off';
      ukInp.spellcheck = false;
      ukInp.placeholder = needsUnlock ? 'Enter source password' : 'Not locked';
      ukInp.disabled = !needsUnlock && !item.unlockPassword;
      ukInp.value = item.unlockPassword;
      ukInp.addEventListener('input', () => { item.unlockPassword = ukInp.value; });
      ukWrap.appendChild(ukLbl);
      ukWrap.appendChild(ukInp);
      row.appendChild(ukWrap);

      /* Reorder & remove buttons */
      const acts = document.createElement('div');
      acts.className = 'file-actions';

      const btnUp = document.createElement('button');
      btnUp.type = 'button';
      btnUp.className = 'btn btn-sm';
      btnUp.title = 'Move up';
      btnUp.textContent = '↑';
      btnUp.disabled = idx === 0;
      btnUp.addEventListener('click', () => {
        if (idx === 0) return;
        const tmp = state.queue[idx - 1];
        state.queue[idx - 1] = state.queue[idx];
        state.queue[idx] = tmp;
        renderQueue();
      });

      const btnDown = document.createElement('button');
      btnDown.type = 'button';
      btnDown.className = 'btn btn-sm';
      btnDown.title = 'Move down';
      btnDown.textContent = '↓';
      btnDown.disabled = idx === state.queue.length - 1;
      btnDown.addEventListener('click', () => {
        if (idx >= state.queue.length - 1) return;
        const tmp = state.queue[idx + 1];
        state.queue[idx + 1] = state.queue[idx];
        state.queue[idx] = tmp;
        renderQueue();
      });

      const btnDel = document.createElement('button');
      btnDel.type = 'button';
      btnDel.className = 'btn btn-sm btn-danger';
      btnDel.title = 'Remove';
      btnDel.textContent = '×';
      btnDel.addEventListener('click', () => {
        state.queue.splice(idx, 1);
        renderQueue();
        updateProtectButton();
      });

      acts.appendChild(btnUp);
      acts.appendChild(btnDown);
      acts.appendChild(btnDel);
      row.appendChild(acts);

      list.appendChild(row);
    });

    updateProtectButton();
  }

  async function addFilesToQueue(files, prefillUnlockPw) {
    setStatus($('protectStatus'), '', '');
    for (const file of files) {
      const buf = await file.arrayBuffer();
      const bytes = new Uint8Array(buf);
      const item = {
        id: state.nextFileId++,
        name: file.name,
        size: bytes.length,
        bytes,
        pages: '',
        unlockPassword: prefillUnlockPw || '',
        inspect: null,
        inspectErr: null
      };
      state.queue.push(item);

      if (state.queue.length === 1) {
        const vault = $('optVaultMode').checked;
        $('outputName').value = makeBatchFilename(file.name, vault);
      } else if (state.queue.length === 2) {
        const vault = $('optVaultMode').checked;
        $('outputName').value = vault ? 'combined_protected.pdfvault' : 'combined_protected.pdf';
      }

      renderQueue();
      if (state.ready) {
        try {
          item.inspect = await rpc('inspect', { bytes: item.bytes, testPassword: item.unlockPassword });
        } catch (err) {
          item.inspectErr = err.message;
        }
        renderQueue();
      }
    }
  }

  bindDropzone($('dropProtect'), $('fileInputProtect'), (files) => addFilesToQueue(files));
  $('btnAddFiles').addEventListener('click', () => $('fileInputProtect').click());
  $('btnClearFiles').addEventListener('click', () => {
    state.queue = [];
    renderQueue();
    setStatus($('protectStatus'), '', '');
  });

  /* ---------- Password Controls & Strength Meter ---------- */

  function setPwVisibility(show) {
    state.pwVisible = !!show;
    const t = state.pwVisible ? 'text' : 'password';
    $('pwInput').type = t;
    $('pwConfirm').type = t;
    $('ownerPwInput').type = t;
    $('btnTogglePw').textContent = state.pwVisible ? 'Hide Password' : 'Show Password';
    $('btnTogglePw').setAttribute('aria-pressed', state.pwVisible ? 'true' : 'false');
  }

  $('btnTogglePw').addEventListener('click', () => setPwVisibility(!state.pwVisible));

  function renderAnalysis(a) {
    state.lastAnalysis = a;
    const prog = $('meterProg');
    const lbl = $('meterLabel');
    const bitsEl = $('meterBits');
    const timesEl = $('meterTimes');
    const warnEl = $('meterWarn');

    if (!a || a.byte_len === 0) {
      prog.value = 0;
      prog.className = 'meter-progress';
      lbl.textContent = 'Enter or generate a password';
      bitsEl.textContent = '0 bits';
      timesEl.textContent = 'AI + 8× GPU estimate appears here';
      warnEl.classList.add('hidden');
      warnEl.textContent = '';
      return;
    }

    prog.value = Math.max(0, Math.min(256, a.effective_bits));
    let cls = 'meter-progress';
    if (a.effective_bits >= 240) cls += ' c-pq';
    else if (a.effective_bits >= 100) cls += ' c-ok';
    else if (a.effective_bits >= 60) cls += ' c-warn';
    prog.className = cls;

    lbl.textContent = a.label;
    bitsEl.textContent = '~' + a.effective_bits + ' bits (' + a.byte_len + ' B)';
    timesEl.textContent = 'PDF R=6 (AI/8×GPU): ' + a.crack_time_pdf + '  |  Argon2id Vault: ' + a.crack_time_vault;

    if (a.warnings) {
      warnEl.textContent = 'Warning: ' + a.warnings;
      warnEl.classList.remove('hidden');
    } else {
      warnEl.textContent = '';
      warnEl.classList.add('hidden');
    }
  }

  let analyzeSeq = 0;
  async function refreshPasswordStrength() {
    const pw = $('pwInput').value;
    if (!pw) {
      renderAnalysis(null);
      return;
    }
    if (!state.ready) return;
    const seq = ++analyzeSeq;
    try {
      const a = await rpc('analyze', { password: pw });
      if (seq === analyzeSeq) renderAnalysis(a);
    } catch (_) {}
  }

  $('pwInput').addEventListener('input', refreshPasswordStrength);

  $('btnGenerate').addEventListener('click', async () => {
    if (!state.ready) return;
    const presetId = parseInt($('presetSelect').value, 10) || 0;
    try {
      const res = await rpc('generate', { presetId });
      $('pwInput').value = res.password;
      $('pwConfirm').value = res.password;
      /* Intentionally keep password hidden by default unless user toggled Show */
      renderAnalysis(res.analysis);
      setStatus($('protectStatus'), 'info', 'Generated new CSPRNG password (hidden by default — click "Copy (30s)" or "Show Password").');
    } catch (err) {
      setStatus($('protectStatus'), 'err', err.message);
    }
  });

  async function writeClipboardText(text) {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      try {
        await navigator.clipboard.writeText(text);
        return true;
      } catch (_) {}
    }
    /* Fallback for plain HTTP local domains (e.g. http://pdfvault.local) */
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.className = 'sr-offscreen';
    ta.setAttribute('readonly', '');
    document.body.appendChild(ta);
    ta.select();
    let ok = false;
    try { ok = document.execCommand('copy'); } catch (_) {}
    ta.remove();
    return ok;
  }

  function clearClipboardTimers() {
    if (state.clipTimer) { clearTimeout(state.clipTimer); state.clipTimer = null; }
    if (state.clipCountdown) { clearInterval(state.clipCountdown); state.clipCountdown = null; }
  }

  $('btnCopyPw').addEventListener('click', async () => {
    const pw = $('pwInput').value;
    if (!pw) {
      setStatus($('protectStatus'), 'err', 'No password to copy yet.');
      return;
    }
    const ok = await writeClipboardText(pw);
    if (!ok) {
      setStatus($('protectStatus'), 'err', 'Browser blocked clipboard copy. Toggle "Show Password" to copy manually.');
      return;
    }

    clearClipboardTimers();
    const btn = $('btnCopyPw');
    let secs = 30;
    btn.textContent = 'Copied (' + secs + 's)';
    state.clipCountdown = setInterval(() => {
      secs--;
      if (secs > 0) btn.textContent = 'Copied (' + secs + 's)';
    }, 1000);
    state.clipTimer = setTimeout(async () => {
      clearClipboardTimers();
      btn.textContent = 'Copy (30s)';
      try { await writeClipboardText(''); } catch (_) {}
    }, 30000);
  });

  /* ---------- Protect & Combine Execution ---------- */

  $('optVaultMode').addEventListener('change', syncOutputNameExtension);
  document.querySelectorAll('input[name="outMode"]').forEach((r) => {
    r.addEventListener('change', updateProtectButton);
  });

  function wipeProtectSecrets() {
    $('pwInput').value = '';
    $('pwConfirm').value = '';
    $('ownerPwInput').value = '';
    for (const it of state.queue) it.unlockPassword = '';
    setPwVisibility(false);
    renderAnalysis(null);
    renderQueue();
  }

  $('btnProtect').addEventListener('click', async () => {
    if (!state.ready || state.busy || state.queue.length === 0) return;

    const pw = $('pwInput').value;
    const confirmPw = $('pwConfirm').value;
    const vaultMode = $('optVaultMode').checked;
    const aiGate = $('optAiGate').checked;

    if (!pw) {
      setStatus($('protectStatus'), 'err', 'Please generate or enter a password first.');
      return;
    }
    if (pw !== confirmPw) {
      setStatus($('protectStatus'), 'err', 'Password and Confirm Password do not match.');
      return;
    }

    const analysis = await rpc('analyze', { password: pw });
    renderAnalysis(analysis);
    if (aiGate && analysis.effective_bits < 100) {
      setStatus($('protectStatus'), 'err',
        'Password is only ~' + analysis.effective_bits + ' bits (below the 100-bit AI-Proof minimum). Click Generate or uncheck "Require AI-Proof Password".');
      return;
    }

    for (const it of state.queue) {
      if (it.inspect && it.inspect.encrypted && !it.unlockPassword) {
        setStatus($('protectStatus'), 'err', 'Source file "' + it.name + '" is locked — enter its Unlock Password in the file list.');
        return;
      }
    }

    const opts = {
      userPassword: pw,
      ownerPassword: $('ownerPwInput').value || '',
      stripMetadata: $('optStripMeta').checked,
      addBookmarks: $('optBookmarks').checked,
      deduplicateStreams: $('optDedup').checked,
      allowUnencrypted: false,
      vaultMode,
      perms: {
        allowPrintHigh: $('permPrintHigh').checked,
        allowPrintLow: $('permPrintLow').checked,
        allowCopy: $('permCopy').checked,
        allowModify: $('permModify').checked,
        allowAnnotate: $('permAnnotate').checked,
        allowForms: $('permAnnotate').checked,
        allowAssemble: $('permAssemble').checked,
        allowAccess: $('permAccess').checked
      }
    };

    const batch = getOutMode() === 'batch';
    state.busy = true;
    updateProtectButton();
    setStatus($('protectStatus'), 'info', vaultMode
      ? 'Running RFC 9106 Argon2id (64 MiB RAM) + AES-256-GCM locally in WebAssembly…'
      : 'Combining & encrypting with PDF 2.0 AES-256 (R=6) locally in WebAssembly…');

    try {
      if (batch) {
        let totalPages = 0;
        let saved = 0;
        for (let i = 0; i < state.queue.length; i++) {
          const it = state.queue[i];
          setStatus($('protectStatus'), 'info', 'Processing ' + (i + 1) + '/' + state.queue.length + ': ' + it.name + '…');
          const res = await rpc('combine', {
            inputs: [{
              bytes: it.bytes,
              name: it.name,
              pages: it.pages,
              unlockPassword: it.unlockPassword
            }],
            opts
          });
          const outName = makeBatchFilename(it.name, vaultMode);
          triggerDownload(new Uint8Array(res.bytes), outName);
          totalPages += res.info.total_pages;
          saved++;
        }
        setStatus($('protectStatus'), 'ok',
          'Protected ' + saved + ' file(s) (' + totalPages + ' total pages) with ' +
          (vaultMode ? 'Argon2id 64 MiB + AES-256-GCM (.pdfvault).' : 'PDF 2.0 AES-256 (R=6).'));
      } else {
        const res = await rpc('combine', {
          inputs: state.queue.map((it) => ({
            bytes: it.bytes,
            name: it.name,
            pages: it.pages,
            unlockPassword: it.unlockPassword
          })),
          opts
        });
        let outName = ($('outputName').value || '').trim();
        if (!outName) outName = vaultMode ? 'combined_protected.pdfvault' : 'combined_protected.pdf';
        if (vaultMode && !outName.toLowerCase().endsWith('.pdfvault')) outName += '.pdfvault';
        if (!vaultMode && !outName.toLowerCase().endsWith('.pdf')) outName += '.pdf';

        triggerDownload(new Uint8Array(res.bytes), outName);
        setStatus($('protectStatus'), 'ok',
          'Saved ' + outName + ' (' + res.info.total_pages + ' pages, ' + formatBytes(res.info.out_len) +
          (res.info.deduped_streams > 0 ? ', ' + res.info.deduped_streams + ' deduped streams' : '') +
          ', ' + (vaultMode ? 'Argon2id 64 MiB + AES-256-GCM' : 'PDF 2.0 AES-256 R=6') + ').');
      }

      if ($('optAutoClear').checked) {
        wipeProtectSecrets();
      }
    } catch (err) {
      setStatus($('protectStatus'), 'err', err.message || 'Protection failed.');
    } finally {
      state.busy = false;
      updateProtectButton();
    }
  });

  /* ---------- Inspect Tab ---------- */

  async function runInspect() {
    if (!state.ready || !state.inspectFile) return;
    setStatus($('inspectStatus'), 'info', 'Inspecting file locally…');
    $('inspectReportWrap').classList.add('hidden');
    try {
      const rep = await rpc('inspect', {
        bytes: state.inspectFile.bytes,
        testPassword: $('inspectPw').value || ''
      });
      setStatus($('inspectStatus'), '', '');

      const dl = $('inspectReport');
      dl.textContent = '';

      const addRow = (k, v, badgeCls) => {
        const dt = document.createElement('dt');
        dt.textContent = k;
        const dd = document.createElement('dd');
        if (badgeCls) {
          const b = document.createElement('span');
          b.className = 'badge ' + badgeCls;
          b.textContent = v;
          dd.appendChild(b);
        } else {
          dd.textContent = v;
        }
        dl.appendChild(dt);
        dl.appendChild(dd);
      };

      const bInfo = ratingBadgeInfo(rep);
      addRow('File', state.inspectFile.name + ' (' + formatBytes(state.inspectFile.size) + ')');
      addRow('Security Rating', rep.rating || 'UNKNOWN', bInfo.cls);
      addRow('Algorithm', rep.algorithm || 'None');
      addRow('Format / Version', rep.is_vault ? 'PDFVault v1 (.pdfvault)' : 'PDF ' + (rep.pdf_version || '?'));
      if (!rep.is_vault) {
        addRow('Pages', rep.page_count >= 0 ? String(rep.page_count) : 'Locked (enter password above to count)');
        addRow('Metadata Encrypted', rep.encrypted ? (rep.encrypt_metadata ? 'Yes' : 'No (plaintext metadata)') : 'N/A');
      } else {
        addRow('KDF Cost', (rep.mem_kib / 1024) + ' MiB RAM, ' + rep.t_cost + ' passes, ' + rep.lanes + ' lane');
        addRow('Payload Size', formatBytes(rep.payload_len || 0));
      }
      if (rep.permissions) addRow('Permissions', rep.permissions);
      if (rep.password_status) {
        const ok = rep.password_status.startsWith('VALID');
        addRow('Password Check', rep.password_status, ok ? 'badge-ok' : 'badge-danger');
      }

      $('inspectReportWrap').classList.remove('hidden');
    } catch (err) {
      setStatus($('inspectStatus'), 'err', err.message || 'Inspect failed.');
    }
  }

  bindDropzone($('dropInspect'), $('fileInputInspect'), async (files) => {
    const file = files[0];
    if (!file) return;
    const bytes = new Uint8Array(await file.arrayBuffer());
    state.inspectFile = { file, name: file.name, size: bytes.length, bytes };
    $('inspectFileLabel').textContent = file.name + ' (' + formatBytes(bytes.length) + ')';
    $('btnInspectRun').disabled = false;
    runInspect();
  });

  $('btnInspectRun').addEventListener('click', runInspect);
  $('inspectPw').addEventListener('keydown', (e) => { if (e.key === 'Enter') runInspect(); });

  $('btnSendToProtect').addEventListener('click', async () => {
    if (!state.inspectFile) return;
    const pw = $('inspectPw').value || '';
    const f = state.inspectFile.file;
    $('inspectPw').value = '';
    switchTab('protect');
    await addFilesToQueue([f], pw);
  });

  /* ---------- Decrypt Tab ---------- */

  $('btnToggleDecPw').addEventListener('click', () => {
    state.decPwVisible = !state.decPwVisible;
    $('decryptPw').type = state.decPwVisible ? 'text' : 'password';
    $('btnToggleDecPw').textContent = state.decPwVisible ? 'Hide' : 'Show';
    $('btnToggleDecPw').setAttribute('aria-pressed', state.decPwVisible ? 'true' : 'false');
  });

  bindDropzone($('dropDecrypt'), $('fileInputDecrypt'), async (files) => {
    const file = files[0];
    if (!file) return;
    const bytes = new Uint8Array(await file.arrayBuffer());
    state.decryptFile = { name: file.name, size: bytes.length, bytes };
    $('decryptFileLabel').textContent = file.name + ' (' + formatBytes(bytes.length) + ')';
    $('btnDecryptRun').disabled = false;
    setStatus($('decryptStatus'), '', '');
  });

  async function runDecrypt() {
    if (!state.ready || !state.decryptFile || state.busy) return;
    const pw = $('decryptPw').value;
    if (!pw) {
      setStatus($('decryptStatus'), 'err', 'Enter the password to unlock this file.');
      return;
    }
    state.busy = true;
    $('btnDecryptRun').disabled = true;
    setStatus($('decryptStatus'), 'info', 'Unlocking file locally in WebAssembly…');
    try {
      const res = await rpc('decrypt', {
        bytes: state.decryptFile.bytes,
        password: pw
      });
      const outName = stripExt(state.decryptFile.name) + '_unlocked.pdf';
      triggerDownload(new Uint8Array(res.bytes), outName);
      setStatus($('decryptStatus'), 'ok',
        'Unlocked ' + outName + ' (' + formatBytes(res.info.out_len) + ', verified via ' + res.info.role + ').');
      $('decryptPw').value = '';
      if (state.decPwVisible) $('btnToggleDecPw').click();
    } catch (err) {
      setStatus($('decryptStatus'), 'err', err.message || 'Incorrect password or corrupted file.');
    } finally {
      state.busy = false;
      $('btnDecryptRun').disabled = !state.decryptFile;
    }
  }

  $('btnDecryptRun').addEventListener('click', runDecrypt);
  $('decryptPw').addEventListener('keydown', (e) => { if (e.key === 'Enter') runDecrypt(); });

  /* Wipe in-memory secrets when closing/navigating away */
  window.addEventListener('pagehide', () => {
    clearClipboardTimers();
    $('pwInput').value = '';
    $('pwConfirm').value = '';
    $('ownerPwInput').value = '';
    $('inspectPw').value = '';
    $('decryptPw').value = '';
    if ($('signUnlockPw')) $('signUnlockPw').value = '';
  });

  window.PDFVaultApp = {
    rpc,
    isReady: () => state.ready,
    switchTab,
    bindDropzone,
    setStatus,
    triggerDownload,
    stripExt,
    formatBytes,
    addBytesToProtectQueue: async (bytes, name) => {
      const f = new File([bytes], name, { type: 'application/pdf' });
      switchTab('protect');
      await addFilesToQueue([f], '');
    }
  };

  initEngine().catch((err) => {
    $('engineStatusText').textContent = 'WASM Load Error';
    setStatus($('protectStatus'), 'err', 'Failed to initialize WebAssembly engine: ' + (err.message || err));
  });
})();
