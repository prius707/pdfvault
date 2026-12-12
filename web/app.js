/* PDFVault Web App Controller — Local WebAssembly */
(function () {
  'use strict';

  const $ = (id) => document.getElementById(id);

  const IDLE_WIPE_MS = 5 * 60 * 1000;

  const state = {
    ready: false,
    busy: false,
    worker: null,
    directEngine: null,
    wasmSha256: '',
    nextRpcId: 1,
    pending: new Map(),
    queue: [],
    nextFileId: 1,
    lastAnalysis: null,
    inspectFile: null,
    decryptFile: null,
    protectKf: null, /* { name, bytes: Uint8Array } */
    inspectKf: null,
    decryptKf: null,
    clipTimer: null,
    clipCountdown: null,
    clipHoldsSecret: false,   /* only clear the clipboard if WE put a password there */
    genPwUnsaved: false,      /* a generated password was never copied/revealed: block Protect */
    lastActivity: Date.now(),
    idleTick: null,
    pwVisible: false,
    decPwVisible: false,
    readyPromise: null,
    needsRespawn: false,      /* restart the worker before the next call (after a crash or big job) */
    wipeHooks: [],
    sensitiveProbes: []
  };

  const RESPAWN_AFTER_BYTES = 768 * 1024 * 1024;

  /* ---------- Utilities ---------- */

  function zeroU8(u8) {
    if (u8 && typeof u8.fill === 'function') {
      try { u8.fill(0); } catch (_) {}
    }
  }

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
    const isBin = /\.(pdfvault|key)$/i.test(filename);
    triggerDownloadBlob(new Blob([bytes], { type: isBin ? 'application/octet-stream' : 'application/pdf' }), filename);
  }

  /* ---------- Minimal ZIP writer (stored entries, UTF-8 names) for batch output ---------- */
  const CRC_TABLE = (() => {
    const t = new Uint32Array(256);
    for (let n = 0; n < 256; n++) {
      let c = n;
      for (let k = 0; k < 8; k++) c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1);
      t[n] = c >>> 0;
    }
    return t;
  })();

  function crc32(u8) {
    let c = 0xFFFFFFFF;
    for (let i = 0; i < u8.length; i++) c = CRC_TABLE[(c ^ u8[i]) & 0xFF] ^ (c >>> 8);
    return (c ^ 0xFFFFFFFF) >>> 0;
  }

  /* files: [{ name, bytes: Uint8Array }] -> Blob (PDFs are already compressed, so entries are stored) */
  function buildZip(files) {
    const te = new TextEncoder();
    const now = new Date();
    const dosTime = ((now.getHours() << 11) | (now.getMinutes() << 5) | (now.getSeconds() >> 1)) & 0xFFFF;
    const dosDate = (((Math.max(1980, now.getFullYear()) - 1980) << 9) | ((now.getMonth() + 1) << 5) | now.getDate()) & 0xFFFF;
    const parts = [];
    const central = [];
    let offset = 0;
    for (const f of files) {
      const name = te.encode(f.name);
      const data = f.bytes;
      const crc = crc32(data);
      const lh = new DataView(new ArrayBuffer(30));
      lh.setUint32(0, 0x04034b50, true);
      lh.setUint16(4, 20, true);
      lh.setUint16(6, 0x0800, true);          /* bit 11: UTF-8 file name */
      lh.setUint16(8, 0, true);               /* stored */
      lh.setUint16(10, dosTime, true);
      lh.setUint16(12, dosDate, true);
      lh.setUint32(14, crc, true);
      lh.setUint32(18, data.length, true);
      lh.setUint32(22, data.length, true);
      lh.setUint16(26, name.length, true);
      lh.setUint16(28, 0, true);
      parts.push(new Uint8Array(lh.buffer), name, data);

      const ch = new DataView(new ArrayBuffer(46));
      ch.setUint32(0, 0x02014b50, true);
      ch.setUint16(4, 20, true);
      ch.setUint16(6, 20, true);
      ch.setUint16(8, 0x0800, true);
      ch.setUint16(10, 0, true);
      ch.setUint16(12, dosTime, true);
      ch.setUint16(14, dosDate, true);
      ch.setUint32(16, crc, true);
      ch.setUint32(20, data.length, true);
      ch.setUint32(24, data.length, true);
      ch.setUint16(28, name.length, true);
      ch.setUint32(42, offset, true);
      central.push(new Uint8Array(ch.buffer), name);
      offset += 30 + name.length + data.length;
    }
    let cdSize = 0;
    for (const p of central) cdSize += p.length;
    const end = new DataView(new ArrayBuffer(22));
    end.setUint32(0, 0x06054b50, true);
    end.setUint16(8, files.length, true);
    end.setUint16(10, files.length, true);
    end.setUint32(12, cdSize, true);
    end.setUint32(16, offset, true);
    return new Blob(parts.concat(central, [new Uint8Array(end.buffer)]), { type: 'application/zip' });
  }

  function uniqueName(name, used) {
    if (!used.has(name.toLowerCase())) { used.add(name.toLowerCase()); return name; }
    const dot = name.lastIndexOf('.');
    const stem = dot > 0 ? name.slice(0, dot) : name;
    const ext = dot > 0 ? name.slice(dot) : '';
    for (let i = 2; ; i++) {
      const cand = stem + ' (' + i + ')' + ext;
      if (!used.has(cand.toLowerCase())) { used.add(cand.toLowerCase()); return cand; }
    }
  }

  /* ---------- Crack-time estimates (same model as the C engine) ---------- */
  const PDF_R6_GUESSES_PER_SEC = 1e6;   /* 8-GPU rig vs AES-256 R=6 (Algorithm 2.B) */
  function vaultGuessesPerSec(memKib, tCost) {
    /* Argon2id is memory-bandwidth bound: ~5,000 guesses/s on 8 GPUs at 64 MiB x 4 passes,
       scaling inversely with memory x passes */
    return 5000 * (65536 * 4) / Math.max(1, memKib * tCost);
  }
  function formatCrackTime(bits, gps) {
    const log10Sec = (bits - 1) * 0.3010299956639812 - Math.log10(gps);
    if (bits <= 0 || log10Sec < 0) return '< 1 second (Instant)';
    const s = Math.pow(10, log10Sec);
    if (log10Sec < 1.778) return '~' + Math.round(s) + ' seconds';
    if (log10Sec < 3.556) return '~' + Math.round(s / 60) + ' minutes';
    if (log10Sec < 4.936) return '~' + (s / 3600).toFixed(1) + ' hours';
    if (log10Sec < 7.499) return '~' + Math.round(s / 86400) + ' days';
    const log10Years = log10Sec - 7.499094;
    if (log10Years < 6) return '~' + Math.round(Math.pow(10, log10Years)).toLocaleString('en-US') + ' years';
    if (log10Years < 9) return '~' + Math.pow(10, log10Years - 6).toFixed(1) + ' million years';
    if (log10Years < 12) return '~' + Math.pow(10, log10Years - 9).toFixed(1) + ' billion yrs';
    return '~10^' + Math.floor(log10Years) + ' yrs';
  }

  function triggerDownloadBlob(blob, filename) {
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.rel = 'noopener';
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 60000);
  }

  function stripExt(name) {
    return name.replace(/\.(pdfvault|pdf|jpe?g|png|webp|gif|bmp|avif|heic)$/i, '') || 'document';
  }

  function isImageFile(file) {
    if (!file) return false;
    if (file.type && file.type.startsWith('image/')) return true;
    return /\.(jpe?g|png|webp|gif|bmp|avif|heic)$/i.test(file.name || '');
  }

  function buildJpegPdf(jpegBytes, imgW, imgH, pageW, pageH) {
    const te = new TextEncoder();
    const chunks = [];
    let offset = 0;
    const offs = [0];

    function pushStr(s) {
      const b = te.encode(s);
      chunks.push(b);
      offset += b.length;
    }
    function pushBytes(b) {
      chunks.push(b);
      offset += b.length;
    }
    function beginObj(id) {
      offs[id] = offset;
      pushStr(id + ' 0 obj\n');
    }

    pushStr('%PDF-1.7\n');
    pushBytes(new Uint8Array([0x25, 0xe2, 0xe3, 0xcf, 0xd3, 0x0a]));

    beginObj(1);
    pushStr('<< /Type /Catalog /Pages 2 0 R >>\nendobj\n');

    beginObj(2);
    pushStr('<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n');

    const pw = pageW.toFixed(2);
    const ph = pageH.toFixed(2);
    beginObj(3);
    pushStr(
      '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ' + pw + ' ' + ph + '] ' +
      '/Resources << /XObject << /Im0 4 0 R >> >> /Contents 5 0 R >>\nendobj\n'
    );

    beginObj(4);
    pushStr(
      '<< /Type /XObject /Subtype /Image /Width ' + imgW + ' /Height ' + imgH +
      ' /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length ' + jpegBytes.length +
      ' >>\nstream\n'
    );
    pushBytes(jpegBytes);
    pushStr('\nendstream\nendobj\n');

    const contentStr = 'q ' + pw + ' 0 0 ' + ph + ' 0 0 cm /Im0 Do Q\n';
    const contentBytes = te.encode(contentStr);
    beginObj(5);
    pushStr('<< /Length ' + contentBytes.length + ' >>\nstream\n');
    pushBytes(contentBytes);
    pushStr('endstream\nendobj\n');

    const xrefOff = offset;
    pushStr('xref\n0 6\n0000000000 65535 f \n');
    for (let id = 1; id <= 5; id++) {
      pushStr(String(offs[id]).padStart(10, '0') + ' 00000 n \n');
    }
    pushStr('trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n' + xrefOff + '\n%%EOF\n');

    const out = new Uint8Array(offset);
    let p = 0;
    for (const c of chunks) {
      out.set(c, p);
      p += c.length;
    }
    return out;
  }

  async function imageFileToPdfBytes(file) {
    let bmp = null;
    try {
      bmp = await createImageBitmap(file, { imageOrientation: 'from-image' });
    } catch (_) {
      bmp = await createImageBitmap(file);
    }
    try {
      const maxDim = 2400;
      const scale = Math.min(1, maxDim / Math.max(bmp.width, bmp.height, 1));
      const w = Math.max(1, Math.round(bmp.width * scale));
      const h = Math.max(1, Math.round(bmp.height * scale));

      const canvas = document.createElement('canvas');
      canvas.width = w;
      canvas.height = h;
      const ctx = canvas.getContext('2d');
      /* White paper backdrop so transparent PNGs render cleanly on PDF pages */
      ctx.fillStyle = '#ffffff';
      ctx.fillRect(0, 0, w, h);
      ctx.drawImage(bmp, 0, 0, w, h);

      const blob = await new Promise((resolve, reject) => {
        canvas.toBlob((b) => (b ? resolve(b) : reject(new Error('Failed to encode image.'))), 'image/jpeg', 0.92);
      });
      const jpegBytes = new Uint8Array(await blob.arrayBuffer());

      /* Match Letter width (612 pt portrait, 792 pt landscape) preserving exact aspect ratio */
      const pageW = w > h ? 792 : 612;
      const pageH = pageW * (h / w);
      const pdfBytes = buildJpegPdf(jpegBytes, w, h, pageW, pageH);
      zeroU8(jpegBytes);
      return { bytes: pdfBytes, imgW: w, imgH: h, pageW, pageH };
    } finally {
      if (bmp && typeof bmp.close === 'function') bmp.close();
    }
  }

  function makeBatchFilename(origName, vaultMode) {
    const base = stripExt(origName);
    return vaultMode ? base + '.pdfvault' : base + '_protected.pdf';
  }

  function ratingBadgeInfo(rep) {
    if (!rep) return { cls: 'badge-neutral', text: 'Checking…' };
    if (rep.is_vault) return { cls: 'badge-ok', text: 'Vault · ' + Math.round((rep.mem_kib || 65536) / 1024) + ' MiB' };
    if (!rep.encrypted) return { cls: 'badge-neutral', text: 'Unencrypted' };
    if (rep.rating === 'MAXIMUM') return { cls: 'badge-ok', text: 'AES-256 R=6' };
    if (rep.rating === 'OUTDATED') return { cls: 'badge-warn', text: 'Legacy R=5' };
    if (rep.rating === 'MODERATE') return { cls: 'badge-warn', text: 'AES-128' };
    return { cls: 'badge-danger', text: rep.rating === 'BROKEN' ? 'RC4-40' : (rep.cfm || 'RC4') };
  }

  function hasSensitiveDataInMemory() {
    if (state.queue.length > 0 || state.inspectFile || state.decryptFile) return true;
    if (state.protectKf || state.inspectKf || state.decryptKf) return true;
    if ($('pwInput').value || $('pwConfirm').value || $('ownerPwInput').value) return true;
    if ($('inspectPw').value || $('decryptPw').value) return true;
    for (const probe of state.sensitiveProbes) {
      try { if (probe()) return true; } catch (_) {}
    }
    return false;
  }

  /* ---------- Idle auto-wipe: 60 s visible warning, any activity cancels ---------- */
  const IDLE_WARN_MS = 60 * 1000;

  function noteActivity() {
    state.lastActivity = Date.now();
    if (!$('idleBanner').classList.contains('hidden')) $('idleBanner').classList.add('hidden');
  }

  ['pointerdown', 'keydown', 'wheel', 'touchstart', 'input'].forEach((evt) => {
    window.addEventListener(evt, noteActivity, { passive: true, capture: true });
  });
  window.addEventListener('pointermove', () => {
    if (Date.now() - state.lastActivity > 5000) noteActivity();
  }, { passive: true });
  $('btnIdleStay').addEventListener('click', noteActivity);

  function idleTick() {
    if (state.busy) { state.lastActivity = Date.now(); return; }
    const idle = Date.now() - state.lastActivity;
    if (idle < IDLE_WIPE_MS - IDLE_WARN_MS || !hasSensitiveDataInMemory()) {
      $('idleBanner').classList.add('hidden');
      return;
    }
    if (idle >= IDLE_WIPE_MS) {
      $('idleBanner').classList.add('hidden');
      state.lastActivity = Date.now();
      wipeAllRam('Session wiped after 5 minutes of inactivity.');
      return;
    }
    const secs = Math.ceil((IDLE_WIPE_MS - idle) / 1000);
    $('idleBannerText').textContent = 'Inactive — files, passwords and unsaved edits will be wiped in ' + secs + ' s.';
    $('idleBanner').classList.remove('hidden');
  }
  state.idleTick = setInterval(idleTick, 1000);

  /* ---------- WASM RPC (Worker with direct fallback + SHA-256 verification) ---------- */

  function rawRpc(cmd, payload) {
    if (state.worker) {
      return new Promise((resolve, reject) => {
        const id = state.nextRpcId++;
        state.pending.set(id, { resolve, reject });
        state.worker.postMessage(Object.assign({ id, cmd }, payload || {}));
      });
    }
    if (state.directEngine) {
      return Promise.resolve().then(() => {
        try {
          return runDirect(cmd, payload || {});
        } catch (err) {
          /* A WebAssembly trap can leave the instance's heap inconsistent: rebuild it */
          if (err instanceof WebAssembly.RuntimeError) state.needsRespawn = true;
          throw err;
        } finally {
          if (state.directEngine && state.directEngine.memoryBytes() > RESPAWN_AFTER_BYTES) state.needsRespawn = true;
        }
      });
    }
    return Promise.reject(new Error('WASM engine is not initialized yet.'));
  }

  async function rpc(cmd, payload) {
    if (state.readyPromise) await state.readyPromise;
    /* Restart the engine between jobs (never mid-operation) after a crash or a big memory spike:
       WebAssembly memory never shrinks, and a trapped instance must not be reused. */
    if (state.needsRespawn && state.pending.size === 0) {
      state.needsRespawn = false;
      await initEngine();
    }
    return rawRpc(cmd, payload);
  }

  function runDirect(cmd, msg) {
    const eng = state.directEngine;
    if (cmd === 'generate') {
      const password = eng.generatePreset(msg.presetId);
      const analysis = eng.analyzePassword(password);
      return { password, analysis };
    }
    if (cmd === 'generateKeyfile') {
      const bytes = eng.generateKeyfile(msg.len || 32);
      return { bytes: bytes.buffer };
    }
    if (cmd === 'analyze') {
      return eng.analyzePassword(msg.password || '');
    }
    if (cmd === 'inspect') {
      const kf = msg.keyfileBytes ? new Uint8Array(msg.keyfileBytes) : null;
      return eng.inspect(new Uint8Array(msg.bytes), msg.testPassword || '', kf);
    }
    if (cmd === 'decrypt') {
      const kf = msg.keyfileBytes ? new Uint8Array(msg.keyfileBytes) : null;
      const res = eng.decrypt(new Uint8Array(msg.bytes), msg.password || '', kf);
      return { info: res.info, bytes: res.bytes.buffer };
    }
    if (cmd === 'combine') {
      const inputs = (msg.inputs || []).map((it) => ({
        bytes: new Uint8Array(it.bytes),
        name: it.name,
        pages: it.pages,
        unlockPassword: it.unlockPassword
      }));
      const opts = Object.assign({}, msg.opts || {});
      if (opts.keyfileBytes) opts.keyfileBytes = new Uint8Array(opts.keyfileBytes);
      const res = eng.combineAndEncrypt(inputs, opts);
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
    let markReady = null;
    state.readyPromise = new Promise((resolve) => { markReady = resolve; });
    try {
      await initEngineInner();
    } finally {
      state.readyPromise = null;
      markReady();
    }
  }

  async function initEngineInner() {
    const statusEl = $('engineStatusText');
    statusEl.className = 'status-label';
    statusEl.textContent = 'Verifying WASM…';

    if (state.worker) {
      try { state.worker.terminate(); } catch (_) {}
      state.worker = null;
    }
    state.directEngine = null;
    for (const [, p] of state.pending) p.reject(new Error('Engine restarted — please retry.'));
    state.pending.clear();
    state.ready = false;

    let presets = null;
    let wasmSha256 = '';

    const embeddedB64 = typeof window.__PDFVAULT_WASM_B64__ === 'string' ? window.__PDFVAULT_WASM_B64__ : null;
    const embeddedWasm = embeddedB64 ? decodeBase64(embeddedB64) : null;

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
          if (msg.fatal || (msg.mem && msg.mem > RESPAWN_AFTER_BYTES)) state.needsRespawn = true;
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
        const initRes = await rawRpc('init', embeddedWasm ? { wasmBytes: embeddedWasm.slice().buffer } : {});
        presets = initRes.presets;
        wasmSha256 = initRes.wasmSha256 || '';
      }
    } catch (err) {
      if (err && /integrity mismatch/i.test(err.message)) throw err;
      if (state.worker) {
        try { state.worker.terminate(); } catch (__) {}
        state.worker = null;
      }
      state.pending.clear();
    }

    if (!presets) {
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
      wasmSha256 = eng.getWasmSha256();
    }

    const sel = $('presetSelect');
    const prevVal = sel.value;
    sel.textContent = '';
    for (const pr of presets) {
      const opt = document.createElement('option');
      opt.value = String(pr.id);
      opt.textContent = pr.label;
      sel.appendChild(opt);
    }
    if (prevVal) sel.value = prevVal;

    state.wasmSha256 = wasmSha256;
    state.ready = true;
    statusEl.className = 'status-label ready';
    statusEl.textContent = 'Local · Verified';

    const shortHash = wasmSha256 ? wasmSha256.slice(0, 12) : 'ok';
    $('footerMeta').textContent = 'Local execution · auto-wipes after 5m idle · wasm ' + shortHash;
    $('integrityBox').textContent =
      'pdfvault.wasm SHA-256 (verified before load): ' + wasmSha256 + '\n' +
      'Transport: zero uploads, no storage/cookies, strict CSP.';
    updateProtectButton();
  }

  $('btnShowIntegrity').addEventListener('click', () => {
    $('integrityBox').classList.toggle('hidden');
  });

  /* ---------- True RAM Wipe + Worker Respawn ---------- */

  async function wipeAllRam(reasonMsg) {
    clearClipboardTimers();
    if (state.clipHoldsSecret) {
      /* Only clear a password we copied — never clobber the user's own clipboard content */
      try { await writeClipboardText(''); } catch (_) {}
      state.clipHoldsSecret = false;
    }
    state.genPwUnsaved = false;

    for (const it of state.queue) {
      zeroU8(it.bytes);
      it.unlockPassword = '';
    }
    state.queue = [];

    if (state.inspectFile) { zeroU8(state.inspectFile.bytes); state.inspectFile = null; }
    if (state.decryptFile) { zeroU8(state.decryptFile.bytes); state.decryptFile = null; }
    if (state.protectKf) { zeroU8(state.protectKf.bytes); state.protectKf = null; }
    if (state.inspectKf) { zeroU8(state.inspectKf.bytes); state.inspectKf = null; }
    if (state.decryptKf) { zeroU8(state.decryptKf.bytes); state.decryptKf = null; }

    $('pwInput').value = '';
    $('pwConfirm').value = '';
    $('ownerPwInput').value = '';
    $('inspectPw').value = '';
    $('decryptPw').value = '';
    setPwVisibility(false);
    if (state.decPwVisible) $('btnToggleDecPw').click();

    $('inspectFileLabel').textContent = 'No file selected';
    $('btnInspectRun').disabled = true;
    $('inspectReportWrap').classList.add('hidden');
    $('decryptFileLabel').textContent = 'No file selected';
    $('btnDecryptRun').disabled = true;

    syncKeyfileUi('protect');
    syncKeyfileUi('inspect');
    syncKeyfileUi('decrypt');
    renderAnalysis(null);
    renderQueue();

    for (const fn of state.wipeHooks) {
      try { fn(); } catch (_) {}
    }

    setStatus($('inspectStatus'), '', '');
    setStatus($('decryptStatus'), '', '');

    /* Terminate & respawn Worker so WASM linear memory is completely released */
    try {
      await initEngine();
      setStatus($('protectStatus'), 'info', reasonMsg || 'Memory wiped and WASM worker restarted.');
    } catch (err) {
      setStatus($('protectStatus'), 'err', err.message || 'Failed to restart WASM engine.');
    }
  }

  $('btnWipeRam').addEventListener('click', () => {
    if (!state.busy) wipeAllRam();
  });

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

  /* ---------- Keyfile Management (2FA) ---------- */

  function syncKeyfileUi(scope) {
    const kf = scope === 'protect' ? state.protectKf : (scope === 'inspect' ? state.inspectKf : state.decryptKf);
    const infoEl = $(scope + 'KfInfo');
    const clearBtn = $(scope + 'KfClear' === 'protectKfClear' ? 'btnProtectKfClear' :
      (scope === 'inspect' ? 'btnInspectKfClear' : 'btnDecryptKfClear'));

    infoEl.textContent = '';
    const strong = document.createElement('strong');
    strong.textContent = 'Keyfile';
    infoEl.appendChild(strong);
    if (kf) {
      infoEl.appendChild(document.createTextNode(' · ' + kf.name + ' (' + formatBytes(kf.bytes.length) + ')'));
      clearBtn.classList.remove('hidden');
    } else {
      infoEl.appendChild(document.createTextNode(
        scope === 'protect'
          ? ' (optional 2FA) — mix any file with your password'
          : ' (optional) — attach if file used 2FA'
      ));
      clearBtn.classList.add('hidden');
    }

    if (scope === 'protect') updateProtectButton();
  }

  function wireKeyfile(scope, pickBtnId, clearBtnId, inputId) {
    $(pickBtnId).addEventListener('click', () => $(inputId).click());
    $(inputId).addEventListener('change', async () => {
      const f = $(inputId).files && $(inputId).files[0];
      $(inputId).value = '';
      if (!f) return;
      const bytes = new Uint8Array(await f.arrayBuffer());
      const prev = state[scope + 'Kf'];
      if (prev) zeroU8(prev.bytes);
      state[scope + 'Kf'] = { name: f.name, bytes };
      syncKeyfileUi(scope);
    });
    $(clearBtnId).addEventListener('click', () => {
      const prev = state[scope + 'Kf'];
      if (prev) zeroU8(prev.bytes);
      state[scope + 'Kf'] = null;
      syncKeyfileUi(scope);
    });
  }

  wireKeyfile('protect', 'btnProtectKfPick', 'btnProtectKfClear', 'protectKfInput');
  wireKeyfile('inspect', 'btnInspectKfPick', 'btnInspectKfClear', 'inspectKfInput');
  wireKeyfile('decrypt', 'btnDecryptKfPick', 'btnDecryptKfClear', 'decryptKfInput');

  $('btnProtectKfGen').addEventListener('click', async () => {
    if (!state.ready) return;
    try {
      const res = await rpc('generateKeyfile', { len: 32 });
      const bytes = new Uint8Array(res.bytes);
      const name = 'pdfvault.key';
      if (state.protectKf) zeroU8(state.protectKf.bytes);
      state.protectKf = { name, bytes };
      syncKeyfileUi('protect');
      triggerDownload(bytes, name);
      setStatus($('protectStatus'), 'info', 'Generated 256-bit keyfile (' + name + ') and attached it. Keep this file safe — both password and keyfile are required to unlock.');
    } catch (err) {
      setStatus($('protectStatus'), 'err', err.message || 'Could not generate keyfile.');
    }
  });

  /* ---------- Protect Queue ---------- */

  function getOutMode() {
    const el = document.querySelector('input[name="outMode"]:checked');
    return el ? el.value : 'combine';
  }

  function getVaultCost() {
    const val = $('vaultCostSelect').value || '65536:4';
    const parts = val.split(':');
    return {
      memKib: parseInt(parts[0], 10) || 65536,
      tCost: parseInt(parts[1], 10) || 4
    };
  }

  function syncOutputNameExtension() {
    const vault = $('optVaultMode').checked;
    const inp = $('outputName');
    const val = (inp.value || 'combined_protected.pdf').trim();
    const base = stripExt(val);
    inp.value = vault ? base + '.pdfvault' : base + '.pdf';
    $('vaultBox').classList.toggle('active', vault);
    $('vaultCostSelect').disabled = !vault;
    updateProtectButton();
  }

  function updateProtectButton() {
    const hasFiles = state.queue.length > 0;
    const vault = $('optVaultMode').checked;
    const batch = getOutMode() === 'batch';
    const cost = getVaultCost();

    $('btnClearFiles').disabled = !hasFiles || state.busy;
    $('btnProtect').disabled = !state.ready || !hasFiles || state.busy;
    $('btnCombineOnly').disabled = !state.ready || !hasFiles || state.busy || batch;
    $('outputName').disabled = batch;
    $('dropProtect').classList.toggle('compact', hasFiles);

    if (state.queue.length >= 2) {
      $('btnCombineOnly').textContent = 'Combine ' + state.queue.length + ' files (no password)';
    } else if (state.queue.length === 1 && state.queue[0].isImage) {
      $('btnCombineOnly').textContent = 'Save image as PDF';
    } else {
      $('btnCombineOnly').textContent = 'Combine without password';
    }

    if (state.busy) {
      $('btnProtect').textContent = vault ? 'Encrypting (Argon2id)…' : 'Encrypting…';
    } else if (batch) {
      $('btnProtect').textContent = vault
        ? 'Protect ' + state.queue.length + ' files (.pdfvault)'
        : 'Protect ' + state.queue.length + ' PDFs';
    } else if (state.queue.length > 1) {
      $('btnProtect').textContent = vault
        ? 'Combine & wrap (' + state.queue.length + ' files)'
        : 'Combine & protect (' + state.queue.length + ' files)';
    } else {
      $('btnProtect').textContent = vault ? 'Create .pdfvault' : 'Protect PDF';
    }

    $('actionHint').textContent = vault
      ? 'Argon2id (' + Math.round(cost.memKib / 1024) + ' MiB, ' + cost.tCost + ' passes) + AES-256-GCM'
      : 'PDF 2.0 AES-256 (V=5, R=6)';

    if (vault) {
      $('protectNote').textContent = 'Unlock in PDFVault Web or PDFVault.exe' + (state.protectKf ? ' (password + keyfile)' : '');
    } else if (state.protectKf) {
      $('protectNote').textContent = 'Keyfile active — unlock in PDFVault with password + keyfile';
    } else {
      $('protectNote').textContent = 'Standard PDF 2.0 compatible with Preview & Acrobat';
    }

    let totalPages = 0;
    let unknownPages = false;
    for (const it of state.queue) {
      if (it.inspect && it.inspect.page_count >= 0) totalPages += it.inspect.page_count;
      else unknownPages = true;
    }
    if (!hasFiles) {
      $('queueSummary').textContent = 'No files';
    } else {
      const pgTxt = unknownPages ? (totalPages > 0 ? totalPages + '+ pages' : 'locked') : (totalPages + ' pages');
      $('queueSummary').textContent = state.queue.length + (state.queue.length === 1 ? ' file · ' : ' files · ') + pgTxt;
    }
  }

  function renderQueue() {
    const list = $('fileList');
    list.textContent = '';

    state.queue.forEach((item, idx) => {
      const row = document.createElement('div');
      row.className = 'file-row';

      const meta = document.createElement('div');
      meta.className = 'file-meta';

      const nameEl = document.createElement('div');
      nameEl.className = 'file-name';
      nameEl.title = item.name;
      nameEl.textContent = (idx + 1) + '. ' + item.name;

      const sub = document.createElement('div');
      sub.className = 'file-sub';

      const bInfo = item.isImage ? { cls: 'badge-neutral', text: 'Image' } : ratingBadgeInfo(item.inspect);
      const badge = document.createElement('span');
      badge.className = 'badge ' + bInfo.cls;
      badge.textContent = item.inspectErr ? 'Error' : bInfo.text;
      sub.appendChild(badge);

      const infoSpan = document.createElement('span');
      const pgLabel = item.isImage
        ? (item.imgDims + ' · 1 pg')
        : (item.inspect && item.inspect.page_count >= 0
          ? item.inspect.page_count + ' pg'
          : (item.inspect && item.inspect.encrypted ? 'locked' : '…'));
      infoSpan.textContent = formatBytes(item.size) + ' · ' + pgLabel;
      sub.appendChild(infoSpan);

      meta.appendChild(nameEl);
      meta.appendChild(sub);
      row.appendChild(meta);

      const pgWrap = document.createElement('div');
      pgWrap.className = 'file-field';
      const pgLbl = document.createElement('label');
      pgLbl.textContent = 'Pages';
      const pgInp = document.createElement('input');
      pgInp.type = 'text';
      pgInp.placeholder = item.isImage ? '1 page' : 'all (1-3, 5)';
      pgInp.disabled = !!item.isImage;
      pgInp.value = item.pages;
      pgInp.addEventListener('input', () => { item.pages = pgInp.value; });
      pgWrap.appendChild(pgLbl);
      pgWrap.appendChild(pgInp);
      row.appendChild(pgWrap);

      const ukWrap = document.createElement('div');
      ukWrap.className = 'file-field';
      const ukLbl = document.createElement('label');
      const needsUnlock = item.inspect && item.inspect.encrypted;
      ukLbl.textContent = needsUnlock ? 'Source password' : 'Unlock';
      const ukInp = document.createElement('input');
      ukInp.type = 'password';
      ukInp.className = 'mono';
      ukInp.autocomplete = 'off';
      ukInp.spellcheck = false;
      ukInp.placeholder = needsUnlock ? 'Required' : 'None';
      ukInp.disabled = !needsUnlock && !item.unlockPassword;
      ukInp.value = item.unlockPassword;
      ukInp.addEventListener('input', () => { item.unlockPassword = ukInp.value; });
      ukWrap.appendChild(ukLbl);
      ukWrap.appendChild(ukInp);
      row.appendChild(ukWrap);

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
        zeroU8(state.queue[idx].bytes);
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
      let bytes = null;
      let isImage = false;
      let imgDims = '';
      let initialInspect = null;

      if (isImageFile(file)) {
        try {
          const conv = await imageFileToPdfBytes(file);
          bytes = conv.bytes;
          isImage = true;
          imgDims = conv.imgW + '×' + conv.imgH;
          initialInspect = { encrypted: false, is_vault: false, page_count: 1, rating: 'IMAGE' };
        } catch (err) {
          setStatus($('protectStatus'), 'err', 'Could not decode image "' + file.name + '": ' + (err && err.message ? err.message : err));
          continue;
        }
      } else {
        const buf = await file.arrayBuffer();
        bytes = new Uint8Array(buf);
      }

      const item = {
        id: state.nextFileId++,
        name: file.name,
        size: bytes.length,
        bytes,
        isImage,
        imgDims,
        pages: '',
        unlockPassword: prefillUnlockPw || '',
        inspect: initialInspect,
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
      if (!isImage && state.ready) {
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
    for (const it of state.queue) zeroU8(it.bytes);
    state.queue = [];
    renderQueue();
    setStatus($('protectStatus'), '', '');
  });

  /* ---------- Password Controls & Strength Meter ---------- */

  function setPwVisibility(show) {
    state.pwVisible = !!show;
    if (state.pwVisible && $('pwInput').value) state.genPwUnsaved = false; /* user has seen it */
    const t = state.pwVisible ? 'text' : 'password';
    $('pwInput').type = t;
    $('pwConfirm').type = t;
    $('ownerPwInput').type = t;
    $('btnTogglePw').textContent = state.pwVisible ? 'Hide' : 'Show';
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
      lbl.textContent = 'No password';
      bitsEl.textContent = '0 bits';
      timesEl.textContent = 'AES-256 R=6 · Argon2id estimate';
      warnEl.classList.add('hidden');
      warnEl.textContent = '';
      return;
    }

    prog.value = Math.max(0, Math.min(256, a.effective_bits));
    let cls = 'meter-progress';
    if (a.effective_bits >= 100) cls += ' c-ok';
    else if (a.effective_bits >= 60) cls += ' c-warn';
    prog.className = cls;

    lbl.textContent = a.label;
    bitsEl.textContent = '~' + a.effective_bits + ' bits · ' + a.byte_len + ' B';
    const cost = getVaultCost();
    timesEl.textContent = 'PDF R=6: ' + formatCrackTime(a.effective_bits, PDF_R6_GUESSES_PER_SEC) +
      '  ·  Vault (' + Math.round(cost.memKib / 1024) + ' MiB): ' +
      formatCrackTime(a.effective_bits, vaultGuessesPerSec(cost.memKib, cost.tCost));

    if (a.warnings) {
      warnEl.textContent = a.warnings;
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

  $('pwInput').addEventListener('input', () => {
    state.genPwUnsaved = false; /* typed by the user: they know it */
    refreshPasswordStrength();
  });

  $('btnGenerate').addEventListener('click', async () => {
    if (!state.ready) return;
    const presetId = parseInt($('presetSelect').value, 10) || 0;
    try {
      const res = await rpc('generate', { presetId });
      $('pwInput').value = res.password;
      $('pwConfirm').value = res.password;
      renderAnalysis(res.analysis);
      state.genPwUnsaved = !state.pwVisible;
      setStatus($('protectStatus'), 'info', state.pwVisible
        ? 'Generated password shown above — store it in your password manager before protecting.'
        : 'Generated password (hidden). Copy it into your password manager — you will need it to open the file.');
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
      setStatus($('protectStatus'), 'err', 'No password to copy.');
      return;
    }
    const ok = await writeClipboardText(pw);
    if (!ok) {
      setStatus($('protectStatus'), 'err', 'Clipboard blocked. Toggle Show to copy manually.');
      return;
    }
    state.genPwUnsaved = false;
    state.clipHoldsSecret = true;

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
      state.clipHoldsSecret = false;
    }, 30000);
  });

  /* ---------- Protect & Combine Execution ---------- */

  $('optVaultMode').addEventListener('change', syncOutputNameExtension);
  $('vaultCostSelect').addEventListener('change', () => {
    updateProtectButton();
    if (state.lastAnalysis) renderAnalysis(state.lastAnalysis);
  });
  document.querySelectorAll('input[name="outMode"]').forEach((r) => {
    r.addEventListener('change', updateProtectButton);
  });

  function wipeProtectSecrets() {
    state.genPwUnsaved = false;
    $('pwInput').value = '';
    $('pwConfirm').value = '';
    $('ownerPwInput').value = '';
    for (const it of state.queue) it.unlockPassword = '';
    if (state.protectKf) {
      zeroU8(state.protectKf.bytes);
      state.protectKf = null;
      syncKeyfileUi('protect');
    }
    setPwVisibility(false);
    renderAnalysis(null);
    renderQueue();
  }

  async function runProtect(ev) {
    if (ev) ev.preventDefault();
    if (!state.ready || state.busy || state.queue.length === 0) return;

    const pw = $('pwInput').value;
    const confirmPw = $('pwConfirm').value;
    const hasKf = !!state.protectKf;
    const vaultMode = $('optVaultMode').checked;
    const aiGate = $('optAiGate').checked;
    const cost = getVaultCost();

    if (!pw && !hasKf) {
      setStatus($('protectStatus'), 'err', 'Enter a password or attach a keyfile.');
      return;
    }
    if (pw !== confirmPw) {
      setStatus($('protectStatus'), 'err', 'Passwords do not match.');
      return;
    }
    if (state.genPwUnsaved && pw) {
      /* Generated + hidden + never copied: protecting now would lock the file forever */
      setStatus($('protectStatus'), 'err',
        'Copy (or Show) the generated password first and save it somewhere safe — without it this file can never be opened again.');
      $('btnCopyPw').focus();
      return;
    }

    if (pw && !hasKf) {
      const analysis = await rpc('analyze', { password: pw });
      renderAnalysis(analysis);
      if (aiGate && analysis.effective_bits < 100) {
        setStatus($('protectStatus'), 'err',
          'Password is ~' + analysis.effective_bits + ' bits (below 100-bit minimum). Generate a stronger password, attach a keyfile, or uncheck the minimum.');
        return;
      }
    }

    /* The owner password unlocks the same AES key as the open password, so it must be just as
       strong. With a keyfile the engine binds it to the keyfile too. */
    const ownerPw = vaultMode ? '' : $('ownerPwInput').value;
    if (ownerPw && !hasKf && aiGate) {
      const oa = await rpc('analyze', { password: ownerPw });
      if (oa.effective_bits < 100) {
        setStatus($('protectStatus'), 'err',
          'Owner password is only ~' + oa.effective_bits + ' bits, and it also opens the PDF with full access. ' +
          'Leave it blank (a random 256-bit key is used) or make it as strong as the open password.');
        return;
      }
    }

    for (const it of state.queue) {
      if (it.inspect && it.inspect.encrypted && !it.unlockPassword) {
        setStatus($('protectStatus'), 'err', '"' + it.name + '" is locked. Enter its source password in the list.');
        return;
      }
    }

    const opts = {
      userPassword: pw,
      ownerPassword: ownerPw || '',
      keyfileBytes: hasKf ? state.protectKf.bytes : null,
      stripMetadata: $('optStripMeta').checked,
      sanitizeActive: $('optSanitize').checked,
      addBookmarks: $('optBookmarks').checked,
      deduplicateStreams: $('optDedup').checked,
      allowUnencrypted: false,
      vaultMode,
      vaultMemKib: cost.memKib,
      vaultTCost: cost.tCost,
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
      ? 'Deriving Argon2id (' + Math.round(cost.memKib / 1024) + ' MiB, ' + cost.tCost + ' passes) + AES-256-GCM…'
      : 'Encrypting with PDF 2.0 AES-256 (R=6)…');

    try {
      if (batch) {
        let totalPages = 0;
        let sanitized = 0;
        const outputs = [];
        const usedNames = new Set();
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
          outputs.push({ name: uniqueName(makeBatchFilename(it.name, vaultMode), usedNames), bytes: new Uint8Array(res.bytes) });
          totalPages += res.info.total_pages;
          sanitized += res.info.sanitized_items || 0;
        }
        /* One download: browsers (especially iOS) block or drop bursts of automatic downloads */
        let savedAs;
        if (outputs.length === 1) {
          triggerDownload(outputs[0].bytes, outputs[0].name);
          savedAs = outputs[0].name;
        } else {
          savedAs = vaultMode ? 'protected_files_vault.zip' : 'protected_files.zip';
          triggerDownloadBlob(buildZip(outputs), savedAs);
        }
        for (const o of outputs) zeroU8(o.bytes);
        setStatus($('protectStatus'), 'ok',
          'Saved ' + savedAs + ' (' + outputs.length + ' file' + (outputs.length === 1 ? '' : 's') + ' · ' + totalPages + ' pages' +
          (sanitized > 0 ? ' · ' + sanitized + ' metadata/active entries stripped' : '') +
          (hasKf ? ' · 2FA keyfile' : '') + ').');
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
        const parts = [
          res.info.total_pages + ' pages',
          formatBytes(res.info.out_len)
        ];
        if (res.info.deduped_streams > 0) parts.push(res.info.deduped_streams + ' deduped');
        if (res.info.sanitized_items > 0) parts.push(res.info.sanitized_items + ' stripped');
        parts.push(vaultMode ? ('Argon2id ' + res.info.vault_mem_mib + ' MiB + GCM') : 'AES-256 R=6');
        if (res.info.used_keyfile) parts.push('keyfile 2FA');

        setStatus($('protectStatus'), 'ok', 'Saved ' + outName + ' (' + parts.join(' · ') + ').');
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
  }

  $('protectForm').addEventListener('submit', runProtect);

  $('btnCombineOnly').addEventListener('click', async () => {
    if (!state.ready || state.busy || state.queue.length === 0) return;

    for (const it of state.queue) {
      if (it.inspect && it.inspect.encrypted && !it.unlockPassword) {
        setStatus($('protectStatus'), 'err', '"' + it.name + '" is locked. Enter its source password in the list.');
        return;
      }
    }

    const opts = {
      userPassword: '',
      ownerPassword: '',
      keyfileBytes: null,
      stripMetadata: $('optStripMeta').checked,
      sanitizeActive: $('optSanitize').checked,
      addBookmarks: $('optBookmarks').checked,
      deduplicateStreams: $('optDedup').checked,
      allowUnencrypted: true,
      vaultMode: false,
      perms: { allowAccess: true }
    };

    state.busy = true;
    updateProtectButton();
    setStatus($('protectStatus'), 'info', 'Combining locally into PDF…');
    try {
      const res = await rpc('combine', {
        inputs: state.queue.map((it) => ({
          bytes: it.bytes,
          name: it.name,
          pages: it.pages,
          unlockPassword: it.unlockPassword
        })),
        opts
      });
      let outName = state.queue.length === 1
        ? stripExt(state.queue[0].name) + '.pdf'
        : 'combined.pdf';
      triggerDownload(new Uint8Array(res.bytes), outName);
      const parts = [res.info.total_pages + ' pages', formatBytes(res.info.out_len)];
      if (res.info.deduped_streams > 0) parts.push(res.info.deduped_streams + ' deduped');
      if (res.info.sanitized_items > 0) parts.push(res.info.sanitized_items + ' stripped');
      parts.push('unencrypted');
      setStatus($('protectStatus'), 'ok', 'Saved ' + outName + ' (' + parts.join(' · ') + ').');
    } catch (err) {
      setStatus($('protectStatus'), 'err', err.message || 'Combine failed.');
    } finally {
      state.busy = false;
      updateProtectButton();
    }
  });

  /* ---------- Inspect Tab ---------- */

  async function runInspect(ev) {
    if (ev) ev.preventDefault();
    if (!state.ready || !state.inspectFile) return;
    setStatus($('inspectStatus'), 'info', 'Inspecting…');
    $('inspectReportWrap').classList.add('hidden');
    try {
      const rep = await rpc('inspect', {
        bytes: state.inspectFile.bytes,
        testPassword: $('inspectPw').value || '',
        keyfileBytes: state.inspectKf ? state.inspectKf.bytes : null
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
      addRow('Status', rep.rating || 'UNKNOWN', bInfo.cls);
      addRow('Cipher', rep.algorithm || 'None');
      addRow('Format', rep.is_vault ? 'PDFVault v1 (.pdfvault)' : 'PDF ' + (rep.pdf_version || '?'));
      if (!rep.is_vault) {
        addRow('Pages', rep.page_count >= 0 ? String(rep.page_count) : 'Locked (enter password above)');
        addRow('Metadata', rep.encrypted ? (rep.encrypt_metadata ? 'Encrypted' : 'Plaintext') : 'Plaintext');
      } else {
        addRow('KDF', Math.round(rep.mem_kib / 1024) + ' MiB RAM · ' + rep.t_cost + ' passes · ' + rep.lanes + ' lane');
        addRow('Payload', formatBytes(rep.payload_len || 0));
      }
      if (rep.permissions) addRow('Permissions', rep.permissions);
      if (rep.password_status) {
        const ok = rep.password_status.startsWith('VALID');
        addRow('Password', rep.password_status, ok ? 'badge-ok' : 'badge-danger');
      }

      $('inspectReportWrap').classList.remove('hidden');
    } catch (err) {
      setStatus($('inspectStatus'), 'err', err.message || 'Inspect failed.');
    }
  }

  bindDropzone($('dropInspect'), $('fileInputInspect'), async (files) => {
    const file = files[0];
    if (!file) return;
    if (state.inspectFile) zeroU8(state.inspectFile.bytes);
    const bytes = new Uint8Array(await file.arrayBuffer());
    state.inspectFile = { file, name: file.name, size: bytes.length, bytes };
    $('inspectFileLabel').textContent = file.name + ' (' + formatBytes(bytes.length) + ')';
    $('btnInspectRun').disabled = false;
    runInspect();
  });

  $('inspectForm').addEventListener('submit', runInspect);

  $('btnSendToProtect').addEventListener('click', async () => {
    if (!state.inspectFile) return;
    const pw = $('inspectPw').value || '';
    const f = state.inspectFile.file;
    $('inspectPw').value = '';
    switchTab('protect');
    await addFilesToQueue([f], pw);
  });

  /* ---------- Unlock / Decrypt Tab ---------- */

  $('btnToggleDecPw').addEventListener('click', () => {
    state.decPwVisible = !state.decPwVisible;
    $('decryptPw').type = state.decPwVisible ? 'text' : 'password';
    $('btnToggleDecPw').textContent = state.decPwVisible ? 'Hide' : 'Show';
    $('btnToggleDecPw').setAttribute('aria-pressed', state.decPwVisible ? 'true' : 'false');
  });

  bindDropzone($('dropDecrypt'), $('fileInputDecrypt'), async (files) => {
    const file = files[0];
    if (!file) return;
    if (state.decryptFile) zeroU8(state.decryptFile.bytes);
    const bytes = new Uint8Array(await file.arrayBuffer());
    state.decryptFile = { name: file.name, size: bytes.length, bytes };
    $('decryptFileLabel').textContent = file.name + ' (' + formatBytes(bytes.length) + ')';
    $('btnDecryptRun').disabled = false;
    setStatus($('decryptStatus'), '', '');
  });

  async function runDecrypt(ev) {
    if (ev) ev.preventDefault();
    if (!state.ready || !state.decryptFile || state.busy) return;
    const pw = $('decryptPw').value;
    const kf = state.decryptKf;
    if (!pw && !kf) {
      setStatus($('decryptStatus'), 'err', 'Enter the password or attach the keyfile.');
      return;
    }
    state.busy = true;
    $('btnDecryptRun').disabled = true;
    setStatus($('decryptStatus'), 'info', 'Unlocking locally…');
    try {
      const res = await rpc('decrypt', {
        bytes: state.decryptFile.bytes,
        password: pw,
        keyfileBytes: kf ? kf.bytes : null
      });
      const outName = stripExt(state.decryptFile.name) + '_unlocked.pdf';
      triggerDownload(new Uint8Array(res.bytes), outName);
      setStatus($('decryptStatus'), 'ok',
        'Unlocked ' + outName + ' (' + formatBytes(res.info.out_len) + ' · ' + res.info.role + ').');
      $('decryptPw').value = '';
      if (state.decPwVisible) $('btnToggleDecPw').click();
    } catch (err) {
      setStatus($('decryptStatus'), 'err', err.message || 'Incorrect password/keyfile or corrupted file.');
    } finally {
      state.busy = false;
      $('btnDecryptRun').disabled = !state.decryptFile;
    }
  }

  $('decryptForm').addEventListener('submit', runDecrypt);

  /* Wipe in-memory secrets when closing/navigating away */
  window.addEventListener('pagehide', () => {
    clearClipboardTimers();
    if (state.idleTick) clearInterval(state.idleTick);
    for (const it of state.queue) zeroU8(it.bytes);
    if (state.inspectFile) zeroU8(state.inspectFile.bytes);
    if (state.decryptFile) zeroU8(state.decryptFile.bytes);
    if (state.protectKf) zeroU8(state.protectKf.bytes);
    if (state.inspectKf) zeroU8(state.inspectKf.bytes);
    if (state.decryptKf) zeroU8(state.decryptKf.bytes);
    $('pwInput').value = '';
    $('pwConfirm').value = '';
    $('ownerPwInput').value = '';
    $('inspectPw').value = '';
    $('decryptPw').value = '';
    if ($('signUnlockPw')) $('signUnlockPw').value = '';
    for (const fn of state.wipeHooks) {
      try { fn(); } catch (_) {}
    }
  });

  /* Restored from the back/forward cache after pagehide zeroed everything: start clean */
  window.addEventListener('pageshow', (ev) => {
    if (ev.persisted) location.reload();
  });

  window.PDFVaultApp = Object.freeze({
    rpc,
    isReady: () => state.ready,
    switchTab,
    bindDropzone,
    setStatus,
    triggerDownload,
    triggerDownloadBlob,
    registerSensitiveProbe: (fn) => { if (typeof fn === 'function') state.sensitiveProbes.push(fn); },
    stripExt,
    formatBytes,
    zeroU8,
    isImageFile,
    imageFileToPdfBytes,
    registerWipeHook: (fn) => { if (typeof fn === 'function') state.wipeHooks.push(fn); },
    addBytesToProtectQueue: async (bytes, name) => {
      const f = new File([bytes], name, { type: 'application/pdf' });
      switchTab('protect');
      await addFilesToQueue([f], '');
    }
  });

  initEngine().catch((err) => {
    const statusEl = $('engineStatusText');
    statusEl.className = 'status-label err';
    statusEl.textContent = 'WASM Error';
    setStatus($('protectStatus'), 'err', 'WASM initialization failed: ' + (err.message || err));
  });
})();
