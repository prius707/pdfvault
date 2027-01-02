/* PDFVault Web App Controller — Local WebAssembly */
(function () {
  'use strict';

  /* GitHub Pages cannot send frame-ancestors; refuse to run framed so a parent page
     cannot overlay the password UI. */
  try {
    if (window.top && window.top !== window.self) {
      document.documentElement.textContent = 'PDFVault cannot run inside another page.';
      return;
    }
  } catch (_) {
    document.documentElement.textContent = 'PDFVault cannot run inside another page.';
    return;
  }

  const $ = (id) => document.getElementById(id);
  const MAX_FILE_BYTES = 256 * 1024 * 1024;
  const MAX_KEYFILE_BYTES = 1024 * 1024;

  function sanitizeDownloadName(name, fallback) {
    if (window.PDFVaultEngine && typeof PDFVaultEngine.sanitizeDownloadName === 'function') {
      return PDFVaultEngine.sanitizeDownloadName(name, fallback);
    }
    return fallback || 'document';
  }

  const IDLE_WIPE_MS = 5 * 60 * 1000;

  const state = {
    ready: false,
    busy: false,
    worker: null,
    directEngine: null,
    cachedWasm: null,         /* { module: WebAssembly.Module, bytes: Uint8Array, sha256: string } */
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
    sensitiveProbes: [],
    busyProbes: []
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

  /* Status line: a plain-English message, with optional technical detail shown on hover */
  function setStatus(el, kind, msg, detail) {
    el.className = 'status-bar';
    if (msg && detail && detail !== msg) el.setAttribute('data-tip', detail);
    else el.removeAttribute('data-tip');
    if (!msg) {
      el.textContent = '';
      return;
    }
    el.classList.add('show', kind);
    el.textContent = msg;
  }

  /* Give an element hover detail (dotted underline marks text that has some) */
  function setTip(el, tip, underline) {
    if (tip) {
      el.setAttribute('data-tip', tip);
      if (underline !== false) el.classList.add('tip-text');
    } else {
      el.removeAttribute('data-tip');
      el.classList.remove('tip-text');
    }
  }

  /* Engine errors are technical: show a plain sentence and keep the original on hover */
  const ERROR_RULES = [
    [/^Failed to unlock "(.+?)": ([\s\S]*)$/, (m) => 'Couldn\'t open "' + m[1] + '": ' + plainError(m[2])],
    [/^Failed to read "(.+?)": ([\s\S]*)$/, (m) => 'Couldn\'t read "' + m[1] + '": ' + plainError(m[2])],
    [/^"(.+?)" is password-protected/, (m) => '"' + m[1] + '" has a password. Type it next to the file in the list.'],
    [/^"(.+?)" has a missing or invalid \/Pages tree/, (m) => '"' + m[1] + '" looks damaged (its list of pages is missing).'],
    [/^"(.+?)" contains 0 readable pages/, (m) => '"' + m[1] + '" has no pages that can be read.'],
    [/^"(.+?)": ([\s\S]*)$/, (m) => '"' + m[1] + '": ' + plainError(m[2])],
    [/Invalid page range "(.*?)" \(document has (\d+) pages?\)/, (m) => 'Pages "' + m[1] + '" don\'t exist — that file has ' + m[2] + ' pages.'],
    [/Invalid page number "(.*?)" \(document has (\d+) pages?\)/, (m) => 'Page "' + m[1] + '" doesn\'t exist — that file has ' + m[2] + ' pages.'],
    [/Invalid page range token/, () => 'That page list doesn\'t make sense. Try something like 1-3, 5.'],
    [/INCORRECT PASSWORD|Incorrect password/, () => 'Wrong password.'],
    [/Authentication failed/, () => 'Wrong password or key file (or the file was changed or damaged).'],
    [/password-protected\. Provide its unlock password|requires its unlock password/, () => 'This file has a password. Type it first.'],
    [/too small to be a valid PDF|Missing %PDF- header|Empty input file|Cannot add empty PDF/, () => 'This doesn\'t look like a PDF file.'],
    [/PDF is too large|Too many PDF files/, () => 'This file is too large, or there are too many files. Try a smaller PDF (max 256 MB).'],
    [/trailer or cross-reference/, () => 'This PDF looks damaged and can\'t be read.'],
    [/Malformed .*Encrypt/, () => 'This PDF\'s password protection looks damaged.'],
    [/Unsupported PDF encryption handler/, () => 'This PDF uses a kind of protection PDFVault can\'t open.'],
    [/missing or invalid \/Pages tree/, () => 'This PDF looks damaged (its list of pages is missing).'],
    [/0 readable pages|No pages found/, () => 'This PDF has no pages that can be read.'],
    [/Not a valid (PDFVault|\.pdfvault)/, () => 'This isn\'t a valid .pdfvault file.'],
    [/Unsupported vault format version/, () => 'This .pdfvault file was made by a different version of PDFVault and can\'t be opened here.'],
    [/unsafe Argon2id parameters/, () => 'This .pdfvault file is damaged or uses settings PDFVault won\'t open.'],
    [/out of memory|Array buffer allocation failed/i, () => 'Ran out of memory. Try fewer or smaller files, or reload the page.'],
    [/CSPRNG/, () => 'Couldn\'t create secure random numbers. Reload the page and try again.'],
    [/An Open Password is required|Password is required/, () => 'Type a password first.'],
    [/At least one PDF file is required|No PDF files added/, () => 'Add at least one file first.'],
    [/Invalid keyfile length/, () => 'That key file can\'t be used.'],
    [/integrity mismatch/i, () => 'Security check failed: the app\'s engine isn\'t the expected version. Reload the page, and don\'t use this copy if it keeps happening.'],
    [/Failed to load pdfvault\.wasm|Worker failed to load/, () => 'Couldn\'t load the app. Check your internet connection and reload the page.'],
    [/not initialized/, () => 'Still starting up — try again in a moment.'],
    [/Engine restarted/, () => 'That was interrupted — please try again.'],
    [/Failed to (serialize|encrypt)|key generation failed|encryption failed|Output buffer too small|Invalid (redaction page image|signature image buffer)|image size mismatch/,
      () => 'Something went wrong while building the file. Please try again.'],
    [/unreachable|memory access out of bounds|RuntimeError|call stack/i, () => 'This file couldn\'t be processed — it may be damaged. Please try again.']
  ];

  function plainError(msg) {
    const text = String(msg || '').trim();
    for (const [re, fn] of ERROR_RULES) {
      const m = text.match(re);
      if (m) return fn(m);
    }
    return text || 'Something went wrong.';
  }

  function showError(el, err, fallback) {
    const raw = (err && err.message) ? err.message : (typeof err === 'string' && err ? err : '');
    setStatus(el, 'err', raw ? plainError(raw) : (fallback || 'Something went wrong.'), raw);
  }

  /* ---------- Hover details: the page shows plain English; hovering over (or tabbing to)
     anything with data-tip shows the technical detail ---------- */
  const tipPop = document.createElement('div');
  tipPop.className = 'tip-pop';
  tipPop.id = 'tipPop';
  tipPop.setAttribute('role', 'tooltip');
  document.body.appendChild(tipPop);
  let tipFor = null;
  let tipPending = null;
  let tipTimer = null;

  function showTip(target) {
    const text = target.getAttribute('data-tip');
    if (!text || !target.isConnected) return;
    tipFor = target;
    tipPop.textContent = text;
    tipPop.classList.add('show');
    /* Anchor to the text itself, not the whole box (centered text in a wide block) */
    let r = target.getBoundingClientRect();
    try {
      const range = document.createRange();
      range.selectNodeContents(target);
      const rr = range.getBoundingClientRect();
      if (rr.width > 0 && rr.height > 0) r = rr;
    } catch (_) {}
    const margin = 8;
    const w = tipPop.offsetWidth;
    const h = tipPop.offsetHeight;
    const left = Math.max(margin, Math.min(r.left, window.innerWidth - w - margin));
    let top = r.bottom + 6;
    if (top + h > window.innerHeight - margin && r.top - h - 6 >= margin) top = r.top - h - 6;
    tipPop.style.left = Math.round(left) + 'px';
    tipPop.style.top = Math.round(Math.max(margin, top)) + 'px';
    target.setAttribute('aria-describedby', 'tipPop');
  }

  function hideTip() {
    if (tipTimer) { clearTimeout(tipTimer); tipTimer = null; }
    tipPending = null;
    if (tipFor) { tipFor.removeAttribute('aria-describedby'); tipFor = null; }
    tipPop.classList.remove('show');
  }

  function tipTarget(node) {
    return node instanceof Element ? node.closest('[data-tip]') : null;
  }

  document.addEventListener('mouseover', (e) => {
    const t = tipTarget(e.target);
    if (t && (t === tipFor || t === tipPending)) return;
    hideTip();
    if (t) {
      tipPending = t;
      tipTimer = setTimeout(() => { tipTimer = null; tipPending = null; showTip(t); }, 250);
    }
  });
  document.addEventListener('mouseout', (e) => {
    const t = tipTarget(e.target);
    if (!t || (e.relatedTarget instanceof Node && t.contains(e.relatedTarget))) return;
    hideTip();
  });
  document.addEventListener('focusin', (e) => {
    hideTip();
    const t = tipTarget(e.target);
    let keyboard = true;
    try { keyboard = e.target.matches(':focus-visible'); } catch (_) {}
    if (t && keyboard) showTip(t);
  });
  document.addEventListener('focusout', hideTip);
  document.addEventListener('pointerdown', hideTip, true);
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') hideTip(); });
  window.addEventListener('scroll', hideTip, { passive: true, capture: true });
  window.addEventListener('resize', hideTip, { passive: true });

  function triggerDownload(bytes, filename) {
    filename = sanitizeDownloadName(filename, 'document.pdf');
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
    if (files.length > 0xFFFF) throw new Error('Too many files for a single ZIP archive.');
    const te = new TextEncoder();
    const now = new Date();
    const dosTime = ((now.getHours() << 11) | (now.getMinutes() << 5) | (now.getSeconds() >> 1)) & 0xFFFF;
    const dosDate = (((Math.max(1980, now.getFullYear()) - 1980) << 9) | ((now.getMonth() + 1) << 5) | now.getDate()) & 0xFFFF;
    const parts = [];
    const central = [];
    let offset = 0;
    for (const f of files) {
      const name = te.encode(sanitizeDownloadName(f.name, 'document.pdf'));
      const data = f.bytes;
      if (offset + 30 + name.length + data.length > 0xFFFFFFFF) {
        throw new Error('Combined ZIP archive exceeds 4 GB limit.');
      }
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

  /* The same estimate in everyday words */
  function plainCrackTime(bits, gps) {
    const log10Sec = (bits - 1) * 0.3010299956639812 - Math.log10(gps);
    if (bits <= 0 || log10Sec < 0) return 'instantly';
    const s = Math.pow(10, log10Sec);
    const sig2 = (x) => Number(x.toPrecision(2));
    const about = (x, unit) => {
      const v = sig2(x);
      return 'about ' + v.toLocaleString('en-US') + ' ' + unit + (v === 1 ? '' : 's');
    };
    if (s < 60) return about(Math.max(1, s), 'second');
    if (s < 3600) return about(s / 60, 'minute');
    if (s < 86400) return about(s / 3600, 'hour');
    const days = s / 86400;
    if (days < 365.25) return about(days, 'day');
    const years = days / 365.25;
    if (years < 1e6) return about(years, 'year');
    if (years < 1e9) return 'about ' + sig2(years / 1e6) + ' million years';
    if (years < 1.38e10) return 'about ' + sig2(years / 1e9) + ' billion years';
    return 'longer than the age of the universe';
  }

  /* "Strong" starts exactly where "Require a strong password" lets a password through */
  function strengthLabel(bits) {
    if (bits >= 240) return 'Very strong';
    if (bits >= 100) return 'Strong';
    if (bits >= 60) return 'Fair';
    if (bits >= 40) return 'Weak';
    return 'Very weak';
  }

  const WARNING_TEXT = {
    'short (<12 chars)': 'Too short — use at least 12 characters',
    'common root (AI cracks instantly)': 'Starts with a very common password',
    'keyboard/number sequence': 'Has an easy sequence like 1234 or qwerty',
    'year pattern': 'Has a year in it',
    'repeated chars': 'Repeats the same character',
    'predictable Word+Digits pattern': 'A word followed by numbers is easy to guess',
    'PDF truncates after 127 bytes': 'Too long — PDF passwords only use the first 127 characters'
  };

  function plainWarnings(w) {
    return String(w || '').split('; ').filter(Boolean).map((x) => WARNING_TEXT[x] || x).join(' · ');
  }

  const PRESET_TEXT = {
    pq42: '42 random characters (recommended)',
    max127: '127 random characters (longest)',
    clean32: '32 letters and numbers',
    grouped: '6 groups of 6 (easy to read)',
    phrase12: '12 random words',
    phrase8: '8 random words (easier to type)'
  };

  function syncPresetTip() {
    const opt = $('presetSelect').selectedOptions[0];
    setTip($('presetSelect'), opt && opt.title ? opt.title : '', false);
  }

  function triggerDownloadBlob(blob, filename) {
    filename = sanitizeDownloadName(filename, 'download');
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
      canvas.width = 0;
      canvas.height = 0;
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
    const base = sanitizeDownloadName(stripExt(origName), 'document');
    return vaultMode ? base + '.pdfvault' : base + '_protected.pdf';
  }

  function ratingBadgeInfo(rep) {
    if (!rep) return { cls: 'badge-neutral', text: 'Checking…' };
    const tech = rep.algorithm || '';
    if (rep.is_vault) return { cls: 'badge-ok', text: '.pdfvault', tip: tech || ('Vault · ' + Math.round((rep.mem_kib || 65536) / 1024) + ' MiB') };
    if (!rep.encrypted) return { cls: 'badge-neutral', text: 'No password', tip: 'Unencrypted' };
    if (rep.open_without_password) return { cls: 'badge-warn', text: 'Limits only', tip: (tech || 'Permissions-only lock') + ' · opens without a password' };
    if (rep.rating === 'MAXIMUM') return { cls: 'badge-ok', text: 'Has a password', tip: tech || 'AES-256 R=6' };
    if (rep.rating === 'OUTDATED') return { cls: 'badge-warn', text: 'Older protection', tip: tech || 'Legacy R=5' };
    if (rep.rating === 'MODERATE') return { cls: 'badge-warn', text: 'Older protection', tip: tech || 'AES-128' };
    return { cls: 'badge-danger', text: 'Weak protection', tip: tech || (rep.rating === 'BROKEN' ? 'RC4-40' : (rep.cfm || 'RC4')) };
  }

  /* What a file's protection means, in plain words (Check tab) */
  function plainProtection(rep) {
    if (rep.is_vault) return { cls: 'badge-ok', text: 'Very strong', note: 'A .pdfvault file: extra-strong protection that only PDFVault can open.' };
    if (!rep.encrypted) return { cls: 'badge-neutral', text: 'None', note: 'Anyone can open this file — it has no password.' };
    if (rep.open_without_password) return { cls: 'badge-warn', text: 'Limits only', note: 'Anyone can open this file without a password — it only has print/copy limits.' };
    switch (rep.rating) {
      case 'MAXIMUM': return { cls: 'badge-ok', text: 'Strong', note: 'Modern encryption. Only someone with the password can open it.' };
      case 'OUTDATED': return { cls: 'badge-warn', text: 'Outdated', note: 'An older method that lets attackers guess passwords quickly. Consider protecting it again.' };
      case 'MODERATE': return { cls: 'badge-warn', text: 'Older', note: 'Older encryption. It\'s only safe if the password is long and random. Consider protecting it again.' };
      case 'BROKEN': return { cls: 'badge-danger', text: 'Very weak', note: 'Very old encryption that can be broken in minutes, whatever the password. Protect it again.' };
      default: return { cls: 'badge-danger', text: 'Weak', note: 'Old encryption with known weaknesses. Protect it again.' };
    }
  }

  /* Decode the permission flags (/P) into the things that are NOT allowed */
  function blockedActions(P) {
    const has = (bit) => (P & (1 << (bit - 1))) !== 0;
    const out = [];
    if (!has(3)) out.push('printing');
    else if (!has(12)) out.push('full-quality printing');
    if (!has(5)) out.push('copying text & images');
    if (!has(4)) {
      out.push('editing');
      if (!has(11)) out.push('adding or removing pages');
    }
    if (!has(6)) {
      out.push('comments');
      if (!has(9)) out.push('filling in forms');
    }
    if (!has(10)) out.push('screen readers');
    return out;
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

  function isAnyBusy() {
    if (state.busy) return true;
    for (const probe of state.busyProbes) {
      try { if (probe()) return true; } catch (_) {}
    }
    return false;
  }

  function idleTick() {
    if (isAnyBusy()) { state.lastActivity = Date.now(); return; }
    const idle = Date.now() - state.lastActivity;
    if (idle < IDLE_WIPE_MS - IDLE_WARN_MS || !hasSensitiveDataInMemory()) {
      $('idleBanner').classList.add('hidden');
      return;
    }
    if (idle >= IDLE_WIPE_MS) {
      $('idleBanner').classList.add('hidden');
      state.lastActivity = Date.now();
      wipeAllRam('Cleared everything after 5 minutes of inactivity.');
      return;
    }
    const secs = Math.ceil((IDLE_WIPE_MS - idle) / 1000);
    $('idleBannerText').textContent = 'Still there? Your files, passwords and unsaved edits will be cleared in ' + secs + ' s.';
    $('idleBanner').classList.remove('hidden');
  }
  state.idleTick = setInterval(idleTick, 1000);

  /* ---------- WASM RPC (Worker with direct fallback + SHA-256 verification) ---------- */

  function rejectAllPending(err) {
    const pending = Array.from(state.pending.values());
    state.pending.clear();
    for (const p of pending) p.reject(err);
  }

  function rawRpc(cmd, payload, transfer) {
    if (state.worker) {
      return new Promise((resolve, reject) => {
        const id = state.nextRpcId++;
        state.pending.set(id, { resolve, reject });
        try {
          const msg = Object.assign({ id, cmd }, payload || {});
          if (transfer && transfer.length) state.worker.postMessage(msg, transfer);
          else state.worker.postMessage(msg);
        } catch (err) {
          /* A pending entry that can never settle would block every later respawn in rpc() */
          state.pending.delete(id);
          reject(err);
        }
      });
    }
    if (state.directEngine) {
      return Promise.resolve().then(() => {
        try {
          return window.PDFVaultEngine.dispatchCommand(state.directEngine, cmd, payload || {}).result;
        } catch (err) {
          /* A WebAssembly trap can leave the instance's heap inconsistent: rebuild it */
          if (err instanceof WebAssembly.RuntimeError) state.needsRespawn = true;
          throw err;
        } finally {
          if (state.directEngine && state.directEngine.memoryBytes() > RESPAWN_AFTER_BYTES) state.needsRespawn = true;
        }
      });
    }
    return Promise.reject(new Error('Still starting up — try again in a moment.'));
  }

  async function rpc(cmd, payload, transfer) {
    if (state.readyPromise) await state.readyPromise;
    /* Restart the engine between jobs (never mid-operation) after a crash or a big memory spike:
       WebAssembly memory never shrinks, and a trapped instance must not be reused. */
    if (state.needsRespawn && state.pending.size === 0) {
      state.needsRespawn = false;
      await initEngine();
    }
    return rawRpc(cmd, payload, transfer);
  }

  async function initEngine() {
    let markReady = null;
    state.readyPromise = new Promise((resolve) => { markReady = resolve; });
    try {
      await initEngineInner();
    } catch (err) {
      /* Otherwise a failed restart leaves no engine and rpc() never tries again */
      state.needsRespawn = true;
      throw err;
    } finally {
      state.readyPromise = null;
      markReady();
    }
  }

  async function ensureVerifiedWasm() {
    if (state.cachedWasm) return state.cachedWasm;
    let rawBytes = null;
    if (typeof window.__PDFVAULT_WASM_B64__ === 'string') {
      rawBytes = decodeBase64(window.__PDFVAULT_WASM_B64__);
    } else {
      const resp = await fetch('./pdfvault.wasm', { credentials: 'omit', cache: 'no-store' });
      if (!resp.ok) throw new Error('Failed to load pdfvault.wasm (HTTP ' + resp.status + ')');
      rawBytes = new Uint8Array(await resp.arrayBuffer());
    }
    const compiled = await window.PDFVaultEngine.compileVerified(rawBytes);
    state.cachedWasm = compiled;
    return compiled;
  }

  async function initEngineInner() {
    const statusEl = $('engineStatusText');
    statusEl.className = 'status-label';
    statusEl.textContent = 'Starting…';
    statusEl.removeAttribute('data-tip');

    if (state.worker) {
      try { state.worker.terminate(); } catch (_) {}
      state.worker = null;
    }
    state.directEngine = null;
    rejectAllPending(new Error('Engine restarted — please retry.'));
    state.ready = false;

    let presets = null;
    let wasmSha256 = '';

    /* Verify SHA-256 and compile WebAssembly.Module once per tab; subsequent worker respawns
       ("Clear all", idle wipe, 768 MiB recycle) reuse the verified module with zero network I/O
       while still creating a fresh WebAssembly.Instance with zeroed linear memory. */
    const cached = await ensureVerifiedWasm();
    const isEmbedded = typeof window.__PDFVAULT_WASM_B64__ === 'string';

    try {
      let worker = null;
      if (isEmbedded && typeof window.__PDFVAULT_WORKER_SRC__ === 'string') {
        const blob = new Blob([window.__PDFVAULT_WORKER_SRC__], { type: 'application/javascript' });
        const url = URL.createObjectURL(blob);
        worker = new Worker(url);
        setTimeout(() => URL.revokeObjectURL(url), 5000);
      } else if (!isEmbedded) {
        worker = new Worker('./worker.js');
      }

      if (worker) {
        worker.onmessage = (ev) => {
          if (state.worker !== worker) return;
          const msg = ev.data || {};
          if (msg.messageError) {
            /* The worker could not deserialize a request (e.g. a WebAssembly.Module it may not receive) */
            const err = new Error('Worker could not receive the request.');
            err.name = 'DataCloneError';
            rejectAllPending(err);
            return;
          }
          if (msg.fatal || (msg.mem && msg.mem > RESPAWN_AFTER_BYTES)) state.needsRespawn = true;
          const p = state.pending.get(msg.id);
          if (!p) return;
          state.pending.delete(msg.id);
          if (msg.ok) p.resolve(msg.result);
          else p.reject(new Error(msg.error || 'Worker error'));
        };
        worker.onerror = () => {
          if (state.worker !== worker) return;
          state.needsRespawn = true;
          rejectAllPending(new Error('Worker failed to load'));
        };
        state.worker = worker;
        let initRes;
        try {
          initRes = await rawRpc('init', { wasmModule: cached.module, wasmSha256: cached.sha256 });
        } catch (cloneErr) {
          /* Some browsers disallow cloning WebAssembly.Module to blob: workers from file:// origins */
          if (cloneErr && /DataCloneError|clone/i.test(String(cloneErr.name || cloneErr.message))) {
            const copyBuf = cached.bytes.slice().buffer;
            initRes = await rawRpc('init', { wasmBytes: copyBuf }, [copyBuf]);
          } else {
            throw cloneErr;
          }
        }
        presets = initRes.presets;
        wasmSha256 = initRes.wasmSha256 || '';
      }
    } catch (err) {
      if (err && /integrity mismatch/i.test(err.message)) throw err;
      if (state.worker) {
        try { state.worker.terminate(); } catch (__) {}
        state.worker = null;
      }
      rejectAllPending(err);
    }

    if (!presets) {
      const eng = window.PDFVaultEngine.createEngine(cached.module, cached.sha256);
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
      opt.textContent = PRESET_TEXT[pr.cli] || pr.label;
      opt.title = pr.label;
      sel.appendChild(opt);
    }
    if (prevVal) sel.value = prevVal;
    syncPresetTip();

    state.wasmSha256 = wasmSha256;
    state.ready = true;
    statusEl.className = 'status-label ready';
    statusEl.textContent = 'Ready · private';
    statusEl.setAttribute('data-tip', 'Local · Verified: the WebAssembly engine\'s SHA-256 was checked before it started, and everything runs inside this browser tab');

    const shortHash = wasmSha256 ? wasmSha256.slice(0, 12) : 'ok';
    $('footerMeta').setAttribute('data-tip', 'Local execution · auto-wipes after 5 min idle · wasm ' + shortHash);
    $('integrityBox').textContent =
      'Before starting, PDFVault checked that its engine is exactly the published version.\n' +
      'Engine fingerprint (pdfvault.wasm SHA-256): ' + wasmSha256 + '\n' +
      'Nothing you open is uploaded or stored, and no cookies are used (strict Content-Security-Policy).';
    updateProtectButton();
  }

  $('btnShowIntegrity').addEventListener('click', () => {
    $('integrityBox').classList.toggle('hidden');
  });

  /* ---------- True RAM Wipe + Worker Respawn ---------- */

  function wipeSecretsAndInputs() {
    for (const it of state.queue) {
      zeroU8(it.bytes);
      it.unlockPassword = '';
      if (it.unlockKeyfile) { zeroU8(it.unlockKeyfile.bytes); it.unlockKeyfile = null; }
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
    for (const fn of state.wipeHooks) {
      try { fn(); } catch (_) {}
    }
  }

  async function wipeAllRam(reasonMsg) {
    clearClipboardTimers();
    if (state.clipHoldsSecret) {
      /* Only clear a password we copied — never clobber the user's own clipboard content */
      try { await writeClipboardText(''); } catch (_) {}
      state.clipHoldsSecret = false;
    }
    state.genPwUnsaved = false;

    wipeSecretsAndInputs();
    setPwVisibility(false);
    if (state.decPwVisible) $('btnToggleDecPw').click();

    $('inspectFileLabel').textContent = 'No file chosen';
    $('btnInspectRun').disabled = true;
    $('inspectReportWrap').classList.add('hidden');
    $('decryptFileLabel').textContent = 'No file chosen';
    $('btnDecryptRun').disabled = true;

    syncKeyfileUi('protect');
    syncKeyfileUi('inspect');
    syncKeyfileUi('decrypt');
    renderAnalysis(null);
    renderQueue();

    setStatus($('inspectStatus'), '', '');
    setStatus($('decryptStatus'), '', '');

    /* Terminate & respawn Worker so WASM linear memory is completely released */
    try {
      await initEngine();
      setStatus($('protectStatus'), 'info', reasonMsg || 'Cleared all files and passwords from this tab.',
        'Memory zeroed and the WebAssembly worker restarted.');
    } catch (err) {
      showError($('protectStatus'), err, 'Couldn\'t restart. Please reload the page.');
    }
  }

  $('btnWipeRam').addEventListener('click', () => {
    if (!isAnyBusy()) wipeAllRam();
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
    const clearBtn = $(scope === 'protect' ? 'btnProtectKfClear' :
      (scope === 'inspect' ? 'btnInspectKfClear' : 'btnDecryptKfClear'));

    infoEl.textContent = '';
    const strong = document.createElement('strong');
    strong.textContent = 'Key file';
    strong.className = 'tip-text';
    infoEl.appendChild(strong);
    if (kf) {
      infoEl.appendChild(document.createTextNode(': ' + kf.name + ' (' + formatBytes(kf.bytes.length) + ')' +
        (scope === 'protect' ? ' — you\'ll need this exact file to open it' : '')));
      clearBtn.classList.remove('hidden');
    } else {
      infoEl.appendChild(document.createTextNode(
        scope === 'protect'
          ? ' (optional): also require a file to open it, like a second key. Any file works.'
          : ' (optional): add it if the file was protected with one'
      ));
      clearBtn.classList.add('hidden');
    }
    infoEl.setAttribute('data-tip', scope === 'protect'
      ? 'Keyfile (optional 2FA): your password is mixed with the file\'s SHA-256, so the password alone won\'t open it'
      : 'Keyfile (optional): attach it if the file used 2FA');

    if (scope === 'protect') updateProtectButton();
  }

  function wireKeyfile(scope, pickBtnId, clearBtnId, inputId) {
    $(pickBtnId).addEventListener('click', () => $(inputId).click());
    $(inputId).addEventListener('change', async () => {
      const f = $(inputId).files && $(inputId).files[0];
      $(inputId).value = '';
      if (!f) return;
      if (f.size > MAX_KEYFILE_BYTES) {
        setStatus($(scope === 'protect' ? 'protectStatus' : (scope === 'inspect' ? 'inspectStatus' : 'decryptStatus')),
          'err', 'That key file is too large (max 1 MB).');
        return;
      }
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
  syncKeyfileUi('protect');
  syncKeyfileUi('inspect');
  syncKeyfileUi('decrypt');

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
      setStatus($('protectStatus'), 'info',
        'Made a key file (' + name + '), downloaded it and added it here. Keep it safe: you\'ll need both the password and this file to open your PDF.',
        'Generated a random 256-bit keyfile (' + name + ') and attached it');
    } catch (err) {
      showError($('protectStatus'), err, 'Couldn\'t make a key file.');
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
    if (state.lastAnalysis) renderAnalysis(state.lastAnalysis);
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
      $('btnCombineOnly').textContent = 'Save picture as PDF';
    } else {
      $('btnCombineOnly').textContent = 'Combine without password';
    }

    if (state.busy) {
      $('btnProtect').textContent = 'Protecting…';
    } else if (batch) {
      $('btnProtect').textContent = vault
        ? 'Protect ' + state.queue.length + ' files (.pdfvault)'
        : 'Protect ' + state.queue.length + ' PDFs';
    } else if (state.queue.length > 1) {
      $('btnProtect').textContent = vault
        ? 'Combine & save as .pdfvault (' + state.queue.length + ' files)'
        : 'Combine & protect (' + state.queue.length + ' files)';
    } else {
      $('btnProtect').textContent = vault ? 'Save as .pdfvault' : 'Protect PDF';
    }

    const vaultTech = 'Argon2id (' + Math.round(cost.memKib / 1024) + ' MiB, ' + cost.tCost + ' passes) + AES-256-GCM';
    $('actionHint').textContent = vault ? '.pdfvault file (extra protection)' : 'Standard PDF password';
    setTip($('actionHint'), vault ? vaultTech : 'PDF 2.0 AES-256 (V=5, R=6)');
    const costOpt = $('vaultCostSelect').selectedOptions[0];
    setTip($('vaultCostSelect'), costOpt ? costOpt.title : '', false);

    if (vault) {
      $('protectNote').textContent = 'Opens only in PDFVault' + (state.protectKf ? ', with the password and key file' : '');
      setTip($('protectNote'), '.pdfvault container: ' + vaultTech + (state.protectKf ? ' · keyfile 2FA' : ''));
    } else if (state.protectKf) {
      $('protectNote').textContent = 'Opens only in PDFVault, with the password and key file';
      setTip($('protectNote'), 'Keyfile active: the PDF password is derived from password + keyfile (SHA-256), so other PDF apps can\'t open it');
    } else {
      $('protectNote').textContent = 'Opens in any PDF app with the password';
      setTip($('protectNote'), 'Standard PDF 2.0 (AES-256, R=6): compatible with Preview, Acrobat, Chrome, Firefox and Edge');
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

      const bInfo = item.isImage
        ? { cls: 'badge-neutral', text: 'Picture', tip: 'Image converted to a JPEG page (EXIF stripped)' }
        : ratingBadgeInfo(item.inspect);
      const badge = document.createElement('span');
      badge.className = 'badge ' + (item.inspectErr ? 'badge-danger' : bInfo.cls);
      badge.textContent = item.inspectErr ? 'Can\'t read' : bInfo.text;
      setTip(badge, item.inspectErr ? plainError(item.inspectErr) + ' (' + item.inspectErr + ')' : bInfo.tip, false);
      sub.appendChild(badge);

      const infoSpan = document.createElement('span');
      const pc = item.inspect ? item.inspect.page_count : -1;
      const pgLabel = item.isImage
        ? (item.imgDims + ' · 1 page')
        : (pc >= 0
          ? pc + (pc === 1 ? ' page' : ' pages')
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
      setTip(pgLbl, 'Page ranges like 1-3, 5, 7-end (or 3-1 to reverse). Leave empty for all pages.');
      const pgInp = document.createElement('input');
      pgInp.type = 'text';
      pgInp.placeholder = item.isImage ? '1 page' : 'All (or e.g. 1-3, 5)';
      pgInp.disabled = !!item.isImage;
      pgInp.value = item.pages;
      pgInp.addEventListener('input', () => { item.pages = pgInp.value; });
      pgWrap.appendChild(pgLbl);
      pgWrap.appendChild(pgInp);
      row.appendChild(pgWrap);

      const ukWrap = document.createElement('div');
      ukWrap.className = 'file-field';
      const ukLbl = document.createElement('label');
      const needsUnlock = item.inspect && item.inspect.encrypted && !item.inspect.open_without_password;
      ukLbl.textContent = needsUnlock ? 'Its password' : 'Password';
      setTip(ukLbl, needsUnlock ? 'Source password: this file is encrypted, so PDFVault needs its current password (and key file, if it used one) to read it' : '');
      const ukInp = document.createElement('input');
      ukInp.type = 'password';
      ukInp.className = 'mono';
      ukInp.autocomplete = 'off';
      ukInp.spellcheck = false;
      ukInp.placeholder = needsUnlock ? 'Needed to open it' : 'Not needed';
      ukInp.disabled = !needsUnlock && !item.unlockPassword;
      ukInp.value = item.unlockPassword;
      ukInp.addEventListener('input', () => { item.unlockPassword = ukInp.value; });
      ukWrap.appendChild(ukLbl);
      ukWrap.appendChild(ukInp);
      if (needsUnlock || item.unlockKeyfile) {
        const kfRow = document.createElement('div');
        kfRow.className = 'file-kf-row';
        if (item.unlockKeyfile) {
          const kfName = document.createElement('span');
          kfName.className = 'file-kf-name';
          kfName.title = item.unlockKeyfile.name;
          kfName.textContent = 'Key: ' + item.unlockKeyfile.name;
          const kfClr = document.createElement('button');
          kfClr.type = 'button';
          kfClr.className = 'btn btn-sm btn-danger';
          kfClr.title = 'Remove unlock key file';
          kfClr.textContent = '×';
          kfClr.addEventListener('click', () => {
            if (item.unlockKeyfile) zeroU8(item.unlockKeyfile.bytes);
            item.unlockKeyfile = null;
            renderQueue();
          });
          kfRow.appendChild(kfName);
          kfRow.appendChild(kfClr);
        } else {
          const kfBtn = document.createElement('button');
          kfBtn.type = 'button';
          kfBtn.className = 'btn btn-sm';
          kfBtn.textContent = '+ Key file…';
          kfBtn.title = 'Attach this file\'s unlock key file (if it used 2FA)';
          kfBtn.addEventListener('click', () => {
            const inp = document.createElement('input');
            inp.type = 'file';
            inp.addEventListener('change', async () => {
              const f = inp.files && inp.files[0];
              if (!f) return;
              if (f.size > MAX_KEYFILE_BYTES) {
                setStatus($('protectStatus'), 'err', 'That key file is too large (max 1 MB).');
                return;
              }
              const bytes = new Uint8Array(await f.arrayBuffer());
              if (item.unlockKeyfile) zeroU8(item.unlockKeyfile.bytes);
              item.unlockKeyfile = { name: f.name, bytes };
              renderQueue();
            });
            inp.click();
          });
          kfRow.appendChild(kfBtn);
        }
        ukWrap.appendChild(kfRow);
      }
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
        state.queue[idx].unlockPassword = '';
        if (state.queue[idx].unlockKeyfile) {
          zeroU8(state.queue[idx].unlockKeyfile.bytes);
          state.queue[idx].unlockKeyfile = null;
        }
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

  async function addFilesToQueue(files, prefillUnlockPw, prefillUnlockKf) {
    setStatus($('protectStatus'), '', '');
    for (const file of files) {
      if (file.size > MAX_FILE_BYTES) {
        setStatus($('protectStatus'), 'err', '"' + file.name + '" is too large (max 256 MB).');
        continue;
      }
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
          setStatus($('protectStatus'), 'err', 'Couldn\'t read the picture "' + file.name + '".',
            'Could not decode image: ' + (err && err.message ? err.message : err));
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
        unlockKeyfile: prefillUnlockKf ? { name: prefillUnlockKf.name, bytes: prefillUnlockKf.bytes.slice() } : null,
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
          const kfForInspect = item.unlockKeyfile
            ? item.unlockKeyfile.bytes
            : (state.protectKf ? state.protectKf.bytes : null);
          item.inspect = await rpc('inspect', {
            bytes: item.bytes,
            testPassword: item.unlockPassword,
            keyfileBytes: kfForInspect
          });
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
    for (const it of state.queue) {
      zeroU8(it.bytes);
      it.unlockPassword = '';
      if (it.unlockKeyfile) { zeroU8(it.unlockKeyfile.bytes); it.unlockKeyfile = null; }
    }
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
      lbl.textContent = 'No password yet';
      setTip(lbl, '');
      bitsEl.textContent = '';
      timesEl.textContent = 'Type or generate a password to see how strong it is.';
      setTip(timesEl, '');
      warnEl.classList.add('hidden');
      warnEl.textContent = '';
      setTip(warnEl, '');
      return;
    }

    prog.value = Math.max(0, Math.min(256, a.effective_bits));
    let cls = 'meter-progress';
    if (a.effective_bits >= 100) cls += ' c-ok';
    else if (a.effective_bits >= 60) cls += ' c-warn';
    prog.className = cls;

    lbl.textContent = strengthLabel(a.effective_bits);
    setTip(lbl, '~' + a.effective_bits + ' bits of entropy · ' + a.byte_len + ' bytes');
    const chars = Array.from($('pwInput').value).length || a.byte_len;
    bitsEl.textContent = chars + (chars === 1 ? ' character' : ' characters');

    const cost = getVaultCost();
    const vaultGps = vaultGuessesPerSec(cost.memKib, cost.tCost);
    const vault = $('optVaultMode').checked;
    timesEl.textContent = 'Time to guess it: ' +
      plainCrackTime(a.effective_bits, vault ? vaultGps : PDF_R6_GUESSES_PER_SEC) +
      (vault ? ' (as a .pdfvault file)' : '');
    setTip(timesEl, 'PDF R=6: ' + formatCrackTime(a.effective_bits, PDF_R6_GUESSES_PER_SEC) +
      '  ·  Vault (' + Math.round(cost.memKib / 1024) + ' MiB, ' + cost.tCost + ' passes): ' +
      formatCrackTime(a.effective_bits, vaultGps) +
      '. Assumes an 8-GPU cracking rig (~1,000,000 guesses/s against PDF R=6).');

    if (a.warnings) {
      warnEl.textContent = plainWarnings(a.warnings);
      setTip(warnEl, a.warnings);
      warnEl.classList.remove('hidden');
    } else {
      warnEl.textContent = '';
      setTip(warnEl, '');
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
        ? 'New password shown above. Save it in your password manager before you protect the file.'
        : 'New password made (it\'s hidden). Copy it into your password manager — you\'ll need it to open the file.');
    } catch (err) {
      showError($('protectStatus'), err, 'Couldn\'t generate a password.');
    }
  });

  $('presetSelect').addEventListener('change', syncPresetTip);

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
    const btn = $('btnCopyPw');
    if (btn) btn.textContent = 'Copy';
  }

  $('btnCopyPw').addEventListener('click', async () => {
    const pw = $('pwInput').value;
    if (!pw) {
      setStatus($('protectStatus'), 'err', 'No password to copy.');
      return;
    }
    const ok = await writeClipboardText(pw);
    if (!ok) {
      setStatus($('protectStatus'), 'err', 'Couldn\'t copy. Press Show and copy it yourself.');
      return;
    }
    state.genPwUnsaved = false;
    state.clipHoldsSecret = true;

    clearClipboardTimers();
    const btn = $('btnCopyPw');
    let secs = 30;
    btn.textContent = 'Copied · clears in ' + secs + 's';
    state.clipCountdown = setInterval(() => {
      secs--;
      if (secs > 0) btn.textContent = 'Copied · clears in ' + secs + 's';
    }, 1000);
    state.clipTimer = setTimeout(async () => {
      clearClipboardTimers();
      btn.textContent = 'Copy';
      try { await writeClipboardText(''); } catch (_) {}
      state.clipHoldsSecret = false;
    }, 30000);
  });

  /* ---------- Protect & Combine Execution ---------- */

  $('optVaultMode').addEventListener('change', syncOutputNameExtension);

  /* Full-quality printing includes printing (the engine sets both flags), so the boxes must agree */
  function syncPrintPerms(changed) {
    const low = $('permPrintLow');
    const high = $('permPrintHigh');
    if (changed === high && high.checked) low.checked = true;
    if (!low.checked) high.checked = false;
    high.disabled = !low.checked;
  }
  $('permPrintLow').addEventListener('change', (e) => syncPrintPerms(e.target));
  $('permPrintHigh').addEventListener('change', (e) => syncPrintPerms(e.target));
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
    for (const it of state.queue) {
      it.unlockPassword = '';
      if (it.unlockKeyfile) { zeroU8(it.unlockKeyfile.bytes); it.unlockKeyfile = null; }
    }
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
      setStatus($('protectStatus'), 'err', 'Type a password (or add a key file).');
      return;
    }
    if (pw !== confirmPw) {
      setStatus($('protectStatus'), 'err', 'The two passwords don\'t match.');
      return;
    }
    if (state.genPwUnsaved && pw) {
      /* Generated + hidden + never copied: protecting now would lock the file forever */
      setStatus($('protectStatus'), 'err',
        'Copy (or Show) the generated password first and save it somewhere safe — without it this file can never be opened again.');
      $('btnCopyPw').focus();
      return;
    }

    for (const it of state.queue) {
      if (it.inspect && it.inspect.encrypted && !it.inspect.open_without_password &&
          !it.unlockPassword && !it.unlockKeyfile && !hasKf) {
        setStatus($('protectStatus'), 'err', '"' + it.name + '" has a password. Type it next to the file in the list.');
        return;
      }
    }

    state.busy = true;
    updateProtectButton();
    try {
      if (pw && !hasKf) {
        const analysis = await rpc('analyze', { password: pw });
        renderAnalysis(analysis);
        if (aiGate && analysis.effective_bits < 100) {
          setStatus($('protectStatus'), 'err',
            'This password isn\'t strong enough (it\'s rated ' + strengthLabel(analysis.effective_bits) + '). Press Generate for a strong one, ' +
            'make it longer, or add a key file. To use it anyway, untick "Require a strong password".',
            'Password is ~' + analysis.effective_bits + ' bits (below the 100-bit minimum)');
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
            'The password to change the limits is too weak, and it can also open the file with no limits. ' +
            'Leave it blank (a random one is used) or make it as strong as the main password.',
            'Owner password is only ~' + oa.effective_bits + ' bits, and it also opens the PDF with full access');
          return;
        }
      }

      const opts = {
        userPassword: pw,
        ownerPassword: ownerPw || '',
        keyfileBytes: hasKf ? state.protectKf.bytes : null,
        unlockKeyfileBytes: hasKf ? state.protectKf.bytes : null,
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
      setStatus($('protectStatus'), 'info', vaultMode
        ? 'Protecting… .pdfvault files take a few seconds on purpose — that\'s what makes them hard to crack.'
        : 'Protecting…',
        vaultMode
          ? 'Deriving Argon2id (' + Math.round(cost.memKib / 1024) + ' MiB, ' + cost.tCost + ' passes) + AES-256-GCM…'
          : 'Encrypting with PDF 2.0 AES-256 (R=6)…');

      if (batch) {
        let totalPages = 0;
        let sanitized = 0;
        const outputs = [];
        const usedNames = new Set();
        try {
          for (let i = 0; i < state.queue.length; i++) {
            const it = state.queue[i];
            setStatus($('protectStatus'), 'info', 'Protecting ' + (i + 1) + ' of ' + state.queue.length + ': ' + it.name + '…');
            const res = await rpc('combine', {
              inputs: [{
                bytes: it.bytes,
                name: it.name,
                pages: it.pages,
                unlockPassword: it.unlockPassword,
                unlockKeyfileBytes: it.unlockKeyfile ? it.unlockKeyfile.bytes : null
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
          setStatus($('protectStatus'), 'ok',
            'Done! Saved ' + savedAs + ' — ' + outputs.length + ' file' + (outputs.length === 1 ? '' : 's') + ', ' +
            totalPages + ' page' + (totalPages === 1 ? '' : 's') + '.' +
            (hasKf ? ' Opening ' + (outputs.length === 1 ? 'it' : 'them') + ' needs the key file too.' : ''),
            outputs.length + ' file(s) · ' + totalPages + ' pages' +
            (sanitized > 0 ? ' · ' + sanitized + ' metadata/active entries stripped' : '') +
            (vaultMode ? ' · Argon2id ' + Math.round(cost.memKib / 1024) + ' MiB + AES-256-GCM' : ' · AES-256 R=6') +
            (hasKf ? ' · 2FA keyfile' : ''));
        } finally {
          for (const o of outputs) zeroU8(o.bytes);
        }
      } else {
        const res = await rpc('combine', {
          inputs: state.queue.map((it) => ({
            bytes: it.bytes,
            name: it.name,
            pages: it.pages,
            unlockPassword: it.unlockPassword,
            unlockKeyfileBytes: it.unlockKeyfile ? it.unlockKeyfile.bytes : null
          })),
          opts
        });
        let outName = sanitizeDownloadName(($('outputName').value || '').trim(), vaultMode ? 'combined_protected.pdfvault' : 'combined_protected.pdf');
        if (!outName) outName = vaultMode ? 'combined_protected.pdfvault' : 'combined_protected.pdf';
        if (vaultMode && !outName.toLowerCase().endsWith('.pdfvault')) outName += '.pdfvault';
        if (!vaultMode && !outName.toLowerCase().endsWith('.pdf')) outName += '.pdf';

        const outBytes = new Uint8Array(res.bytes);
        triggerDownload(outBytes, outName);
        zeroU8(outBytes);
        const parts = [
          res.info.total_pages + ' pages',
          formatBytes(res.info.out_len)
        ];
        if (res.info.deduped_streams > 0) parts.push(res.info.deduped_streams + ' deduped');
        if (res.info.sanitized_items > 0) parts.push(res.info.sanitized_items + ' stripped');
        parts.push(vaultMode ? ('Argon2id ' + res.info.vault_mem_mib + ' MiB + GCM') : 'AES-256 R=6');
        if (res.info.used_keyfile) parts.push('keyfile 2FA');

        const pages = res.info.total_pages;
        setStatus($('protectStatus'), 'ok',
          'Done! Saved ' + outName + ' — ' + pages + ' page' + (pages === 1 ? '' : 's') + ', ' + formatBytes(res.info.out_len) + '.' +
          (res.info.used_keyfile ? ' Opening it needs the key file too.' : ''),
          parts.join(' · '));
      }

      if ($('optAutoClear').checked) {
        wipeProtectSecrets();
      }
    } catch (err) {
      showError($('protectStatus'), err, 'Couldn\'t protect the file.');
    } finally {
      state.busy = false;
      updateProtectButton();
    }
  }

  $('protectForm').addEventListener('submit', runProtect);

  $('btnCombineOnly').addEventListener('click', async () => {
    if (!state.ready || state.busy || state.queue.length === 0) return;

    for (const it of state.queue) {
      if (it.inspect && it.inspect.encrypted && !it.inspect.open_without_password &&
          !it.unlockPassword && !it.unlockKeyfile && !state.protectKf) {
        setStatus($('protectStatus'), 'err', '"' + it.name + '" has a password. Type it next to the file in the list.');
        return;
      }
    }

    const opts = {
      userPassword: '',
      ownerPassword: '',
      keyfileBytes: null,
      unlockKeyfileBytes: state.protectKf ? state.protectKf.bytes : null,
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
    setStatus($('protectStatus'), 'info', 'Combining…');
    try {
      const res = await rpc('combine', {
        inputs: state.queue.map((it) => ({
          bytes: it.bytes,
          name: it.name,
          pages: it.pages,
          unlockPassword: it.unlockPassword,
          unlockKeyfileBytes: it.unlockKeyfile ? it.unlockKeyfile.bytes : null
        })),
        opts
      });
      let outName = state.queue.length === 1
        ? sanitizeDownloadName(stripExt(state.queue[0].name), 'document') + '.pdf'
        : 'combined.pdf';
      const outBytes = new Uint8Array(res.bytes);
      triggerDownload(outBytes, outName);
      zeroU8(outBytes);
      const parts = [res.info.total_pages + ' pages', formatBytes(res.info.out_len)];
      if (res.info.deduped_streams > 0) parts.push(res.info.deduped_streams + ' deduped');
      if (res.info.sanitized_items > 0) parts.push(res.info.sanitized_items + ' stripped');
      parts.push('unencrypted');
      const pages = res.info.total_pages;
      setStatus($('protectStatus'), 'ok',
        'Done! Saved ' + outName + ' — ' + pages + ' page' + (pages === 1 ? '' : 's') + ', ' + formatBytes(res.info.out_len) + '. It has no password.',
        parts.join(' · '));
    } catch (err) {
      showError($('protectStatus'), err, 'Couldn\'t combine the files.');
    } finally {
      state.busy = false;
      updateProtectButton();
    }
  });

  /* ---------- Inspect Tab ---------- */

  async function runInspect(ev) {
    if (ev) ev.preventDefault();
    if (!state.ready || !state.inspectFile || state.busy) return;
    state.busy = true;
    $('btnInspectRun').disabled = true;
    setStatus($('inspectStatus'), 'info', 'Checking…');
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

      /* Plain value on screen; the technical value is on hover */
      const addRow = (k, v, badgeCls, tip) => {
        const dt = document.createElement('dt');
        dt.textContent = k;
        const dd = document.createElement('dd');
        const span = document.createElement('span');
        span.textContent = v;
        if (badgeCls) span.className = 'badge ' + badgeCls;
        if (tip && tip !== v) setTip(span, tip, !badgeCls);
        dd.appendChild(span);
        dl.appendChild(dt);
        dl.appendChild(dd);
      };

      const prot = plainProtection(rep);
      addRow('File', state.inspectFile.name + ' (' + formatBytes(state.inspectFile.size) + ')');
      addRow('Protection', prot.text, prot.cls,
        'Cipher: ' + (rep.algorithm || 'None') + ' · Status: ' + (rep.rating || 'UNKNOWN'));
      addRow('What this means', prot.note);
      addRow('File type', rep.is_vault ? '.pdfvault file' : 'PDF',
        null, rep.is_vault ? 'PDFVault v1 (.pdfvault)' : 'PDF ' + (rep.pdf_version || '?'));
      if (!rep.is_vault) {
        addRow('Pages', rep.page_count >= 0 ? String(rep.page_count) : 'Hidden until you type the password above');
        if (rep.encrypted) {
          addRow('Title & author', rep.encrypt_metadata ? 'Hidden without the password' : 'Readable without the password',
            null, 'Metadata: ' + (rep.encrypt_metadata ? 'Encrypted' : 'Plaintext'));
        }
        if (rep.encrypted && typeof rep.p_value === 'number') {
          const blocked = blockedActions(rep.p_value);
          addRow('Limits', blocked.length ? 'Not allowed: ' + blocked.join(', ') : 'None — everything is allowed',
            null, 'Permissions: ' + (rep.permissions || '') + ' (P = ' + rep.p_value + ')');
        }
      } else {
        const factor = Math.round(((rep.mem_kib || 65536) * (rep.t_cost || 4)) / (65536 * 4) * 10) / 10;
        addRow('Strength setting', factor <= 1 ? 'Standard' : factor + '× harder to crack than standard', null,
          'KDF: ' + Math.round(rep.mem_kib / 1024) + ' MiB RAM · ' + rep.t_cost + ' passes · ' + rep.lanes +
          ' lane · payload ' + formatBytes(rep.payload_len || 0));
      }
      if (rep.password_status) {
        const ok = rep.password_status.startsWith('VALID');
        const txt = !ok ? 'Wrong password'
          : (/owner/i.test(rep.password_status) ? 'Correct — it\'s the owner password (opens it with no limits)' : 'Correct');
        addRow('Password test', txt, ok ? 'badge-ok' : 'badge-danger', 'Password: ' + rep.password_status);
      }

      $('btnSendToProtect').textContent = (rep.encrypted || rep.is_vault) ? 'Protect it again →' : 'Add a password →';
      $('inspectReportWrap').classList.remove('hidden');
    } catch (err) {
      showError($('inspectStatus'), err, 'Couldn\'t check this file.');
    } finally {
      state.busy = false;
      $('btnInspectRun').disabled = !state.inspectFile;
    }
  }

  bindDropzone($('dropInspect'), $('fileInputInspect'), async (files) => {
    const file = files[0];
    if (!file) return;
    if (file.size > MAX_FILE_BYTES) {
      setStatus($('inspectStatus'), 'err', 'That file is too large (max 256 MB).');
      return;
    }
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
    const kf = state.inspectKf ? { name: state.inspectKf.name, bytes: state.inspectKf.bytes } : null;
    $('inspectPw').value = '';
    switchTab('protect');
    await addFilesToQueue([f], pw, kf);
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
    if (file.size > MAX_FILE_BYTES) {
      setStatus($('decryptStatus'), 'err', 'That file is too large (max 256 MB).');
      return;
    }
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
    state.busy = true;
    $('btnDecryptRun').disabled = true;
    setStatus($('decryptStatus'), 'info', 'Unlocking…');
    try {
      const res = await rpc('decrypt', {
        bytes: state.decryptFile.bytes,
        password: pw,
        keyfileBytes: kf ? kf.bytes : null
      });
      const outName = sanitizeDownloadName(stripExt(state.decryptFile.name), 'document') + '_unlocked.pdf';
      const outBytes = new Uint8Array(res.bytes);
      triggerDownload(outBytes, outName);
      zeroU8(outBytes);
      setStatus($('decryptStatus'), 'ok',
        'Done! Saved ' + outName + ' — a copy with no password.' +
        (res.info.role === 'owner' ? ' (You used the owner password.)' : ''),
        'Decrypted · ' + formatBytes(res.info.out_len) + ' · ' + res.info.role);
      $('decryptPw').value = '';
      if (state.decPwVisible) $('btnToggleDecPw').click();
    } catch (err) {
      showError($('decryptStatus'), err, 'Wrong password or key file, or the file is damaged.');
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
    wipeSecretsAndInputs();
  });

  /* Restored from the back/forward cache after pagehide zeroed everything: start clean */
  window.addEventListener('pageshow', (ev) => {
    if (ev.persisted) location.reload();
  });

  window.PDFVaultApp = Object.freeze({
    rpc,
    isReady: () => state.ready,
    bindDropzone,
    setStatus,
    setTip,
    showError,
    triggerDownload,
    registerSensitiveProbe: (fn) => { if (typeof fn === 'function') state.sensitiveProbes.push(fn); },
    registerBusyProbe: (fn) => { if (typeof fn === 'function') state.busyProbes.push(fn); },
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
    statusEl.textContent = 'Couldn\'t start';
    const raw = 'WASM initialization failed: ' + ((err && err.message) || err);
    statusEl.setAttribute('data-tip', raw);
    setStatus($('protectStatus'), 'err', 'PDFVault couldn\'t start. ' + plainError((err && err.message) || String(err)), raw);
  });
})();
