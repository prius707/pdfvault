/* PDFVault Visual Sign & Edit Studio — 100% Client-Side, Strict CSP */
(function () {
  'use strict';

  const $ = (id) => document.getElementById(id);
  const App = window.PDFVaultApp;
  if (!App) return;

  const COLOR_MAP = {
    '0x111827': 0x111827,
    '0x1d4ed8': 0x1d4ed8,
    '0xdc2626': 0xdc2626,
    '0x15803d': 0x15803d,
    '0xffffff': 0xffffff
  };

  function rgbHex(rgb) {
    return '#' + ((rgb >>> 0) & 0xffffff).toString(16).padStart(6, '0');
  }

  function todayFormats() {
    const d = new Date();
    const mm = String(d.getMonth() + 1).padStart(2, '0');
    const dd = String(d.getDate()).padStart(2, '0');
    const yyyy = String(d.getFullYear());
    const months = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
    return [
      mm + '/' + dd + '/' + yyyy,
      yyyy + '-' + mm + '-' + dd,
      months[d.getMonth()] + ' ' + d.getDate() + ', ' + yyyy,
      dd + '/' + mm + '/' + yyyy
    ];
  }

  /* RFC 1950 zlib deflate using browser-native CompressionStream (zero external libs) */
  async function deflateZlib(u8) {
    if (typeof CompressionStream === 'function') {
      try {
        const cs = new CompressionStream('deflate');
        const writer = cs.writable.getWriter();
        writer.write(u8);
        writer.close();
        const out = await new Response(cs.readable).arrayBuffer();
        return { data: new Uint8Array(out), compressed: true };
      } catch (_) {}
    }
    return { data: u8, compressed: false };
  }

  /* Extract tightly cropped transparent RGB + Alpha streams from an HTMLCanvasElement */
  async function canvasToPdfImage(canvas, removeWhiteBg) {
    const cw = canvas.width;
    const ch = canvas.height;
    const ctx = canvas.getContext('2d', { willReadFrequently: true });
    const img = ctx.getImageData(0, 0, cw, ch);
    const d = img.data;

    if (removeWhiteBg) {
      for (let i = 0; i < d.length; i += 4) {
        const r = d[i], g = d[i + 1], b = d[i + 2], a = d[i + 3];
        if (a === 0) continue;
        const lum = 0.299 * r + 0.587 * g + 0.114 * b;
        if (lum >= 242) {
          d[i + 3] = 0;
        } else if (lum > 195) {
          const factor = (242 - lum) / (242 - 195);
          d[i + 3] = Math.round(a * factor);
        }
      }
      ctx.putImageData(img, 0, 0);
    }

    let minX = cw, minY = ch, maxX = -1, maxY = -1;
    for (let y = 0; y < ch; y++) {
      for (let x = 0; x < cw; x++) {
        if (d[(y * cw + x) * 4 + 3] > 10) {
          if (x < minX) minX = x;
          if (x > maxX) maxX = x;
          if (y < minY) minY = y;
          if (y > maxY) maxY = y;
        }
      }
    }
    if (maxX < minX || maxY < minY) return null;

    const pad = 4;
    minX = Math.max(0, minX - pad);
    minY = Math.max(0, minY - pad);
    maxX = Math.min(cw - 1, maxX + pad);
    maxY = Math.min(ch - 1, maxY + pad);

    const w = maxX - minX + 1;
    const h = maxY - minY + 1;
    const crop = document.createElement('canvas');
    crop.width = w;
    crop.height = h;
    crop.getContext('2d').drawImage(canvas, minX, minY, w, h, 0, 0, w, h);

    const packed = await canvasToRgbAlpha(crop);
    return Object.assign(packed, {
      previewCanvas: crop,
      thumbUrl: crop.toDataURL('image/png')
    });
  }

  /* Smooth quadratic-midpoint Bezier path helper (matches C emit_ink_stroke 1:1) */
  function strokeSmoothInk(ctx, pts, x, y, w, h) {
    if (!pts || pts.length < 2) return;
    let start = 0;
    const pairs = pts.length / 2;
    for (let k = 0; k <= pairs; k++) {
      const isSep = (k === pairs) || Number.isNaN(pts[k * 2]) || Number.isNaN(pts[k * 2 + 1]);
      if (!isSep) continue;
      const count = k - start;
      if (count > 0) {
        const x0 = x + pts[start * 2] * w;
        const y0 = y + pts[start * 2 + 1] * h;
        ctx.beginPath();
        if (count === 1) {
          ctx.moveTo(x0, y0);
          ctx.lineTo(x0 + 0.15, y0);
        } else if (count === 2) {
          ctx.moveTo(x0, y0);
          ctx.lineTo(x + pts[(start + 1) * 2] * w, y + pts[(start + 1) * 2 + 1] * h);
        } else {
          ctx.moveTo(x0, y0);
          for (let i = 1; i + 1 < count; i++) {
            const px = x + pts[(start + i) * 2] * w;
            const py = y + pts[(start + i) * 2 + 1] * h;
            const nx = x + pts[(start + i + 1) * 2] * w;
            const ny = y + pts[(start + i + 1) * 2 + 1] * h;
            ctx.quadraticCurveTo(px, py, 0.5 * (px + nx), 0.5 * (py + ny));
          }
          ctx.lineTo(x + pts[(k - 1) * 2] * w, y + pts[(k - 1) * 2 + 1] * h);
        }
        ctx.stroke();
      }
      start = k + 1;
    }
  }

  function cssFontForId(fontId, sizePx) {
    switch (fontId | 0) {
      case 1: return '700 ' + sizePx + 'px Helvetica, Arial, -apple-system, sans-serif';
      case 2: return sizePx + 'px "Times New Roman", Times, Georgia, serif';
      case 3: return 'italic 700 ' + sizePx + 'px "Times New Roman", Times, Georgia, serif';
      case 4: return sizePx + 'px "Courier New", Courier, monospace';
      case 5: return 'italic ' + sizePx + 'px Helvetica, Arial, -apple-system, sans-serif';
      default: return sizePx + 'px Helvetica, Arial, -apple-system, sans-serif';
    }
  }

  /* ---------- Editor State ---------- */

  const st = {
    pdfjs: null,
    pdfjsTried: false,
    rawFileBytes: null,     /* original uploaded bytes (may be encrypted/.pdfvault) */
    workingPdfBytes: null,  /* unlocked PDF bytes ready for rendering & stamping */
    fileName: '',
    /* Protection of the opened file, re-applied on Save so a signed copy never silently
       loses its password: { password, isVault, pValue, memKib, tCost } or null */
    source: null,
    keyfileBytes: null,     /* optional 2FA keyfile used to open / re-protect the current file */
    keyfileName: '',
    pendingReport: null,    /* inspect report of an encrypted file awaiting its password */
    pdfDoc: null,           /* PDF.js document proxy (null if offline fallback) */
    pageBoxes: [],          /* [{w, h, rot}, ...] from WASM */
    pageIndex: 0,
    renderScale: 2.0,
    annotations: [],
    undoStack: [],
    undoBurstKey: '',
    undoBurstAt: 0,
    nextAnnId: 1,
    selectedId: null,
    savedSigs: [],          /* session-only in-memory reusable signatures */
    drag: null,             /* {mode:'move'|'resize', id, startX, startY, origX, origY, origW, origH, origFs} */
    busy: false,

    /* Signature drawer state */
    sigMode: 'draw',
    sigDrawColor: 0x1d4ed8,
    sigTypeColor: 0x1d4ed8,
    sigStrokes: [],         /* array of stroke arrays [[x,y], ...] in sigPad canvas coords */
    sigDrawing: false,
    uploadedBitmap: null
  };

  /* ---------- Lazy Self-Hosted PDF.js Loader ---------- */

  async function ensurePdfJs() {
    if (st.pdfjs) return st.pdfjs;
    if (st.pdfjsTried) return null;
    st.pdfjsTried = true;
    /* In single-file offline PDFVault.html (connect-src 'none'), skip vendor import cleanly */
    if (typeof window.__PDFVAULT_WASM_B64__ === 'string') return null;
    try {
      /* pdf.js 6.x calls Math.sumPrecise (ES2025); older Safari/Chrome lack it. pdf.js only sums
         integer byte sizes with it, so a plain sum is exact. The worker gets the same polyfill
         through ./vendor/pdf.worker.shim.mjs. */
      if (typeof Math.sumPrecise !== 'function') {
        Math.sumPrecise = function (items) { let s = 0; for (const v of items) s += v; return s; };
      }
      const mod = await import('./vendor/pdf.min.mjs');
      if (mod && mod.GlobalWorkerOptions) {
        mod.GlobalWorkerOptions.workerSrc = './vendor/pdf.worker.shim.mjs';
      }
      st.pdfjs = mod;
      return mod;
    } catch (_) {
      return null;
    }
  }

  /* ---------- Undo & Annotation Helpers ---------- */

  function cloneAnn(a) {
    return Object.assign({}, a);
  }

  function pushUndo() {
    st.undoBurstKey = '';
    st.undoBurstAt = 0;
    st.undoStack.push(st.annotations.map(cloneAnn));
    if (st.undoStack.length > 40) st.undoStack.shift();
    $('btnSignUndo').disabled = st.undoStack.length === 0;
  }

  /* Push one undo snapshot per burst (typing, font-size spinning, arrow-key nudging) */
  function pushUndoBurst(key) {
    const now = Date.now();
    if (st.undoBurstKey !== key || now - st.undoBurstAt > 800) {
      st.undoStack.push(st.annotations.map(cloneAnn));
      if (st.undoStack.length > 40) st.undoStack.shift();
      $('btnSignUndo').disabled = st.undoStack.length === 0;
    }
    st.undoBurstKey = key;
    st.undoBurstAt = now;
  }

  function currentPageBox() {
    return st.pageBoxes[st.pageIndex] || { w: 612, h: 792, rot: 0 };
  }

  function getSelected() {
    if (st.selectedId == null) return null;
    return st.annotations.find((a) => a.id === st.selectedId && a.pageIndex === st.pageIndex) || null;
  }

  function measureTextAnn(ann) {
    const c = document.createElement('canvas');
    const ctx = c.getContext('2d');
    const fs = Math.max(6, Math.min(96, Number(ann.fontSize) || 13));
    ctx.font = cssFontForId(ann.fontId, fs);
    const lines = String(ann.text || ' ').split('\n');
    let maxW = 36;
    for (const ln of lines) {
      const m = ctx.measureText(ln || ' ');
      if (m.width > maxW) maxW = m.width;
    }
    const lh = fs * 1.25;
    ann.w = Math.max(40, Math.ceil(maxW + 10));
    ann.h = Math.max(fs * 1.2, Math.ceil(lines.length * lh + 4));
  }

  function updateCounters() {
    const pageCount = st.pageBoxes.length || 1;
    $('signPageLabel').textContent = 'Page ' + (st.pageIndex + 1) + ' of ' + pageCount;
    $('btnPagePrev').disabled = st.pageIndex <= 0;
    $('btnPageNext').disabled = st.pageIndex >= pageCount - 1;
    const totalEdits = st.annotations.length;
    const pageEdits = st.annotations.filter((a) => a.pageIndex === st.pageIndex).length;
    $('signEditCount').textContent = totalEdits + (totalEdits === 1 ? ' edit' : ' edits') +
      (pageCount > 1 ? ' (' + pageEdits + ' on page)' : '');
    $('btnSignClearPage').disabled = pageEdits === 0;
    $('btnSignUndo').disabled = st.undoStack.length === 0;
  }

  /* ---------- Load & Render PDF Page ---------- */

  async function loadUnlockedPdf(pdfBytes, fileName) {
    const boxes = await App.rpc('pageBoxes', { bytes: pdfBytes, unlockPassword: '' });
    if (!boxes || !boxes.length) throw new Error('No pages found in PDF.');

    if (st.pdfDoc) {
      try { await st.pdfDoc.destroy(); } catch (_) {}
      st.pdfDoc = null;
    }

    if (st.workingPdfBytes && st.workingPdfBytes !== pdfBytes && st.workingPdfBytes !== st.rawFileBytes) {
      App.zeroU8(st.workingPdfBytes);
    }
    for (const a of st.annotations) zeroAnnBuffers(a);
    for (const snap of st.undoStack) {
      for (const a of snap) zeroAnnBuffers(a);
    }
    st.workingPdfBytes = pdfBytes;
    st.fileName = fileName;
    st.pageBoxes = boxes;
    st.pageIndex = 0;
    st.annotations = [];
    st.undoStack = [];
    st.selectedId = null;

    const pdfjs = await ensurePdfJs();
    if (pdfjs) {
      const task = pdfjs.getDocument({
        data: pdfBytes.slice(),
        isEvalSupported: false,
        disableFontFace: true,
        useSystemFonts: true,
        standardFontDataUrl: './vendor/standard_fonts/'
      });
      st.pdfDoc = await task.promise;
    }

    $('signUnlockBar').classList.add('hidden');
    $('signUnlockPw').value = '';
    $('dropSign').classList.add('hidden');
    $('signWorkspace').classList.remove('hidden');
    $('signFileSub').textContent = fileName + ' (' + boxes.length + ' page' + (boxes.length === 1 ? '' : 's') + ', ' + App.formatBytes(pdfBytes.length) + ')';
    App.setStatus($('signStatus'), '', '');
    syncSaveLabel();
    syncRedactAvailability();
    syncPropsPanel();
    await renderCurrentPage();
  }

  function syncSaveLabel() {
    const btn = $('btnSignSave');
    if (st.source) {
      btn.textContent = st.source.isVault ? 'Save (.pdfvault, same password)' : 'Save (keeps its password)';
      App.setTip(btn, st.source.isVault
        ? 'Re-wraps the signed copy in its Argon2id vault with the same password'
        : 'Re-encrypts the signed copy with AES-256 (R=6), the same password and the same permissions', false);
    } else {
      btn.textContent = 'Save PDF';
      App.setTip(btn, '', false);
    }
  }

  /* Secure redaction needs a real page render (pdf.js), unavailable in the offline single file */
  function syncRedactAvailability() {
    const b = $('btnToolRedact');
    b.disabled = !st.pdfDoc;
    if (st.pdfDoc) {
      b.removeAttribute('title');
      App.setTip(b, 'Redact: permanently removes everything under the box (the page is converted to an image)', false);
    } else {
      /* Disabled buttons get no hover events, so use the browser's own tooltip here */
      App.setTip(b, '', false);
      b.title = 'Black out only works on the website (pdf.prius.observer), not in the offline file.';
    }
  }

  function syncSignKeyfileUi() {
    const info = $('signKfInfo');
    const clearBtn = $('btnSignKfClear');
    if (!info || !clearBtn) return;
    info.textContent = '';
    if (st.keyfileBytes) {
      const strong = document.createElement('strong');
      strong.textContent = 'Key file';
      info.appendChild(strong);
      info.appendChild(document.createTextNode(': ' + (st.keyfileName || 'keyfile') +
        ' (' + App.formatBytes(st.keyfileBytes.length) + ')'));
      clearBtn.classList.remove('hidden');
    } else {
      const strong = document.createElement('strong');
      strong.textContent = 'Key file';
      info.appendChild(strong);
      info.appendChild(document.createTextNode(' (optional): add it if the file was protected with one'));
      clearBtn.classList.add('hidden');
    }
  }

  async function openSignFile(file) {
    if (!file) return;
    if (!App.isReady()) {
      App.setStatus($('signStatus'), 'err', 'Still starting up — try again in a moment.');
      return;
    }
    if (file.size > 256 * 1024 * 1024) {
      App.setStatus($('signStatus'), 'err', 'That file is too large (max 256 MB).');
      return;
    }
    App.setStatus($('signStatus'), 'info', 'Opening ' + file.name + '…');
    if (st.rawFileBytes && st.rawFileBytes !== st.workingPdfBytes) {
      App.zeroU8(st.rawFileBytes);
    }
    st.rawFileBytes = null;
    if (st.source && st.source.keyfileBytes) App.zeroU8(st.source.keyfileBytes);
    st.source = null;
    if (st.keyfileBytes) App.zeroU8(st.keyfileBytes);
    st.keyfileBytes = null;
    st.keyfileName = '';
    syncSignKeyfileUi();
    st.pendingReport = null;
    try {
      if (App.isImageFile && App.isImageFile(file)) {
        const conv = await App.imageFileToPdfBytes(file);
        st.rawFileBytes = conv.bytes;
        st.fileName = App.stripExt(file.name) + '.pdf';
        await loadUnlockedPdf(conv.bytes, st.fileName);
        return;
      }
      const bytes = new Uint8Array(await file.arrayBuffer());
      st.rawFileBytes = bytes;
      st.fileName = file.name;
      const rep = await App.rpc('inspect', { bytes, testPassword: '' });
      if ((rep.encrypted || rep.is_vault) && !rep.open_without_password) {
        st.pendingReport = rep;
        $('signWorkspace').classList.add('hidden');
        $('signUnlockBar').classList.remove('hidden');
        $('signUnlockPw').value = '';
        $('signUnlockPw').focus();
        App.setStatus($('signStatus'), 'info', '"' + file.name + '" has a password. Type it above to open it.', 'Encrypted: ' + rep.algorithm);
        return;
      }
      if (rep.encrypted && rep.open_without_password) {
        /* Permissions-only PDF (empty user password): unlock transparently so pdf.js and stamping work cleanly */
        const dec = await App.rpc('decrypt', { bytes, password: '', keyfileBytes: null });
        await loadUnlockedPdf(new Uint8Array(dec.bytes), App.stripExt(file.name) + '.pdf');
        if (st.rawFileBytes && st.rawFileBytes !== st.workingPdfBytes) {
          App.zeroU8(st.rawFileBytes);
          st.rawFileBytes = null;
        }
        App.setStatus($('signStatus'), 'info', 'Opened (this file only had print/copy limits, no open password).', 'Decrypted empty-user-password PDF');
        return;
      }
      await loadUnlockedPdf(bytes, file.name);
    } catch (err) {
      App.showError($('signStatus'), err, 'Couldn\'t open this file.');
    }
  }

  async function unlockAndLoadSignFile() {
    if (!st.rawFileBytes || st.busy) return;
    const pw = $('signUnlockPw').value;
    if (!pw && !st.keyfileBytes) {
      App.setStatus($('signStatus'), 'err', 'Type the file\'s password first.');
      return;
    }
    st.busy = true;
    $('btnSignUnlock').disabled = true;
    App.setStatus($('signStatus'), 'info', 'Opening…');
    try {
      const res = await App.rpc('decrypt', {
        bytes: st.rawFileBytes,
        password: pw,
        keyfileBytes: st.keyfileBytes
      });
      const rep = st.pendingReport || {};
      /* Record the protection before the workspace appears, so Save can never run without it */
      st.source = {
        password: pw,
        keyfileBytes: st.keyfileBytes ? st.keyfileBytes.slice() : null,
        isVault: !!rep.is_vault,
        pValue: typeof rep.p_value === 'number' && rep.p_value !== 0 ? rep.p_value : null,
        memKib: rep.mem_kib || 65536,
        tCost: rep.t_cost || 4
      };
      try {
        await loadUnlockedPdf(new Uint8Array(res.bytes), App.stripExt(st.fileName) + '.pdf');
      } catch (loadErr) {
        if (st.source && st.source.keyfileBytes) App.zeroU8(st.source.keyfileBytes);
        st.source = null;
        syncSaveLabel();
        throw loadErr;
      }
      if (st.rawFileBytes && st.rawFileBytes !== st.workingPdfBytes) {
        App.zeroU8(st.rawFileBytes);
        st.rawFileBytes = null;
      }
      st.pendingReport = null;
      App.setStatus($('signStatus'), 'info', 'Opened. When you save, it keeps the same password' +
        (st.source.isVault ? ' and stays a .pdfvault file.' : '.'),
        st.source.isVault ? 'Saving re-wraps it in its Argon2id vault' : 'Saving re-encrypts it with AES-256 (R=6)');
    } catch (err) {
      App.showError($('signStatus'), err, 'Wrong password.');
    } finally {
      st.busy = false;
      $('btnSignUnlock').disabled = false;
    }
  }

  let renderToken = 0;
  async function renderCurrentPage() {
    const tok = ++renderToken;
    const box = currentPageBox();
    const dpr = Math.min(2.5, Math.max(1.5, window.devicePixelRatio || 2));
    const scale = dpr * 1.15;
    st.renderScale = scale;

    const pdfCanvas = $('signPdfCanvas');
    const ovCanvas = $('signOverlayCanvas');
    const pxW = Math.max(1, Math.round(box.w * scale));
    const pxH = Math.max(1, Math.round(box.h * scale));
    pdfCanvas.width = pxW;
    pdfCanvas.height = pxH;
    ovCanvas.width = pxW;
    ovCanvas.height = pxH;

    const pctx = pdfCanvas.getContext('2d');
    pctx.fillStyle = '#ffffff';
    pctx.fillRect(0, 0, pxW, pxH);

    if (st.pdfDoc) {
      try {
        const page = await st.pdfDoc.getPage(st.pageIndex + 1);
        if (tok !== renderToken) return;
        const baseVp = page.getViewport({ scale: 1 });
        const fitScale = pxW / baseVp.width;
        const vp = page.getViewport({ scale: fitScale });
        await page.render({ canvasContext: pctx, viewport: vp }).promise;
      } catch (err) {
        if (tok !== renderToken) return;
        App.setStatus($('signStatus'), 'err', 'Couldn\'t show this page.', 'Page preview error: ' + (err && err.message ? err.message : err));
      }
    } else {
      /* Offline standalone fallback sheet guide */
      pctx.strokeStyle = '#e2e8f0';
      pctx.lineWidth = 1;
      for (let gx = 36 * scale; gx < pxW; gx += 36 * scale) {
        pctx.beginPath(); pctx.moveTo(gx, 0); pctx.lineTo(gx, pxH); pctx.stroke();
      }
      for (let gy = 36 * scale; gy < pxH; gy += 36 * scale) {
        pctx.beginPath(); pctx.moveTo(0, gy); pctx.lineTo(pxW, gy); pctx.stroke();
      }
      pctx.fillStyle = '#64748b';
      pctx.font = Math.round(13 * scale) + 'px -apple-system, sans-serif';
      pctx.fillText('Page ' + (st.pageIndex + 1) + ' (' + Math.round(box.w) + ' × ' + Math.round(box.h) + ' pt — open on pdf.prius.observer for full page render)', 24 * scale, 32 * scale);
    }

    if (tok !== renderToken) return;
    updateCounters();
    renderOverlay();
  }

  /* ---------- Interactive Overlay Renderer ---------- */

  function renderOverlay() {
    const ov = $('signOverlayCanvas');
    const ctx = ov.getContext('2d');
    const s = st.renderScale;
    ctx.clearRect(0, 0, ov.width, ov.height);

    const pageAnns = st.annotations.filter((a) => a.pageIndex === st.pageIndex);

    for (const a of pageAnns) {
      const rx = a.x * s, ry = a.y * s, rw = a.w * s, rh = a.h * s;
      ctx.save();

      if (a.kind === 'rect') {
        ctx.fillStyle = rgbHex(a.rgb);
        ctx.fillRect(rx, ry, rw, rh);
        if (a.id !== st.selectedId) {
          ctx.strokeStyle = 'rgba(148, 163, 184, 0.7)';
          ctx.lineWidth = Math.max(1, s * 0.75);
          ctx.setLineDash([4 * s, 3 * s]);
          ctx.strokeRect(rx, ry, rw, rh);
        }
      } else if (a.kind === 'redact') {
        ctx.fillStyle = rgbHex(a.rgb);
        ctx.fillRect(rx, ry, rw, rh);
        if (a.id !== st.selectedId) {
          ctx.strokeStyle = 'rgba(220, 38, 38, 0.85)';
          ctx.lineWidth = Math.max(1, s * 0.9);
          ctx.setLineDash([3 * s, 2 * s]);
          ctx.strokeRect(rx, ry, rw, rh);
        }
      } else if (a.kind === 'check') {
        ctx.strokeStyle = rgbHex(a.rgb);
        ctx.lineWidth = Math.max(1.2, a.strokeWidth || a.h * 0.14) * s;
        ctx.lineCap = 'round';
        ctx.lineJoin = 'round';
        ctx.beginPath();
        ctx.moveTo(rx + rw * 0.14, ry + rh * 0.54);
        ctx.lineTo(rx + rw * 0.40, ry + rh * 0.80);
        ctx.lineTo(rx + rw * 0.86, ry + rh * 0.22);
        ctx.stroke();
      } else if (a.kind === 'cross') {
        ctx.strokeStyle = rgbHex(a.rgb);
        ctx.lineWidth = Math.max(1.2, a.strokeWidth || a.h * 0.14) * s;
        ctx.lineCap = 'round';
        ctx.lineJoin = 'round';
        ctx.beginPath();
        ctx.moveTo(rx + rw * 0.18, ry + rh * 0.18);
        ctx.lineTo(rx + rw * 0.82, ry + rh * 0.82);
        ctx.moveTo(rx + rw * 0.82, ry + rh * 0.18);
        ctx.lineTo(rx + rw * 0.18, ry + rh * 0.82);
        ctx.stroke();
      } else if (a.kind === 'ink') {
        ctx.strokeStyle = rgbHex(a.rgb);
        ctx.lineWidth = (a.strokeWidth || 2.2) * s;
        ctx.lineCap = 'round';
        ctx.lineJoin = 'round';
        strokeSmoothInk(ctx, a.inkXY, rx, ry, rw, rh);
      } else if (a.kind === 'image' && a.previewCanvas) {
        ctx.drawImage(a.previewCanvas, rx, ry, rw, rh);
      } else if (a.kind === 'text') {
        const fs = (Number(a.fontSize) || 13) * s;
        if (a.hasBg) {
          ctx.fillStyle = rgbHex(a.bgRgb);
          ctx.fillRect(rx, ry, rw, rh);
        }
        ctx.fillStyle = rgbHex(a.rgb);
        ctx.font = cssFontForId(a.fontId, fs);
        ctx.textBaseline = 'alphabetic';
        const lines = String(a.text || '').split('\n');
        const lh = fs * 1.25;
        const firstBase = ry + fs * 0.85;
        for (let i = 0; i < lines.length; i++) {
          ctx.fillText(lines[i], rx, firstBase + i * lh);
        }
      }

      /* Selection frame & resize handle */
      if (a.id === st.selectedId) {
        const pad = 2 * s;
        ctx.setLineDash([4 * s, 3 * s]);
        ctx.strokeStyle = '#191918';
        ctx.lineWidth = Math.max(1.1, 1.2 * s);
        ctx.strokeRect(rx - pad, ry - pad, rw + pad * 2, rh + pad * 2);

        ctx.setLineDash([]);
        const hr = 5 * s;
        const hx = rx + rw + pad;
        const hy = ry + rh + pad;
        ctx.fillStyle = '#ffffff';
        ctx.strokeStyle = '#191918';
        ctx.lineWidth = 1.8 * s;
        ctx.beginPath();
        ctx.arc(hx, hy, hr, 0, Math.PI * 2);
        ctx.fill();
        ctx.stroke();
      }

      ctx.restore();
    }
  }

  /* ---------- Pointer Interaction (Move & Resize) ---------- */

  function clientToPdfPt(ev) {
    const ov = $('signOverlayCanvas');
    const rect = ov.getBoundingClientRect();
    if (!rect.width || !rect.height) return { x: 0, y: 0 };
    const box = currentPageBox();
    return {
      x: ((ev.clientX - rect.left) / rect.width) * box.w,
      y: ((ev.clientY - rect.top) / rect.height) * box.h
    };
  }

  function hitTestResizeHandle(ann, pt) {
    const hx = ann.x + ann.w + 2;
    const hy = ann.y + ann.h + 2;
    const tol = 12;
    return Math.abs(pt.x - hx) <= tol && Math.abs(pt.y - hy) <= tol;
  }

  function hitTestAnnotation(pt) {
    for (let i = st.annotations.length - 1; i >= 0; i--) {
      const a = st.annotations[i];
      if (a.pageIndex !== st.pageIndex) continue;
      if (pt.x >= a.x - 4 && pt.x <= a.x + a.w + 4 && pt.y >= a.y - 4 && pt.y <= a.y + a.h + 4) {
        return a;
      }
    }
    return null;
  }

  function setOverlayCursor(cls) {
    const ov = $('signOverlayCanvas');
    ov.classList.remove('cur-grab', 'cur-grabbing', 'cur-nwse');
    if (cls) ov.classList.add(cls);
  }

  $('signOverlayCanvas').addEventListener('pointerdown', (ev) => {
    const pt = clientToPdfPt(ev);
    const sel = getSelected();

    if (sel && hitTestResizeHandle(sel, pt)) {
      pushUndo();
      st.drag = {
        mode: 'resize',
        id: sel.id,
        startX: pt.x,
        startY: pt.y,
        origX: sel.x,
        origY: sel.y,
        origW: sel.w,
        origH: sel.h,
        origFs: sel.fontSize || 13
      };
      $('signOverlayCanvas').setPointerCapture(ev.pointerId);
      setOverlayCursor('cur-nwse');
      return;
    }

    const hit = hitTestAnnotation(pt);
    if (hit) {
      st.selectedId = hit.id;
      pushUndo();
      st.drag = {
        mode: 'move',
        id: hit.id,
        startX: pt.x,
        startY: pt.y,
        origX: hit.x,
        origY: hit.y,
        origW: hit.w,
        origH: hit.h,
        origFs: hit.fontSize || 13
      };
      $('signOverlayCanvas').setPointerCapture(ev.pointerId);
      setOverlayCursor('cur-grabbing');
      syncPropsPanel();
      renderOverlay();
    } else {
      st.selectedId = null;
      syncPropsPanel();
      renderOverlay();
    }
  });

  $('signOverlayCanvas').addEventListener('pointermove', (ev) => {
    const pt = clientToPdfPt(ev);
    if (!st.drag) {
      const sel = getSelected();
      if (sel && hitTestResizeHandle(sel, pt)) setOverlayCursor('cur-nwse');
      else if (hitTestAnnotation(pt)) setOverlayCursor('cur-grab');
      else setOverlayCursor('');
      return;
    }

    const ann = st.annotations.find((a) => a.id === st.drag.id);
    if (!ann) return;
    const box = currentPageBox();
    const dx = pt.x - st.drag.startX;
    const dy = pt.y - st.drag.startY;

    if (st.drag.mode === 'move') {
      ann.x = Math.max(0, Math.min(box.w - ann.w, st.drag.origX + dx));
      ann.y = Math.max(0, Math.min(box.h - ann.h, st.drag.origY + dy));
    } else if (st.drag.mode === 'resize') {
      if (ann.kind === 'text') {
        const scale = Math.max(0.45, Math.min(4.0, (st.drag.origH + dy) / Math.max(10, st.drag.origH)));
        ann.fontSize = Math.max(6, Math.min(96, Math.round(st.drag.origFs * scale)));
        measureTextAnn(ann);
        $('propFontSize').value = String(ann.fontSize);
      } else if (ann.kind === 'rect' || ann.kind === 'redact') {
        ann.w = Math.max(6, Math.min(box.w - ann.x, st.drag.origW + dx));
        ann.h = Math.max(4, Math.min(box.h - ann.y, st.drag.origH + dy));
      } else {
        /* Keep aspect ratio for signatures, images, checkmarks, crosses */
        const aspect = st.drag.origW / Math.max(1, st.drag.origH);
        const nw = Math.max(14, Math.min(box.w - ann.x, st.drag.origW + dx));
        const nh = nw / aspect;
        if (ann.y + nh <= box.h) {
          ann.w = nw;
          ann.h = nh;
        }
      }
    }
    renderOverlay();
  });

  function endDrag() {
    if (!st.drag) return;
    st.drag = null;
    setOverlayCursor('');
  }

  $('signOverlayCanvas').addEventListener('pointerup', endDrag);
  $('signOverlayCanvas').addEventListener('pointercancel', endDrag);

  $('signOverlayCanvas').addEventListener('dblclick', (ev) => {
    const pt = clientToPdfPt(ev);
    const hit = hitTestAnnotation(pt);
    if (hit && hit.kind === 'text') {
      st.selectedId = hit.id;
      syncPropsPanel();
      renderOverlay();
      $('propTextInput').focus();
      $('propTextInput').select();
    }
  });

  /* ---------- Properties Panel ---------- */

  function syncColorSwatches(container, rgb) {
    container.querySelectorAll('.swatch-btn').forEach((btn) => {
      const val = COLOR_MAP[btn.dataset.rgb];
      btn.classList.toggle('active', val === rgb);
    });
  }

  function syncPropsPanel() {
    const sel = getSelected();
    const wrap = $('signProps');
    if (!sel) {
      wrap.classList.add('hidden');
      return;
    }
    wrap.classList.remove('hidden');

    const isText = sel.kind === 'text';
    $('signPropsTextWrap').classList.toggle('hidden', !isText);
    $('propColorSwatches').classList.toggle('hidden', sel.kind === 'image');

    if (isText) {
      $('propTextInput').value = sel.text || '';
      $('propFontSelect').value = String(sel.fontId || 0);
      $('propFontSize').value = String(sel.fontSize || 13);
      $('propHasBg').checked = !!sel.hasBg;
    }
    if (sel.kind !== 'image') {
      syncColorSwatches($('propColorSwatches'), sel.rgb);
    }
  }

  /* Build Quick Date chips once */
  function initDateChips() {
    const host = $('propDateChips');
    host.textContent = '';
    for (const fmt of todayFormats()) {
      const b = document.createElement('button');
      b.type = 'button';
      b.className = 'btn btn-sm';
      b.textContent = fmt;
      b.addEventListener('click', () => {
        const sel = getSelected();
        if (!sel || sel.kind !== 'text') return;
        pushUndo();
        sel.text = fmt;
        $('propTextInput').value = fmt;
        measureTextAnn(sel);
        renderOverlay();
      });
      host.appendChild(b);
    }
  }
  initDateChips();

  $('propTextInput').addEventListener('input', () => {
    const sel = getSelected();
    if (!sel || sel.kind !== 'text') return;
    pushUndoBurst('text:' + sel.id);
    sel.text = $('propTextInput').value;
    measureTextAnn(sel);
    renderOverlay();
  });

  $('propFontSelect').addEventListener('change', () => {
    const sel = getSelected();
    if (!sel || sel.kind !== 'text') return;
    pushUndo();
    sel.fontId = parseInt($('propFontSelect').value, 10) || 0;
    measureTextAnn(sel);
    renderOverlay();
  });

  $('propFontSize').addEventListener('input', () => {
    const sel = getSelected();
    if (!sel || sel.kind !== 'text') return;
    const sz = parseInt($('propFontSize').value, 10);
    if (!sz || sz < 6 || sz > 96) return;
    pushUndoBurst('fs:' + sel.id);
    sel.fontSize = sz;
    measureTextAnn(sel);
    renderOverlay();
  });

  $('propHasBg').addEventListener('change', () => {
    const sel = getSelected();
    if (!sel || sel.kind !== 'text') return;
    pushUndo();
    sel.hasBg = $('propHasBg').checked;
    sel.bgRgb = 0xffffff;
    renderOverlay();
  });

  $('propColorSwatches').addEventListener('click', (ev) => {
    const btn = ev.target.closest('.swatch-btn');
    if (!btn) return;
    const sel = getSelected();
    if (!sel || sel.kind === 'image') return;
    const rgb = COLOR_MAP[btn.dataset.rgb];
    if (rgb === undefined) return;
    pushUndo();
    sel.rgb = rgb;
    syncColorSwatches($('propColorSwatches'), rgb);
    renderOverlay();
  });

  $('btnPropDup').addEventListener('click', () => {
    const sel = getSelected();
    if (!sel) return;
    pushUndo();
    const box = currentPageBox();
    const copy = cloneAnn(sel);
    copy.id = st.nextAnnId++;
    copy.x = Math.min(box.w - copy.w, copy.x + 16);
    copy.y = Math.min(box.h - copy.h, copy.y + 16);
    st.annotations.push(copy);
    st.selectedId = copy.id;
    updateCounters();
    syncPropsPanel();
    renderOverlay();
  });

  $('btnPropAllPages').addEventListener('click', () => {
    const sel = getSelected();
    if (!sel || st.pageBoxes.length <= 1) return;
    pushUndo();
    for (let pi = 0; pi < st.pageBoxes.length; pi++) {
      if (pi === sel.pageIndex) continue;
      const copy = cloneAnn(sel);
      copy.id = st.nextAnnId++;
      copy.pageIndex = pi;
      st.annotations.push(copy);
    }
    updateCounters();
    App.setStatus($('signStatus'), 'info', 'Copied it to all ' + st.pageBoxes.length + ' pages.');
  });

  function deleteSelected() {
    if (st.selectedId == null) return;
    pushUndo();
    st.annotations = st.annotations.filter((a) => a.id !== st.selectedId);
    st.selectedId = null;
    updateCounters();
    syncPropsPanel();
    renderOverlay();
  }

  $('btnPropDelete').addEventListener('click', deleteSelected);

  /* ---------- Tool Palette Actions ---------- */

  function placeAnnotation(ann) {
    pushUndo();
    const box = currentPageBox();
    ann.id = st.nextAnnId++;
    ann.pageIndex = st.pageIndex;
    if (ann.x == null) ann.x = Math.max(24, (box.w - ann.w) * 0.5);
    if (ann.y == null) ann.y = Math.max(24, (box.h - ann.h) * 0.5);
    st.annotations.push(ann);
    st.selectedId = ann.id;
    updateCounters();
    syncPropsPanel();
    renderOverlay();
  }

  $('btnToolText').addEventListener('click', () => {
    const ann = {
      kind: 'text',
      text: 'Text here',
      fontId: 0,
      fontSize: 13,
      rgb: 0x111827,
      bgRgb: 0xffffff,
      hasBg: false,
      w: 100,
      h: 20
    };
    measureTextAnn(ann);
    placeAnnotation(ann);
    $('propTextInput').focus();
    $('propTextInput').select();
  });

  $('btnToolDate').addEventListener('click', () => {
    const ann = {
      kind: 'text',
      text: todayFormats()[0],
      fontId: 0,
      fontSize: 12,
      rgb: 0x111827,
      bgRgb: 0xffffff,
      hasBg: false,
      w: 90,
      h: 18
    };
    measureTextAnn(ann);
    placeAnnotation(ann);
  });

  $('btnToolCheck').addEventListener('click', () => {
    placeAnnotation({ kind: 'check', w: 20, h: 20, strokeWidth: 2.6, rgb: 0x111827 });
  });

  $('btnToolCross').addEventListener('click', () => {
    placeAnnotation({ kind: 'cross', w: 20, h: 20, strokeWidth: 2.6, rgb: 0x111827 });
  });

  $('btnToolWhiteout').addEventListener('click', () => {
    placeAnnotation({ kind: 'rect', w: 140, h: 22, rgb: 0xffffff });
    App.setStatus($('signStatus'), 'info',
      'White-out only hides things visually — the text underneath is still in the file and can be copied. To remove something for good, use Black out.',
      'Cover box: a visual overlay only; the original content stays in the PDF');
  });

  $('btnToolRedact').addEventListener('click', () => {
    if (!st.pdfDoc) return;
    placeAnnotation({ kind: 'redact', w: 140, h: 22, rgb: 0x000000 });
    App.setStatus($('signStatus'), 'info',
      'Black out: everything under the box is removed for good when you save. Those pages become pictures (their text can\'t be selected anymore), and the file\'s fill-in form fields stop working.',
      'Redact: pages with redactions are rendered to images (~200 dpi) and the interactive form (AcroForm) is removed');
  });

  $('btnSignUndo').addEventListener('click', () => {
    if (!st.undoStack.length) return;
    st.undoBurstKey = '';
    st.undoBurstAt = 0;
    st.annotations = st.undoStack.pop();
    st.selectedId = null;
    updateCounters();
    syncPropsPanel();
    renderOverlay();
  });

  $('btnSignClearPage').addEventListener('click', () => {
    pushUndo();
    st.annotations = st.annotations.filter((a) => a.pageIndex !== st.pageIndex);
    st.selectedId = null;
    updateCounters();
    syncPropsPanel();
    renderOverlay();
  });

  /* Keyboard shortcuts inside Sign & Edit tab */
  window.addEventListener('keydown', (ev) => {
    const tab = $('tab-sign');
    if (!tab || !tab.classList.contains('active')) return;
    const tag = document.activeElement ? document.activeElement.tagName : '';
    const inField = tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT';

    if ((ev.metaKey || ev.ctrlKey) && ev.key.toLowerCase() === 'z' && !inField) {
      ev.preventDefault();
      $('btnSignUndo').click();
      return;
    }
    if (inField) return;
    const sel = getSelected();
    if (!sel) return;

    if (ev.key === 'Delete' || ev.key === 'Backspace') {
      ev.preventDefault();
      deleteSelected();
      return;
    }
    const step = ev.shiftKey ? 10 : 1;
    const box = currentPageBox();
    if (ev.key === 'ArrowLeft') { ev.preventDefault(); pushUndoBurst('nudge:' + sel.id); sel.x = Math.max(0, sel.x - step); renderOverlay(); }
    else if (ev.key === 'ArrowRight') { ev.preventDefault(); pushUndoBurst('nudge:' + sel.id); sel.x = Math.min(box.w - sel.w, sel.x + step); renderOverlay(); }
    else if (ev.key === 'ArrowUp') { ev.preventDefault(); pushUndoBurst('nudge:' + sel.id); sel.y = Math.max(0, sel.y - step); renderOverlay(); }
    else if (ev.key === 'ArrowDown') { ev.preventDefault(); pushUndoBurst('nudge:' + sel.id); sel.y = Math.min(box.h - sel.h, sel.y + step); renderOverlay(); }
  });

  /* ---------- Signature Creator (Draw / Type / Upload + Session Tray) ---------- */

  function addSavedSig(entry) {
    st.savedSigs.unshift(entry);
    if (st.savedSigs.length > 6) {
      const dropped = st.savedSigs.pop();
      if (dropped) zeroAnnBuffers(dropped.template);
    }
    renderSigTray();
  }

  function renderSigTray() {
    const tray = $('sigTray');
    tray.textContent = '';
    if (st.savedSigs.length === 0) {
      tray.classList.add('hidden');
      return;
    }
    tray.classList.remove('hidden');
    const lbl = document.createElement('span');
    lbl.className = 'sign-inline-label';
    lbl.textContent = 'Use again:';
    tray.appendChild(lbl);

    for (const s of st.savedSigs) {
      const chip = document.createElement('button');
      chip.type = 'button';
      chip.className = 'sig-chip';
      chip.title = 'Click to add it to this page';
      if (s.thumbUrl) {
        const im = document.createElement('img');
        im.src = s.thumbUrl;
        im.alt = s.label;
        chip.appendChild(im);
      }
      const sp = document.createElement('span');
      sp.textContent = '+ ' + s.label;
      chip.appendChild(sp);
      chip.addEventListener('click', () => {
        const copy = cloneAnn(s.template);
        copy.x = null;
        copy.y = null;
        placeAnnotation(copy);
      });
      tray.appendChild(chip);
    }
  }

  function setSigMode(mode) {
    st.sigMode = mode;
    document.querySelectorAll('.sig-tab-btn').forEach((b) => {
      b.classList.toggle('active', b.dataset.sigmode === mode);
    });
    $('sigModeDraw').classList.toggle('hidden', mode !== 'draw');
    $('sigModeType').classList.toggle('hidden', mode !== 'type');
    $('sigModeUpload').classList.toggle('hidden', mode !== 'upload');
    if (mode === 'draw') renderSigPad();
    if (mode === 'type') renderTypedSigPreview();
  }

  document.querySelectorAll('.sig-tab-btn').forEach((b) => {
    b.addEventListener('click', () => setSigMode(b.dataset.sigmode));
  });

  $('btnToolSig').addEventListener('click', () => {
    $('sigDrawer').classList.toggle('hidden');
    if (!$('sigDrawer').classList.contains('hidden')) {
      setSigMode(st.sigMode);
    }
  });
  $('btnSigClose').addEventListener('click', () => $('sigDrawer').classList.add('hidden'));

  /* Draw pad */
  function renderSigPad() {
    const pad = $('sigPad');
    const ctx = pad.getContext('2d');
    ctx.clearRect(0, 0, pad.width, pad.height);
    ctx.fillStyle = '#ffffff';
    ctx.fillRect(0, 0, pad.width, pad.height);

    /* Subtle baseline guide */
    ctx.strokeStyle = '#e2e8f0';
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(24, pad.height - 34);
    ctx.lineTo(pad.width - 24, pad.height - 34);
    ctx.stroke();

    if (st.sigStrokes.length === 0) {
      ctx.fillStyle = '#94a3b8';
      ctx.font = '14px -apple-system, sans-serif';
      ctx.fillText('Sign here with mouse, trackpad, or touch', 24, pad.height - 46);
      return;
    }

    const sw = parseFloat($('sigDrawWidth').value) || 2.4;
    ctx.strokeStyle = rgbHex(st.sigDrawColor);
    ctx.lineWidth = sw * 1.4;
    ctx.lineCap = 'round';
    ctx.lineJoin = 'round';

    for (const stroke of st.sigStrokes) {
      const flat = new Float32Array(stroke.length * 2);
      for (let i = 0; i < stroke.length; i++) {
        flat[i * 2] = stroke[i][0];
        flat[i * 2 + 1] = stroke[i][1];
      }
      strokeSmoothInk(ctx, flat, 0, 0, 1, 1);
    }
  }

  function padPoint(ev) {
    const pad = $('sigPad');
    const r = pad.getBoundingClientRect();
    if (!r.width || !r.height) return [0, 0];
    return [
      ((ev.clientX - r.left) / r.width) * pad.width,
      ((ev.clientY - r.top) / r.height) * pad.height
    ];
  }

  $('sigPad').addEventListener('pointerdown', (ev) => {
    st.sigDrawing = true;
    $('sigPad').setPointerCapture(ev.pointerId);
    st.sigStrokes.push([padPoint(ev)]);
    renderSigPad();
  });

  $('sigPad').addEventListener('pointermove', (ev) => {
    if (!st.sigDrawing || st.sigStrokes.length === 0) return;
    const cur = st.sigStrokes[st.sigStrokes.length - 1];
    const p = padPoint(ev);
    const prev = cur[cur.length - 1];
    if (Math.hypot(p[0] - prev[0], p[1] - prev[1]) >= 2.0) {
      cur.push(p);
      renderSigPad();
    }
  });

  function endPadDraw() { st.sigDrawing = false; }
  $('sigPad').addEventListener('pointerup', endPadDraw);
  $('sigPad').addEventListener('pointercancel', endPadDraw);

  $('sigDrawSwatches').addEventListener('click', (ev) => {
    const b = ev.target.closest('.swatch-btn');
    if (!b) return;
    st.sigDrawColor = COLOR_MAP[b.dataset.rgb];
    syncColorSwatches($('sigDrawSwatches'), st.sigDrawColor);
    renderSigPad();
  });
  $('sigDrawWidth').addEventListener('input', renderSigPad);
  $('btnSigPadClear').addEventListener('click', () => { st.sigStrokes = []; renderSigPad(); });

  $('btnSigDrawPlace').addEventListener('click', () => {
    if (st.sigStrokes.length === 0) {
      App.setStatus($('signStatus'), 'err', 'Draw your signature in the box first.');
      return;
    }
    let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
    let totalPts = 0;
    for (const s of st.sigStrokes) {
      for (const [x, y] of s) {
        if (x < minX) minX = x;
        if (x > maxX) maxX = x;
        if (y < minY) minY = y;
        if (y > maxY) maxY = y;
        totalPts++;
      }
    }
    if (totalPts === 0) return;

    const padPx = 6;
    const bw = Math.max(12, maxX - minX + padPx * 2);
    const bh = Math.max(12, maxY - minY + padPx * 2);
    const ox = minX - padPx;
    const oy = minY - padPx;

    /* Pack normalized 0..1 strokes with NaN separator */
    const arr = [];
    for (let si = 0; si < st.sigStrokes.length; si++) {
      if (si > 0) arr.push(NaN, NaN);
      for (const [x, y] of st.sigStrokes[si]) {
        arr.push((x - ox) / bw, (y - oy) / bh);
      }
    }
    const inkXY = new Float32Array(arr);

    /* Fit placed signature nicely (~170pt wide, max 68pt tall) */
    const aspect = bw / bh;
    let pdfW = 175;
    let pdfH = pdfW / aspect;
    if (pdfH > 70) { pdfH = 70; pdfW = pdfH * aspect; }
    if (pdfW < 40) { pdfW = 40; pdfH = pdfW / aspect; }

    const sw = parseFloat($('sigDrawWidth').value) || 2.4;
    const template = {
      kind: 'ink',
      w: pdfW,
      h: pdfH,
      strokeWidth: sw,
      rgb: st.sigDrawColor,
      inkXY
    };

    /* Render small thumbnail for session reuse tray */
    const th = document.createElement('canvas');
    th.width = 120;
    th.height = 40;
    const tctx = th.getContext('2d');
    tctx.strokeStyle = rgbHex(st.sigDrawColor);
    tctx.lineWidth = 2.2;
    tctx.lineCap = 'round';
    tctx.lineJoin = 'round';
    strokeSmoothInk(tctx, inkXY, 6, 4, 108, 32);

    addSavedSig({ label: 'Drawn', template: cloneAnn(template), thumbUrl: th.toDataURL('image/png') });
    placeAnnotation(template);
    $('sigDrawer').classList.add('hidden');
  });

  /* Typed Signature */
  function typedSigFont(styleKey, px) {
    if (styleKey === 'script') return 'italic ' + px + 'px "Snell Roundhand", "Brush Script MT", "Apple Chancery", "Segoe Script", "URW Chancery L", cursive';
    if (styleKey === 'classic') return 'italic ' + px + 'px Georgia, "Times New Roman", serif';
    if (styleKey === 'formal') return '700 ' + px + 'px Georgia, "Times New Roman", serif';
    return '500 ' + px + 'px -apple-system, BlinkMacSystemFont, Helvetica, Arial, sans-serif';
  }

  function drawTypedSigOn(canvas, text, styleKey, rgb, transparentBg) {
    const ctx = canvas.getContext('2d');
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    if (!transparentBg) {
      ctx.fillStyle = '#ffffff';
      ctx.fillRect(0, 0, canvas.width, canvas.height);
    }
    const val = (text || '').trim();
    if (!val) {
      if (!transparentBg) {
        ctx.fillStyle = '#94a3b8';
        ctx.font = '14px -apple-system, sans-serif';
        ctx.fillText('Type your name above to preview signature', 24, canvas.height * 0.55);
      }
      return;
    }
    let fs = Math.round(canvas.height * 0.56);
    ctx.font = typedSigFont(styleKey, fs);
    const maxW = canvas.width * 0.9;
    let m = ctx.measureText(val);
    if (m.width > maxW) {
      fs = Math.max(18, Math.floor(fs * (maxW / m.width)));
      ctx.font = typedSigFont(styleKey, fs);
    }
    ctx.fillStyle = rgbHex(rgb);
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';
    ctx.fillText(val, canvas.width / 2, canvas.height / 2);
  }

  function renderTypedSigPreview() {
    drawTypedSigOn($('sigTypePreview'), $('sigTypeText').value, $('sigTypeStyle').value, st.sigTypeColor, false);
  }

  $('sigTypeText').addEventListener('input', renderTypedSigPreview);
  $('sigTypeStyle').addEventListener('change', renderTypedSigPreview);
  $('sigTypeSwatches').addEventListener('click', (ev) => {
    const b = ev.target.closest('.swatch-btn');
    if (!b) return;
    st.sigTypeColor = COLOR_MAP[b.dataset.rgb];
    syncColorSwatches($('sigTypeSwatches'), st.sigTypeColor);
    renderTypedSigPreview();
  });

  $('btnSigTypePlace').addEventListener('click', async () => {
    const name = ($('sigTypeText').value || '').trim();
    if (!name) {
      App.setStatus($('signStatus'), 'err', 'Type your name or initials first.');
      return;
    }
    const hi = document.createElement('canvas');
    hi.width = 960;
    hi.height = 240;
    drawTypedSigOn(hi, name, $('sigTypeStyle').value, st.sigTypeColor, true);

    const packed = await canvasToPdfImage(hi, false);
    hi.width = 0;
    hi.height = 0;
    if (!packed) {
      App.setStatus($('signStatus'), 'err', 'Couldn\'t create the typed signature.');
      return;
    }
    const aspect = packed.imgW / packed.imgH;
    let pdfW = 175;
    let pdfH = pdfW / aspect;
    if (pdfH > 62) { pdfH = 62; pdfW = pdfH * aspect; }

    const template = {
      kind: 'image',
      w: pdfW,
      h: pdfH,
      imgW: packed.imgW,
      imgH: packed.imgH,
      rgbData: packed.rgbData,
      alphaData: packed.alphaData,
      flateCompressed: packed.flateCompressed,
      previewCanvas: packed.previewCanvas
    };

    addSavedSig({ label: name.slice(0, 14), template: cloneAnn(template), thumbUrl: packed.thumbUrl });
    placeAnnotation(template);
    $('sigDrawer').classList.add('hidden');
  });

  /* Upload Image Signature */
  function renderUploadedPreview() {
    if (!st.uploadedBitmap) return;
    const prev = $('sigUploadPreview');
    const ctx = prev.getContext('2d');
    ctx.clearRect(0, 0, prev.width, prev.height);
    const scale = Math.min((prev.width - 20) / st.uploadedBitmap.width, (prev.height - 20) / st.uploadedBitmap.height, 1);
    const dw = Math.round(st.uploadedBitmap.width * scale);
    const dh = Math.round(st.uploadedBitmap.height * scale);
    ctx.drawImage(st.uploadedBitmap, (prev.width - dw) / 2, (prev.height - dh) / 2, dw, dh);
    $('sigUploadPreviewWrap').classList.remove('hidden');
    $('btnSigUploadPlace').disabled = false;
  }

  $('btnSigUploadPick').addEventListener('click', () => $('sigUploadInput').click());
  $('sigUploadInput').addEventListener('change', async () => {
    const f = $('sigUploadInput').files && $('sigUploadInput').files[0];
    $('sigUploadInput').value = '';
    if (!f) return;
    if (f.size > 50 * 1024 * 1024) {
      App.setStatus($('signStatus'), 'err', 'That signature picture is too large (max 50 MB).');
      return;
    }
    try {
      let bmp;
      try {
        bmp = await createImageBitmap(f, { imageOrientation: 'from-image' });
      } catch (_) {
        bmp = await createImageBitmap(f);
      }
      if (st.uploadedBitmap && typeof st.uploadedBitmap.close === 'function') st.uploadedBitmap.close();
      st.uploadedBitmap = bmp;
      renderUploadedPreview();
    } catch (err) {
      App.setStatus($('signStatus'), 'err', 'Couldn\'t read that picture.', 'Could not decode image: ' + (err && err.message ? err.message : err));
    }
  });

  $('btnSigUploadPlace').addEventListener('click', async () => {
    if (!st.uploadedBitmap) return;
    const maxDim = 760;
    const scale = Math.min(1, maxDim / Math.max(st.uploadedBitmap.width, st.uploadedBitmap.height));
    const c = document.createElement('canvas');
    c.width = Math.max(1, Math.round(st.uploadedBitmap.width * scale));
    c.height = Math.max(1, Math.round(st.uploadedBitmap.height * scale));
    c.getContext('2d').drawImage(st.uploadedBitmap, 0, 0, c.width, c.height);

    const packed = await canvasToPdfImage(c, $('sigRemoveWhite').checked);
    c.width = 0;
    c.height = 0;
    if (!packed) {
      App.setStatus($('signStatus'), 'err', 'That picture looks blank.');
      return;
    }
    const aspect = packed.imgW / packed.imgH;
    let pdfW = 175;
    let pdfH = pdfW / aspect;
    if (pdfH > 80) { pdfH = 80; pdfW = pdfH * aspect; }

    const template = {
      kind: 'image',
      w: pdfW,
      h: pdfH,
      imgW: packed.imgW,
      imgH: packed.imgH,
      rgbData: packed.rgbData,
      alphaData: packed.alphaData,
      flateCompressed: packed.flateCompressed,
      previewCanvas: packed.previewCanvas
    };

    addSavedSig({ label: 'Image', template: cloneAnn(template), thumbUrl: packed.thumbUrl });
    placeAnnotation(template);
    $('sigDrawer').classList.add('hidden');
  });

  /* ---------- Navigation & Zoom ---------- */

  $('btnPagePrev').addEventListener('click', () => {
    if (st.pageIndex <= 0) return;
    st.pageIndex--;
    st.selectedId = null;
    syncPropsPanel();
    renderCurrentPage();
  });

  $('btnPageNext').addEventListener('click', () => {
    if (st.pageIndex >= st.pageBoxes.length - 1) return;
    st.pageIndex++;
    st.selectedId = null;
    syncPropsPanel();
    renderCurrentPage();
  });

  $('signZoomSelect').addEventListener('change', () => {
    const wrap = $('signCanvasWrap');
    wrap.classList.remove('zoom-fit', 'zoom-75', 'zoom-100', 'zoom-125', 'zoom-150');
    wrap.classList.add($('signZoomSelect').value);
  });

  /* ---------- Save Signed PDF / Send to Protect Tab ---------- */

  /* Characters the base-14 fonts can draw (WinAnsiEncoding); anything else is stamped as an image */
  const WINANSI_EXTRA = new Set([
    0x20AC, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0x017D,
    0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014, 0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0x017E, 0x0178
  ]);
  function winAnsiEncodable(text) {
    for (const ch of String(text || '')) {
      const cp = ch.codePointAt(0);
      if (cp === 9 || cp === 10 || cp === 13) continue;
      if ((cp >= 0x20 && cp <= 0x7e) || (cp >= 0xa0 && cp <= 0xff) || WINANSI_EXTRA.has(cp)) continue;
      return false;
    }
    return true;
  }

  async function canvasToRgbAlpha(canvas) {
    const w = canvas.width;
    const h = canvas.height;
    const d = canvas.getContext('2d', { willReadFrequently: true }).getImageData(0, 0, w, h).data;
    const rgb = new Uint8Array(w * h * 3);
    const alpha = new Uint8Array(w * h);
    for (let i = 0, p = 0, q = 0; i < d.length; i += 4) {
      rgb[p++] = d[i];
      rgb[p++] = d[i + 1];
      rgb[p++] = d[i + 2];
      alpha[q++] = d[i + 3];
    }
    const rgbZ = await deflateZlib(rgb);
    const alphaZ = await deflateZlib(alpha);
    const both = rgbZ.compressed && alphaZ.compressed;
    if (both) {
      App.zeroU8(rgb);
      App.zeroU8(alpha);
    }
    return { imgW: w, imgH: h, rgbData: both ? rgbZ.data : rgb, alphaData: both ? alphaZ.data : alpha, flateCompressed: both };
  }

  /* Same layout as the overlay preview and the C text stamper, rendered at ~288 dpi */
  async function textAnnToImageEdit(a) {
    const SCALE = 4;
    const c = document.createElement('canvas');
    c.width = Math.max(1, Math.min(8192, Math.ceil(a.w * SCALE)));
    c.height = Math.max(1, Math.min(8192, Math.ceil(a.h * SCALE)));
    const ctx = c.getContext('2d');
    if (a.hasBg) {
      ctx.fillStyle = rgbHex(a.bgRgb || 0xffffff);
      ctx.fillRect(0, 0, c.width, c.height);
    }
    const fs = (Number(a.fontSize) || 13) * SCALE;
    ctx.fillStyle = rgbHex(a.rgb);
    ctx.font = cssFontForId(a.fontId, fs);
    ctx.textBaseline = 'alphabetic';
    const lines = String(a.text || '').split('\n');
    for (let i = 0; i < lines.length; i++) ctx.fillText(lines[i], 0, fs * 0.85 + i * fs * 1.25);
    const img = await canvasToRgbAlpha(c);
    c.width = 0;
    c.height = 0;
    return Object.assign({ kind: 'image', pageIndex: a.pageIndex, x: a.x, y: a.y, w: a.w, h: a.h }, img);
  }

  /* Secure redaction: render the page, burn the boxes into the pixels, replace the page */
  async function redactedPageEdit(pageIndex, boxes) {
    if (!st.pdfDoc) throw new Error('Black out only works on the website (pdf.prius.observer).');
    const page = await st.pdfDoc.getPage(pageIndex + 1);
    const pb = st.pageBoxes[pageIndex] || { w: 612, h: 792 };
    const base = page.getViewport({ scale: 1 });
    const scale = Math.min(200 / 72,
      Math.sqrt(16e6 / Math.max(1, base.width * base.height)),
      8192 / Math.max(base.width, base.height));
    const vp = page.getViewport({ scale });
    const c = document.createElement('canvas');
    const cw = Math.max(1, Math.floor(vp.width));
    const ch = Math.max(1, Math.floor(vp.height));
    c.width = cw;
    c.height = ch;
    const ctx = c.getContext('2d', { willReadFrequently: true });
    ctx.fillStyle = '#ffffff';
    ctx.fillRect(0, 0, cw, ch);
    await page.render({ canvasContext: ctx, viewport: vp }).promise;
    const sx = cw / pb.w;
    const sy = ch / pb.h;
    for (const a of boxes) {
      ctx.fillStyle = rgbHex(a.rgb);
      ctx.fillRect(Math.floor(a.x * sx) - 1, Math.floor(a.y * sy) - 1, Math.ceil(a.w * sx) + 2, Math.ceil(a.h * sy) + 2);
    }
    const d = ctx.getImageData(0, 0, cw, ch).data;
    const rgb = new Uint8Array(cw * ch * 3);
    for (let i = 0, p = 0; i < d.length; i += 4) {
      rgb[p++] = d[i];
      rgb[p++] = d[i + 1];
      rgb[p++] = d[i + 2];
    }
    ctx.clearRect(0, 0, cw, ch);
    c.width = 0;
    c.height = 0;
    const z = await deflateZlib(rgb);
    if (z.compressed) App.zeroU8(rgb);
    return { kind: 'flatten', pageIndex, imgW: cw, imgH: ch, rgbData: z.data, flateCompressed: z.compressed };
  }

  async function buildSignedPdf() {
    if (!st.workingPdfBytes) throw new Error('Open a PDF first.');
    const notes = [];
    const redactPages = new Map();
    for (const a of st.annotations) {
      if (a.kind !== 'redact') continue;
      if (!redactPages.has(a.pageIndex)) redactPages.set(a.pageIndex, []);
      redactPages.get(a.pageIndex).push(a);
    }
    const edits = [];
    const tempEdits = [];
    try {
      for (const [pageIndex, boxes] of redactPages) {
        App.setStatus($('signStatus'), 'info', 'Blacking out page ' + (pageIndex + 1) + '…');
        const fl = await redactedPageEdit(pageIndex, boxes);
        edits.push(fl);
        tempEdits.push(fl);
      }
      if (redactPages.size) {
        notes.push(redactPages.size === 1
          ? '1 page was blacked out and is now a picture.'
          : redactPages.size + ' pages were blacked out and are now pictures.');
      }
      let imageText = 0;
      for (const a of st.annotations) {
        if (a.kind === 'redact') continue;
        if (a.kind === 'text' && !winAnsiEncodable(a.text)) {
          const ti = await textAnnToImageEdit(a);
          edits.push(ti);
          tempEdits.push(ti);
          imageText++;
          continue;
        }
        edits.push(annToEdit(a));
      }
      if (imageText) {
        notes.push(imageText === 1
          ? '1 text item in another alphabet was added as a picture.'
          : imageText + ' text items in other alphabets were added as pictures.');
      }

      /* Transfer one-shot temporary buffers (flattened redaction pages, non-WinAnsi text bitmaps)
         zero-copy to the Worker so large 200-dpi pages don't double peak RAM. */
      const transfer = [];
      for (const te of tempEdits) {
        if (te.rgbData && te.rgbData.buffer && te.rgbData.byteOffset === 0 && te.rgbData.byteLength === te.rgbData.buffer.byteLength) {
          transfer.push(te.rgbData.buffer);
        }
        if (te.alphaData && te.alphaData.buffer && te.alphaData.byteOffset === 0 && te.alphaData.byteLength === te.alphaData.buffer.byteLength) {
          transfer.push(te.alphaData.buffer);
        }
      }
      const res = await App.rpc('applyEdits', {
        bytes: st.workingPdfBytes,
        unlockPassword: '',
        edits
      }, transfer);
      return { info: res.info, bytes: new Uint8Array(res.bytes), notes };
    } finally {
      for (const te of tempEdits) zeroAnnBuffers(te);
    }
  }

  /* Re-apply the opened file's protection so a signed copy never silently loses its password */
  function permsFromP(p) {
    if (p == null) {
      return { allowPrintHigh: true, allowPrintLow: true, allowCopy: true, allowModify: true,
        allowAnnotate: true, allowForms: true, allowAssemble: true, allowAccess: true };
    }
    const u = p >>> 0;
    const bit = (n) => (u & (1 << (n - 1))) !== 0; /* PDF permission bits are 1-based */
    return { allowPrintHigh: bit(3) && bit(12), allowPrintLow: bit(3), allowModify: bit(4), allowCopy: bit(5),
      allowAnnotate: bit(6), allowForms: bit(9), allowAccess: bit(10), allowAssemble: bit(11) };
  }

  async function protectLikeSource(bytes) {
    const s = st.source;
    const res = await App.rpc('combine', {
      inputs: [{ bytes, name: App.stripExt(st.fileName) + '.pdf', pages: '' }],
      opts: {
        userPassword: s.password,
        ownerPassword: '',
        keyfileBytes: s.keyfileBytes || null,
        stripMetadata: false,
        sanitizeActive: false,
        addBookmarks: false,
        deduplicateStreams: false,
        allowUnencrypted: false,
        vaultMode: s.isVault,
        vaultMemKib: s.memKib,
        vaultTCost: s.tCost,
        perms: permsFromP(s.pValue)
      }
    });
    return new Uint8Array(res.bytes);
  }

  function annToEdit(a) {
    if (a.kind === 'text') {
      return {
        kind: 'text',
        pageIndex: a.pageIndex,
        x: a.x, y: a.y, w: a.w, h: a.h,
        fontId: a.fontId || 0,
        fontSize: a.fontSize || 13,
        rgb: a.rgb,
        bgRgb: a.bgRgb || 0xffffff,
        hasBg: !!a.hasBg,
        text: a.text || ''
      };
    }
    if (a.kind === 'ink') {
      return {
        kind: 'ink',
        pageIndex: a.pageIndex,
        x: a.x, y: a.y, w: a.w, h: a.h,
        strokeWidth: a.strokeWidth || 2.2,
        rgb: a.rgb,
        inkXY: a.inkXY
      };
    }
    if (a.kind === 'image') {
      return {
        kind: 'image',
        pageIndex: a.pageIndex,
        x: a.x, y: a.y, w: a.w, h: a.h,
        imgW: a.imgW,
        imgH: a.imgH,
        rgbData: a.rgbData,
        alphaData: a.alphaData,
        flateCompressed: !!a.flateCompressed
      };
    }
    return {
      kind: a.kind,
      pageIndex: a.pageIndex,
      x: a.x, y: a.y, w: a.w, h: a.h,
      strokeWidth: a.strokeWidth || 2.2,
      rgb: a.rgb
    };
  }

  $('btnSignSave').addEventListener('click', async () => {
    if (st.busy || !st.workingPdfBytes) return;
    st.busy = true;
    $('btnSignSave').disabled = true;
    $('btnSignToProtect').disabled = true;
    App.setStatus($('signStatus'), 'info', 'Saving your changes…');
    try {
      const { info, bytes, notes } = await buildSignedPdf();
      let outBytes = bytes;
      try {
        let outName = App.stripExt(st.fileName) + '_signed.pdf';
        let protection = 'It has no password.';
        let tech = 'unencrypted';
        if (st.source) {
          App.setStatus($('signStatus'), 'info', 'Adding back the same password…', st.source.isVault
            ? 'Re-wrapping in its Argon2id vault with the same password…'
            : 'Re-encrypting with the same password (AES-256)…');
          outBytes = await protectLikeSource(bytes);
          if (st.source.isVault) outName = App.stripExt(st.fileName) + '_signed.pdfvault';
          protection = st.source.isVault
            ? 'It\'s still a .pdfvault file with the same password.'
            : 'It\'s still protected with the same password.';
          tech = st.source.isVault ? 'Argon2id vault + AES-256-GCM' : 'AES-256 R=6';
        }
        const savedLen = outBytes.length;
        App.triggerDownload(outBytes, outName);
        App.setStatus($('signStatus'), 'ok',
          'Done! Saved ' + outName + ' (' + info.total_pages + ' page' + (info.total_pages === 1 ? '' : 's') + ', ' +
          App.formatBytes(savedLen) + '). ' + protection + (notes.length ? ' ' + notes.join(' ') : ''),
          info.applied_edits + ' edit(s) stamped · ' + tech);
      } finally {
        App.zeroU8(bytes);
        if (outBytes !== bytes) App.zeroU8(outBytes);
      }
    } catch (err) {
      App.showError($('signStatus'), err, 'Couldn\'t save the file.');
    } finally {
      st.busy = false;
      $('btnSignSave').disabled = false;
      $('btnSignToProtect').disabled = false;
    }
  });

  $('btnSignToProtect').addEventListener('click', async () => {
    if (st.busy || !st.workingPdfBytes) return;
    st.busy = true;
    $('btnSignSave').disabled = true;
    $('btnSignToProtect').disabled = true;
    App.setStatus($('signStatus'), 'info', 'Getting your signed file ready…');
    try {
      const { bytes } = await buildSignedPdf();
      try {
        const outName = App.stripExt(st.fileName) + '_signed.pdf';
        await App.addBytesToProtectQueue(bytes, outName);
        App.setStatus($('signStatus'), '', '');
      } finally {
        App.zeroU8(bytes);
      }
    } catch (err) {
      App.showError($('signStatus'), err, 'Couldn\'t prepare the signed file.');
    } finally {
      st.busy = false;
      $('btnSignSave').disabled = false;
      $('btnSignToProtect').disabled = false;
    }
  });

  /* ---------- File Picker, Dropzone & Wipe Wiring ---------- */

  App.bindDropzone($('dropSign'), $('fileInputSign'), (files) => openSignFile(files[0]));
  $('btnSignOpen').addEventListener('click', () => $('fileInputSign').click());
  $('signUnlockBar').addEventListener('submit', (ev) => {
    ev.preventDefault();
    unlockAndLoadSignFile();
  });
  if ($('btnSignKfPick')) {
    $('btnSignKfPick').addEventListener('click', () => $('signKfInput').click());
    $('signKfInput').addEventListener('change', async () => {
      const f = $('signKfInput').files && $('signKfInput').files[0];
      $('signKfInput').value = '';
      if (!f) return;
      if (f.size > 1024 * 1024) {
        App.setStatus($('signStatus'), 'err', 'That key file is too large (max 1 MB).');
        return;
      }
      if (st.keyfileBytes) App.zeroU8(st.keyfileBytes);
      st.keyfileBytes = new Uint8Array(await f.arrayBuffer());
      st.keyfileName = f.name;
      syncSignKeyfileUi();
    });
    $('btnSignKfClear').addEventListener('click', () => {
      if (st.keyfileBytes) App.zeroU8(st.keyfileBytes);
      st.keyfileBytes = null;
      st.keyfileName = '';
      syncSignKeyfileUi();
    });
    syncSignKeyfileUi();
  }

  function zeroAnnBuffers(a) {
    if (!a) return;
    if (a.rgbData) App.zeroU8(a.rgbData);
    if (a.alphaData) App.zeroU8(a.alphaData);
    if (a.inkXY) App.zeroU8(a.inkXY);
    if (a.previewCanvas) {
      a.previewCanvas.width = 0;
      a.previewCanvas.height = 0;
    }
  }

  /* Lets the idle auto-wipe see open documents, edits and session signatures in this tab */
  App.registerSensitiveProbe(() => !!st.workingPdfBytes || !!st.rawFileBytes ||
    st.annotations.length > 0 || st.savedSigs.length > 0 || !!st.source || !!st.keyfileBytes);
  App.registerBusyProbe(() => st.busy);

  App.registerWipeHook(() => {
    if (st.rawFileBytes) App.zeroU8(st.rawFileBytes);
    if (st.workingPdfBytes) App.zeroU8(st.workingPdfBytes);
    st.rawFileBytes = null;
    st.workingPdfBytes = null;
    if (st.source && st.source.keyfileBytes) App.zeroU8(st.source.keyfileBytes);
    st.source = null;
    if (st.keyfileBytes) App.zeroU8(st.keyfileBytes);
    st.keyfileBytes = null;
    st.keyfileName = '';
    st.pendingReport = null;
    syncSaveLabel();
    st.fileName = '';
    syncSignKeyfileUi();
    if (st.pdfDoc) {
      try { st.pdfDoc.destroy(); } catch (_) {}
      st.pdfDoc = null;
    }
    for (const a of st.annotations) zeroAnnBuffers(a);
    for (const snap of st.undoStack) {
      for (const a of snap) zeroAnnBuffers(a);
    }
    for (const s of st.savedSigs) zeroAnnBuffers(s.template);
    st.annotations = [];
    st.undoStack = [];
    st.pageBoxes = [];
    st.selectedId = null;
    st.savedSigs = [];
    st.sigStrokes = [];
    if (st.uploadedBitmap && typeof st.uploadedBitmap.close === 'function') st.uploadedBitmap.close();
    st.uploadedBitmap = null;
    $('signUnlockPw').value = '';
    $('sigTypeText').value = '';
    $('propTextInput').value = '';
    $('signUnlockBar').classList.add('hidden');
    $('sigDrawer').classList.add('hidden');
    $('sigUploadPreviewWrap').classList.add('hidden');
    $('btnSigUploadPlace').disabled = true;
    $('signWorkspace').classList.add('hidden');
    $('dropSign').classList.remove('hidden');
    $('signFileSub').textContent = 'No file open';
    for (const cid of ['signPdfCanvas', 'signOverlayCanvas', 'sigPad', 'sigTypePreview', 'sigUploadPreview']) {
      const cv = $(cid);
      if (cv) cv.getContext('2d').clearRect(0, 0, cv.width, cv.height);
    }
    renderSigTray();
    syncPropsPanel();
    App.setStatus($('signStatus'), '', '');
  });
})();
