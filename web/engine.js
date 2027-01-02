/* PDFVault WebAssembly Engine Bridge (Worker or Main Thread)
 * Verifies pinned SHA-256 of pdfvault.wasm before instantiation,
 * supplies CSPRNG via crypto.getRandomValues(), and zeroes WASM buffers.
 */
(function (root) {
  'use strict';

  const EXPECTED_WASM_SHA256 = 'd949efa00c099285a39b28a77a2b934e1fb9c249511d8b58dc1f7b2ba33dcbee';
  const te = new TextEncoder();
  const td = new TextDecoder('utf-8');

  function fillCsprng(view) {
    const MAX_CHUNK = 65536;
    for (let off = 0; off < view.length; off += MAX_CHUNK) {
      const slice = view.subarray(off, Math.min(off + MAX_CHUNK, view.length));
      root.crypto.getRandomValues(slice);
    }
  }

  function toHex(u8) {
    let s = '';
    for (let i = 0; i < u8.length; i++) s += u8[i].toString(16).padStart(2, '0');
    return s;
  }

  /* Pure-JS SHA-256 fallback for non-secure contexts (e.g. file://) where SubtleCrypto is absent */
  function sha256Fallback(data) {
    const K = new Uint32Array([
      0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
      0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
      0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
      0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
      0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
      0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
      0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
      0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
    ]);
    const H = new Uint32Array([
      0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19
    ]);
    const len = data.length;
    const bitLen = len * 8;
    const padLen = ((len + 9 + 63) & ~63);
    const buf = new Uint8Array(padLen);
    buf.set(data);
    buf[len] = 0x80;
    const dv = new DataView(buf.buffer);
    dv.setUint32(padLen - 8, Math.floor(bitLen / 0x100000000), false);
    dv.setUint32(padLen - 4, bitLen >>> 0, false);

    const W = new Uint32Array(64);
    for (let off = 0; off < padLen; off += 64) {
      for (let i = 0; i < 16; i++) W[i] = dv.getUint32(off + i * 4, false);
      for (let i = 16; i < 64; i++) {
        const x = W[i - 15], y = W[i - 2];
        const s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
        const s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
        W[i] = (W[i - 16] + s0 + W[i - 7] + s1) >>> 0;
      }
      let a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
      for (let i = 0; i < 64; i++) {
        const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
        const ch = (e & f) ^ (~e & g);
        const t1 = (h + S1 + ch + K[i] + W[i]) >>> 0;
        const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const t2 = (S0 + maj) >>> 0;
        h = g; g = f; f = e; e = (d + t1) >>> 0;
        d = c; c = b; b = a; a = (t1 + t2) >>> 0;
      }
      H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0;
      H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
      H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0;
      H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
    }
    const out = new Uint8Array(32);
    const odv = new DataView(out.buffer);
    for (let i = 0; i < 8; i++) odv.setUint32(i * 4, H[i], false);
    return toHex(out);
  }

  async function computeSha256Hex(u8) {
    if (root.crypto && root.crypto.subtle && typeof root.crypto.subtle.digest === 'function') {
      try {
        const digest = await root.crypto.subtle.digest('SHA-256', u8);
        return toHex(new Uint8Array(digest));
      } catch (_) {}
    }
    return sha256Fallback(u8);
  }

  async function verifyWasmBytes(wasmBytes) {
    const u8 = wasmBytes instanceof Uint8Array ? wasmBytes : new Uint8Array(wasmBytes);
    const actualHash = await computeSha256Hex(u8);
    if (actualHash !== EXPECTED_WASM_SHA256) {
      throw new Error('WASM SHA-256 integrity mismatch (expected ' + EXPECTED_WASM_SHA256.slice(0, 12) + ', got ' + actualHash.slice(0, 12) + '). Refusing to execute.');
    }
    return { u8, sha256: actualHash };
  }

  async function compileVerified(wasmBytes) {
    const { u8, sha256 } = await verifyWasmBytes(wasmBytes);
    const module = await WebAssembly.compile(u8);
    return { module, bytes: u8, sha256 };
  }

  function createEngine(wasmSource, preVerifiedSha256) {
    let instance = null;
    let ex = null;
    let verifiedSha256 = '';

    function memU8() {
      return new Uint8Array(ex.memory.buffer);
    }

    function readCStr(ptr) {
      if (!ptr) return '';
      const u8 = memU8();
      let end = ptr;
      while (end < u8.length && u8[end] !== 0) end++;
      return td.decode(u8.subarray(ptr, end));
    }

    function allocStr(str, normalizeNfkc) {
      const s = str ? (normalizeNfkc ? String(str).normalize('NFKC') : String(str)) : '';
      const bytes = te.encode(s);
      try {
        const ptr = ex.pv_alloc(bytes.length + 1);
        if (!ptr) throw new Error('WASM out of memory allocating string');
        const u8 = memU8();
        u8.set(bytes, ptr);
        u8[ptr + bytes.length] = 0;
        return { ptr, len: bytes.length + 1 };
      } finally {
        bytes.fill(0);
      }
    }

    function freeStr(handle, sensitive) {
      if (!handle || !handle.ptr) return;
      if (sensitive) ex.pv_secure_free(handle.ptr, handle.len);
      else ex.pv_free(handle.ptr);
    }

    function allocBytes(u8in) {
      const src = u8in instanceof Uint8Array ? u8in : new Uint8Array(u8in);
      const ptr = ex.pv_alloc(src.length || 1);
      if (!ptr) throw new Error('WASM out of memory allocating buffer');
      memU8().set(src, ptr);
      return { ptr, len: src.length };
    }

    function takeOutputBytes() {
      const ptr = ex.pv_out_ptr();
      const len = ex.pv_out_len();
      if (!ptr || len === 0) {
        ex.pv_out_clear();
        return new Uint8Array(0);
      }
      const copy = new Uint8Array(len);
      copy.set(memU8().subarray(ptr, ptr + len));
      ex.pv_out_clear();
      return copy;
    }

    function lastError() {
      return readCStr(ex.pv_last_error()) || 'Operation failed.';
    }

    async function init() {
      const imports = {
        env: {
          pv_host_random(ptr, len) {
            try {
              const view = new Uint8Array(instance.exports.memory.buffer, ptr, len);
              fillCsprng(view);
              return 0;
            } catch (_) {
              return -1;
            }
          }
        }
      };

      let res;
      if (typeof WebAssembly.Module === 'function' && wasmSource instanceof WebAssembly.Module) {
        if (preVerifiedSha256 !== EXPECTED_WASM_SHA256) {
          throw new Error('WASM SHA-256 integrity mismatch. Refusing to execute.');
        }
        verifiedSha256 = preVerifiedSha256;
        res = await WebAssembly.instantiate(wasmSource, imports);
      } else {
        const { u8, sha256 } = await verifyWasmBytes(wasmSource);
        verifiedSha256 = sha256;
        res = await WebAssembly.instantiate(u8, imports);
      }
      instance = res.instance || res;
      ex = instance.exports;
      if (typeof ex._initialize === 'function') ex._initialize();
      return api;
    }

    const api = Object.freeze({
      init,

      getWasmSha256() {
        return verifiedSha256;
      },

      /* WASM linear memory never shrinks: the app respawns the worker after large jobs */
      memoryBytes() {
        return ex && ex.memory ? ex.memory.buffer.byteLength : 0;
      },

      getPresets() {
        ex.pv_presets_json();
        return JSON.parse(readCStr(ex.pv_json_ptr()));
      },

      generatePreset(presetId) {
        const cap = 256;
        const ptr = ex.pv_alloc(cap);
        if (!ptr) throw new Error('Out of memory');
        try {
          const n = ex.pv_generate_preset(presetId | 0, ptr, cap);
          if (n < 0) throw new Error(lastError());
          return td.decode(memU8().subarray(ptr, ptr + n));
        } finally {
          ex.pv_secure_free(ptr, cap);
        }
      },

      generateKeyfile(len) {
        const n = len || 32;
        const ptr = ex.pv_alloc(n);
        if (!ptr) throw new Error('Out of memory');
        try {
          if (!ex.pv_generate_keyfile(ptr, n)) throw new Error(lastError());
          const copy = new Uint8Array(n);
          copy.set(memU8().subarray(ptr, ptr + n));
          return copy;
        } finally {
          ex.pv_secure_free(ptr, n);
        }
      },

      analyzePassword(pw) {
        const h = allocStr(pw || '', true);
        try {
          ex.pv_analyze_password(h.ptr);
          return JSON.parse(readCStr(ex.pv_json_ptr()));
        } finally {
          freeStr(h, true);
        }
      },

      inspect(fileBytes, testPassword, keyfileBytes) {
        let fb = null, ph = null, kb = null;
        try {
          fb = allocBytes(fileBytes);
          ph = testPassword ? allocStr(testPassword, true) : null;
          kb = keyfileBytes && keyfileBytes.length ? allocBytes(keyfileBytes) : null;
          const ok = ex.pv_inspect_ex(fb.ptr, fb.len, ph ? ph.ptr : 0, kb ? kb.ptr : 0, kb ? kb.len : 0);
          if (!ok) throw new Error(lastError());
          return JSON.parse(readCStr(ex.pv_json_ptr()));
        } finally {
          if (fb) ex.pv_secure_free(fb.ptr, fb.len);
          freeStr(ph, true);
          if (kb) ex.pv_secure_free(kb.ptr, kb.len);
        }
      },

      decrypt(fileBytes, password, keyfileBytes) {
        let fb = null, ph = null, kb = null;
        try {
          fb = allocBytes(fileBytes);
          ph = allocStr(password || '', true);
          kb = keyfileBytes && keyfileBytes.length ? allocBytes(keyfileBytes) : null;
          const ok = ex.pv_decrypt_ex(fb.ptr, fb.len, ph.ptr, kb ? kb.ptr : 0, kb ? kb.len : 0);
          if (!ok) throw new Error(lastError());
          const info = JSON.parse(readCStr(ex.pv_json_ptr()));
          const bytes = takeOutputBytes();
          return { info, bytes };
        } finally {
          if (fb) ex.pv_secure_free(fb.ptr, fb.len);
          freeStr(ph, true);
          if (kb) ex.pv_secure_free(kb.ptr, kb.len);
        }
      },

      combineAndEncrypt(inputs, opts) {
        ex.pv_inputs_reset();
        let upw = null, opw = null, kb = null, ukb = null;
        try {
          upw = allocStr(opts.userPassword || '', true);
          opw = allocStr(opts.ownerPassword || '', true);
          kb = opts.keyfileBytes && opts.keyfileBytes.length ? allocBytes(opts.keyfileBytes) : null;
          const unlockKf = (opts.unlockKeyfileBytes && opts.unlockKeyfileBytes.length)
            ? opts.unlockKeyfileBytes
            : ((opts.keyfileBytes && opts.keyfileBytes.length) ? opts.keyfileBytes : null);
          ukb = unlockKf ? allocBytes(unlockKf) : null;

          for (const item of inputs) {
            let fb = null, nh = null, pgh = null, ukh = null, itemUkb = null;
            try {
              fb = allocBytes(item.bytes);
              nh = allocStr(item.name || 'document.pdf', false);
              pgh = allocStr(item.pages || '', false);
              ukh = item.unlockPassword ? allocStr(item.unlockPassword, true) : null;
              itemUkb = item.unlockKeyfileBytes && item.unlockKeyfileBytes.length
                ? allocBytes(item.unlockKeyfileBytes)
                : null;
              const useUkb = itemUkb || ukb;
              const ok = ex.pv_inputs_add_ex(
                fb.ptr, fb.len, nh.ptr, pgh.ptr, ukh ? ukh.ptr : 0,
                useUkb ? useUkb.ptr : 0, useUkb ? useUkb.len : 0
              );
              if (!ok) throw new Error(lastError());
            } finally {
              if (fb) ex.pv_secure_free(fb.ptr, fb.len);
              freeStr(nh, false);
              freeStr(pgh, false);
              freeStr(ukh, true);
              if (itemUkb) ex.pv_secure_free(itemUkb.ptr, itemUkb.len);
            }
          }

          let flags = 0;
          if (opts.stripMetadata) flags |= 1;
          if (opts.addBookmarks) flags |= 2;
          if (opts.deduplicateStreams) flags |= 4;
          if (opts.allowUnencrypted) flags |= 8;
          if (opts.vaultMode) flags |= 16;
          if (opts.sanitizeActive) flags |= 32;

          const p = opts.perms || {};
          let permsMask = 0;
          if (p.allowPrintHigh) permsMask |= 1;
          if (p.allowPrintLow) permsMask |= 2;
          if (p.allowCopy) permsMask |= 4;
          if (p.allowModify) permsMask |= 8;
          if (p.allowAnnotate) permsMask |= 16;
          if (p.allowForms) permsMask |= 32;
          if (p.allowAssemble) permsMask |= 64;
          if (p.allowAccess) permsMask |= 128;

          const memKib = (opts.vaultMemKib >>> 0) || 65536;
          const tCost = (opts.vaultTCost >>> 0) || 4;

          const ok = ex.pv_combine_encrypt_ex(
            upw.ptr, opw.ptr,
            kb ? kb.ptr : 0, kb ? kb.len : 0,
            flags >>> 0, permsMask >>> 0,
            memKib, tCost
          );
          if (!ok) throw new Error(lastError());
          const info = JSON.parse(readCStr(ex.pv_json_ptr()));
          const bytes = takeOutputBytes();
          return { info, bytes };
        } finally {
          ex.pv_inputs_reset();
          freeStr(upw, true);
          freeStr(opw, true);
          if (kb) ex.pv_secure_free(kb.ptr, kb.len);
          if (ukb) ex.pv_secure_free(ukb.ptr, ukb.len);
        }
      },

      pageBoxes(fileBytes, unlockPassword, keyfileBytes) {
        let fb = null, ph = null, kb = null;
        try {
          fb = allocBytes(fileBytes);
          ph = unlockPassword ? allocStr(unlockPassword, true) : null;
          kb = keyfileBytes && keyfileBytes.length ? allocBytes(keyfileBytes) : null;
          const ok = ex.pv_page_boxes_ex(fb.ptr, fb.len, ph ? ph.ptr : 0, kb ? kb.ptr : 0, kb ? kb.len : 0);
          if (!ok) throw new Error(lastError());
          return JSON.parse(readCStr(ex.pv_json_ptr()));
        } finally {
          if (fb) ex.pv_secure_free(fb.ptr, fb.len);
          freeStr(ph, true);
          if (kb) ex.pv_secure_free(kb.ptr, kb.len);
        }
      },

      applyEdits(fileBytes, unlockPassword, edits, keyfileBytes) {
        ex.pv_edits_reset();
        let fb = null, ph = null, kb = null;
        try {
          fb = allocBytes(fileBytes);
          ph = unlockPassword ? allocStr(unlockPassword, true) : null;
          kb = keyfileBytes && keyfileBytes.length ? allocBytes(keyfileBytes) : null;
          for (const ed of (edits || [])) {
            let ok = 1;
            if (ed.kind === 'text') {
              const th = allocStr(ed.text || '', false);
              try {
                ok = ex.pv_edits_add_text(
                  ed.pageIndex | 0,
                  +ed.x, +ed.y, +ed.w, +ed.h,
                  ed.fontId | 0,
                  +ed.fontSize || 12,
                  (ed.rgb >>> 0),
                  (ed.bgRgb >>> 0),
                  ed.hasBg ? 1 : 0,
                  th.ptr
                );
              } finally {
                freeStr(th, true);
              }
            } else if (ed.kind === 'ink') {
              const f32 = ed.inkXY instanceof Float32Array ? ed.inkXY : new Float32Array(ed.inkXY || []);
              const raw = new Uint8Array(f32.buffer, f32.byteOffset, f32.byteLength);
              const pb = allocBytes(raw);
              try {
                ok = ex.pv_edits_add_ink(
                  ed.pageIndex | 0,
                  +ed.x, +ed.y, +ed.w, +ed.h,
                  +ed.strokeWidth || 2.2,
                  (ed.rgb >>> 0),
                  pb.ptr,
                  (f32.length / 2) | 0
                );
              } finally {
                ex.pv_secure_free(pb.ptr, pb.len);
              }
            } else if (ed.kind === 'image') {
              let rb = null, ab = null;
              try {
                rb = allocBytes(ed.rgbData);
                ab = ed.alphaData && ed.alphaData.length ? allocBytes(ed.alphaData) : null;
                ok = ex.pv_edits_add_image(
                  ed.pageIndex | 0,
                  +ed.x, +ed.y, +ed.w, +ed.h,
                  ed.imgW | 0, ed.imgH | 0,
                  rb.ptr, rb.len,
                  ab ? ab.ptr : 0, ab ? ab.len : 0,
                  ed.flateCompressed ? 1 : 0
                );
              } finally {
                if (rb) ex.pv_secure_free(rb.ptr, rb.len);
                if (ab) ex.pv_secure_free(ab.ptr, ab.len);
              }
            } else if (ed.kind === 'flatten') {
              /* Secure redaction: whole page replaced by a rendered image with boxes burned in */
              const fb2 = allocBytes(ed.rgbData);
              try {
                ok = ex.pv_edits_add_flatten(
                  ed.pageIndex | 0,
                  ed.imgW | 0, ed.imgH | 0,
                  fb2.ptr, fb2.len,
                  ed.flateCompressed ? 1 : 0
                );
              } finally {
                ex.pv_secure_free(fb2.ptr, fb2.len);
              }
            } else if (ed.kind === 'rect' || ed.kind === 'check' || ed.kind === 'cross') {
              const knum = ed.kind === 'rect' ? 3 : (ed.kind === 'check' ? 4 : 5);
              ok = ex.pv_edits_add_shape(
                ed.pageIndex | 0, knum,
                +ed.x, +ed.y, +ed.w, +ed.h,
                +ed.strokeWidth || 2.0,
                (ed.rgb >>> 0)
              );
            }
            if (!ok) throw new Error(lastError());
          }

          const ok = ex.pv_apply_edits_ex(fb.ptr, fb.len, ph ? ph.ptr : 0, kb ? kb.ptr : 0, kb ? kb.len : 0);
          if (!ok) throw new Error(lastError());
          const info = JSON.parse(readCStr(ex.pv_json_ptr()));
          const bytes = takeOutputBytes();
          return { info, bytes };
        } finally {
          ex.pv_edits_reset();
          if (fb) ex.pv_secure_free(fb.ptr, fb.len);
          freeStr(ph, true);
          if (kb) ex.pv_secure_free(kb.ptr, kb.len);
        }
      }
    });

    return api;
  }

  function dispatchCommand(eng, cmd, msg) {
    if (cmd === 'generate') {
      const password = eng.generatePreset(msg.presetId);
      const analysis = eng.analyzePassword(password);
      return { result: { password, analysis } };
    }
    if (cmd === 'generateKeyfile') {
      const bytes = eng.generateKeyfile(msg.len || 32);
      return { result: { bytes: bytes.buffer }, transfer: [bytes.buffer] };
    }
    if (cmd === 'analyze') {
      return { result: eng.analyzePassword(msg.password || '') };
    }
    if (cmd === 'inspect') {
      const kf = msg.keyfileBytes ? new Uint8Array(msg.keyfileBytes) : null;
      return { result: eng.inspect(new Uint8Array(msg.bytes), msg.testPassword || '', kf) };
    }
    if (cmd === 'decrypt') {
      const kf = msg.keyfileBytes ? new Uint8Array(msg.keyfileBytes) : null;
      const res = eng.decrypt(new Uint8Array(msg.bytes), msg.password || '', kf);
      return { result: { info: res.info, bytes: res.bytes.buffer }, transfer: [res.bytes.buffer] };
    }
    if (cmd === 'combine') {
      const inputs = (msg.inputs || []).map((it) => ({
        bytes: new Uint8Array(it.bytes),
        name: it.name,
        pages: it.pages,
        unlockPassword: it.unlockPassword,
        unlockKeyfileBytes: it.unlockKeyfileBytes ? new Uint8Array(it.unlockKeyfileBytes) : null
      }));
      const opts = Object.assign({}, msg.opts || {});
      if (opts.keyfileBytes) opts.keyfileBytes = new Uint8Array(opts.keyfileBytes);
      if (opts.unlockKeyfileBytes) opts.unlockKeyfileBytes = new Uint8Array(opts.unlockKeyfileBytes);
      const res = eng.combineAndEncrypt(inputs, opts);
      return { result: { info: res.info, bytes: res.bytes.buffer }, transfer: [res.bytes.buffer] };
    }
    if (cmd === 'pageBoxes') {
      const kf = msg.keyfileBytes ? new Uint8Array(msg.keyfileBytes) : null;
      return { result: eng.pageBoxes(new Uint8Array(msg.bytes), msg.unlockPassword || '', kf) };
    }
    if (cmd === 'applyEdits') {
      const kf = msg.keyfileBytes ? new Uint8Array(msg.keyfileBytes) : null;
      const res = eng.applyEdits(new Uint8Array(msg.bytes), msg.unlockPassword || '', msg.edits || [], kf);
      return { result: { info: res.info, bytes: res.bytes.buffer }, transfer: [res.bytes.buffer] };
    }
    throw new Error('Unknown command: ' + cmd);
  }

  function sanitizeDownloadName(name, fallback) {
    let s = String(name == null ? '' : name).replace(/\\/g, '/');
    const slash = s.lastIndexOf('/');
    if (slash >= 0) s = s.slice(slash + 1);
    s = s.replace(/[\u0000-\u001f\u007f]/g, '');
    s = s.replace(/^\.+/, '');
    s = s.replace(/[<>:"|?*]/g, '_');
    s = s.replace(/[. ]+$/, '');
    s = s.trim();
    if (!s || s === '.' || s === '..') s = fallback || 'document';
    if (/^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\.|$)/i.test(s)) s = '_' + s;
    if (s.length > 180) s = s.slice(0, 180);
    return s;
  }

  root.PDFVaultEngine = Object.freeze({ createEngine, compileVerified, dispatchCommand, EXPECTED_WASM_SHA256, sanitizeDownloadName });
})(typeof self !== 'undefined' ? self : globalThis);
