/* PDFVault WebAssembly Engine Bridge (runs in Web Worker or main thread)
 * 100% client-side: zero network calls, CSPRNG from crypto.getRandomValues(),
 * automatic zeroization of password & document buffers in WASM linear memory.
 */
(function (root) {
  'use strict';

  const te = new TextEncoder();
  const td = new TextDecoder('utf-8');

  function fillCsprng(view) {
    const MAX_CHUNK = 65536;
    for (let off = 0; off < view.length; off += MAX_CHUNK) {
      const slice = view.subarray(off, Math.min(off + MAX_CHUNK, view.length));
      root.crypto.getRandomValues(slice);
    }
  }

  function createEngine(wasmBytes) {
    let instance = null;
    let ex = null;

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
      const ptr = ex.pv_alloc(bytes.length + 1);
      if (!ptr) throw new Error('WASM out of memory allocating string');
      const u8 = memU8();
      u8.set(bytes, ptr);
      u8[ptr + bytes.length] = 0;
      return { ptr, len: bytes.length + 1 };
    }

    function freeStr(handle, sensitive) {
      if (!handle || !handle.ptr) return;
      if (sensitive) ex.pv_secure_free(handle.ptr, handle.len);
      else ex.pv_free(handle.ptr);
    }

    function allocBytes(u8in) {
      const src = u8in instanceof Uint8Array ? u8in : new Uint8Array(u8in);
      const ptr = ex.pv_alloc(src.length || 1);
      if (!ptr) throw new Error('WASM out of memory allocating file buffer');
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
              const u8 = new Uint8Array(instance.exports.memory.buffer, ptr, len);
              fillCsprng(u8);
              return 0;
            } catch (_) {
              return -1;
            }
          }
        }
      };

      const res = await WebAssembly.instantiate(wasmBytes, imports);
      instance = res.instance || res;
      ex = instance.exports;
      if (typeof ex._initialize === 'function') ex._initialize();
      return api;
    }

    const api = {
      init,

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
          const out = td.decode(memU8().subarray(ptr, ptr + n));
          return out;
        } finally {
          ex.pv_secure_free(ptr, cap);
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

      inspect(fileBytes, testPassword) {
        const fb = allocBytes(fileBytes);
        const ph = testPassword ? allocStr(testPassword, true) : null;
        try {
          const ok = ex.pv_inspect(fb.ptr, fb.len, ph ? ph.ptr : 0);
          if (!ok) throw new Error(lastError());
          return JSON.parse(readCStr(ex.pv_json_ptr()));
        } finally {
          ex.pv_secure_free(fb.ptr, fb.len);
          freeStr(ph, true);
        }
      },

      decrypt(fileBytes, password) {
        const fb = allocBytes(fileBytes);
        const ph = allocStr(password || '', true);
        try {
          const ok = ex.pv_decrypt(fb.ptr, fb.len, ph.ptr);
          if (!ok) throw new Error(lastError());
          const info = JSON.parse(readCStr(ex.pv_json_ptr()));
          const bytes = takeOutputBytes();
          return { info, bytes };
        } finally {
          ex.pv_secure_free(fb.ptr, fb.len);
          freeStr(ph, true);
        }
      },

      combineAndEncrypt(inputs, opts) {
        ex.pv_inputs_reset();
        const upw = allocStr(opts.userPassword || '', true);
        const opw = allocStr(opts.ownerPassword || '', true);
        try {
          for (const item of inputs) {
            const fb = allocBytes(item.bytes);
            const nh = allocStr(item.name || 'document.pdf', false);
            const pgh = allocStr(item.pages || '', false);
            const ukh = item.unlockPassword ? allocStr(item.unlockPassword, true) : null;
            try {
              const ok = ex.pv_inputs_add(fb.ptr, fb.len, nh.ptr, pgh.ptr, ukh ? ukh.ptr : 0);
              if (!ok) throw new Error(lastError());
            } finally {
              ex.pv_secure_free(fb.ptr, fb.len);
              freeStr(nh, false);
              freeStr(pgh, false);
              freeStr(ukh, true);
            }
          }

          let flags = 0;
          if (opts.stripMetadata) flags |= 1;
          if (opts.addBookmarks) flags |= 2;
          if (opts.deduplicateStreams) flags |= 4;
          if (opts.allowUnencrypted) flags |= 8;
          if (opts.vaultMode) flags |= 16;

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

          const ok = ex.pv_combine_encrypt(upw.ptr, opw.ptr, flags >>> 0, permsMask >>> 0);
          if (!ok) throw new Error(lastError());
          const info = JSON.parse(readCStr(ex.pv_json_ptr()));
          const bytes = takeOutputBytes();
          return { info, bytes };
        } finally {
          ex.pv_inputs_reset();
          freeStr(upw, true);
          freeStr(opw, true);
        }
      },

      pageBoxes(fileBytes, unlockPassword) {
        const fb = allocBytes(fileBytes);
        const ph = unlockPassword ? allocStr(unlockPassword, true) : null;
        try {
          const ok = ex.pv_page_boxes(fb.ptr, fb.len, ph ? ph.ptr : 0);
          if (!ok) throw new Error(lastError());
          return JSON.parse(readCStr(ex.pv_json_ptr()));
        } finally {
          ex.pv_secure_free(fb.ptr, fb.len);
          freeStr(ph, true);
        }
      },

      applyEdits(fileBytes, unlockPassword, edits) {
        ex.pv_edits_reset();
        const fb = allocBytes(fileBytes);
        const ph = unlockPassword ? allocStr(unlockPassword, true) : null;
        try {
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
              const rb = allocBytes(ed.rgbData);
              const ab = ed.alphaData && ed.alphaData.length ? allocBytes(ed.alphaData) : null;
              try {
                ok = ex.pv_edits_add_image(
                  ed.pageIndex | 0,
                  +ed.x, +ed.y, +ed.w, +ed.h,
                  ed.imgW | 0, ed.imgH | 0,
                  rb.ptr, rb.len,
                  ab ? ab.ptr : 0, ab ? ab.len : 0,
                  ed.flateCompressed ? 1 : 0
                );
              } finally {
                ex.pv_secure_free(rb.ptr, rb.len);
                if (ab) ex.pv_secure_free(ab.ptr, ab.len);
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

          const ok = ex.pv_apply_edits(fb.ptr, fb.len, ph ? ph.ptr : 0);
          if (!ok) throw new Error(lastError());
          const info = JSON.parse(readCStr(ex.pv_json_ptr()));
          const bytes = takeOutputBytes();
          return { info, bytes };
        } finally {
          ex.pv_edits_reset();
          ex.pv_secure_free(fb.ptr, fb.len);
          freeStr(ph, true);
        }
      }
    };

    return api;
  }

  root.PDFVaultEngine = { createEngine };
})(typeof self !== 'undefined' ? self : globalThis);
