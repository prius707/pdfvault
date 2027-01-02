/* PDFVault Background Web Worker */
'use strict';

if (typeof self.PDFVaultEngine === 'undefined' && typeof importScripts === 'function') {
  importScripts('./engine.js');
}

let engine = null;

/* Every reply reports WASM memory size so the app can recycle the worker after big jobs
   (WebAssembly memory never shrinks). */
function reply(msg, transfer) {
  try { msg.mem = engine ? engine.memoryBytes() : 0; } catch (_) { msg.mem = 0; }
  self.postMessage(msg, transfer || []);
}

/* A request that fails to deserialize never reaches onmessage, so its id is unknown:
   tell the app so it can fail the waiting call instead of hanging. */
self.onmessageerror = function () {
  self.postMessage({ messageError: true });
};

function zeroBuf(b) {
  if (!b) return;
  try {
    if (ArrayBuffer.isView(b)) new Uint8Array(b.buffer, b.byteOffset, b.byteLength).fill(0);
    else if (b instanceof ArrayBuffer) new Uint8Array(b).fill(0);
  } catch (_) {}
}

function wipeMsgBuffers(msg) {
  if (!msg || typeof msg !== 'object') return;
  zeroBuf(msg.bytes);
  zeroBuf(msg.keyfileBytes);
  if (Array.isArray(msg.inputs)) {
    for (const it of msg.inputs) {
      if (!it) continue;
      zeroBuf(it.bytes);
      zeroBuf(it.unlockKeyfileBytes);
    }
  }
  if (msg.opts) {
    zeroBuf(msg.opts.keyfileBytes);
    zeroBuf(msg.opts.unlockKeyfileBytes);
  }
  if (Array.isArray(msg.edits)) {
    for (const ed of msg.edits) {
      if (!ed) continue;
      zeroBuf(ed.rgbData);
      zeroBuf(ed.alphaData);
      zeroBuf(ed.inkXY);
    }
  }
}

self.onmessage = async function (ev) {
  const msg = ev.data || {};
  const id = msg.id;

  try {
    if (msg.cmd === 'init') {
      let eng;
      if (msg.wasmModule && msg.wasmSha256) {
        eng = self.PDFVaultEngine.createEngine(msg.wasmModule, msg.wasmSha256);
      } else {
        let bytes = msg.wasmBytes;
        if (!bytes) {
          const resp = await fetch('./pdfvault.wasm', { credentials: 'omit', cache: 'no-store' });
          if (!resp.ok) throw new Error('Failed to load pdfvault.wasm (HTTP ' + resp.status + ')');
          bytes = await resp.arrayBuffer();
        }
        eng = self.PDFVaultEngine.createEngine(bytes);
      }
      await eng.init();
      engine = eng; /* only publish a fully initialized engine */
      const presets = engine.getPresets();
      const wasmSha256 = engine.getWasmSha256();
      reply({ id, ok: true, result: { presets, wasmSha256 } });
      return;
    }

    if (!engine) throw new Error('PDFVault WASM engine not initialized.');

    const out = self.PDFVaultEngine.dispatchCommand(engine, msg.cmd, msg);
    reply({ id, ok: true, result: out.result }, out.transfer);
  } catch (err) {
    /* A WebAssembly trap (e.g. out-of-bounds, out of memory) can leave the instance's heap
       inconsistent: tell the app to replace this worker before the next job. */
    const fatal = typeof WebAssembly !== 'undefined' && err instanceof WebAssembly.RuntimeError;
    reply({ id, ok: false, fatal, error: err && err.message ? err.message : String(err) });
  } finally {
    if (msg.cmd !== 'init') wipeMsgBuffers(msg);
  }
};
