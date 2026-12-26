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

    if (msg.cmd === 'generate') {
      const password = engine.generatePreset(msg.presetId);
      const analysis = engine.analyzePassword(password);
      reply({ id, ok: true, result: { password, analysis } });
      return;
    }

    if (msg.cmd === 'generateKeyfile') {
      const bytes = engine.generateKeyfile(msg.len || 32);
      reply({ id, ok: true, result: { bytes: bytes.buffer } }, [bytes.buffer]);
      return;
    }

    if (msg.cmd === 'analyze') {
      const analysis = engine.analyzePassword(msg.password || '');
      reply({ id, ok: true, result: analysis });
      return;
    }

    if (msg.cmd === 'inspect') {
      const kf = msg.keyfileBytes ? new Uint8Array(msg.keyfileBytes) : null;
      const report = engine.inspect(new Uint8Array(msg.bytes), msg.testPassword || '', kf);
      reply({ id, ok: true, result: report });
      return;
    }

    if (msg.cmd === 'decrypt') {
      const kf = msg.keyfileBytes ? new Uint8Array(msg.keyfileBytes) : null;
      const res = engine.decrypt(new Uint8Array(msg.bytes), msg.password || '', kf);
      reply({ id, ok: true, result: { info: res.info, bytes: res.bytes.buffer } }, [res.bytes.buffer]);
      return;
    }

    if (msg.cmd === 'combine') {
      const inputs = (msg.inputs || []).map((it) => ({
        bytes: new Uint8Array(it.bytes),
        name: it.name,
        pages: it.pages,
        unlockPassword: it.unlockPassword
      }));
      const opts = Object.assign({}, msg.opts || {});
      if (opts.keyfileBytes) opts.keyfileBytes = new Uint8Array(opts.keyfileBytes);
      const res = engine.combineAndEncrypt(inputs, opts);
      reply({ id, ok: true, result: { info: res.info, bytes: res.bytes.buffer } }, [res.bytes.buffer]);
      return;
    }

    if (msg.cmd === 'pageBoxes') {
      const boxes = engine.pageBoxes(new Uint8Array(msg.bytes), msg.unlockPassword || '');
      reply({ id, ok: true, result: boxes });
      return;
    }

    if (msg.cmd === 'applyEdits') {
      const res = engine.applyEdits(new Uint8Array(msg.bytes), msg.unlockPassword || '', msg.edits || []);
      reply({ id, ok: true, result: { info: res.info, bytes: res.bytes.buffer } }, [res.bytes.buffer]);
      return;
    }

    throw new Error('Unknown command: ' + msg.cmd);
  } catch (err) {
    /* A WebAssembly trap (e.g. out-of-bounds, out of memory) can leave the instance's heap
       inconsistent: tell the app to replace this worker before the next job. */
    const fatal = typeof WebAssembly !== 'undefined' && err instanceof WebAssembly.RuntimeError;
    reply({ id, ok: false, fatal, error: err && err.message ? err.message : String(err) });
  }
};
