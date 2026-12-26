#!/usr/bin/env node
/**
 * Worker RPC / crash-recovery tests for web/app.js: node tools/test_worker_rpc.mjs
 *
 * Runs the real engine.js + app.js against a stub DOM, with a fake Worker that runs the
 * real worker.js in its own context and can simulate clone failures, crashes and traps.
 */
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const WEB = path.join(ROOT, 'web');
const read = (name) => fs.readFileSync(path.join(WEB, name), 'utf8');
const ENGINE_SRC = read('engine.js');
const WORKER_SRC = read('worker.js');
const APP_SRC = read('app.js');
const WASM = fs.readFileSync(path.join(WEB, 'pdfvault.wasm'));

const HOST_GLOBALS = {
  crypto: webcrypto, TextEncoder, TextDecoder, WebAssembly, Uint8Array, Uint32Array, Float32Array,
  DataView, ArrayBuffer, Object, Array, Map, Set, Error, Math, JSON, String, Number, Promise, Date,
  RegExp, Symbol, Boolean, atob, btoa, console,
};

function fakeFetch(url) {
  if (!String(url).endsWith('pdfvault.wasm')) return Promise.resolve({ ok: false, status: 404 });
  return Promise.resolve({ ok: true, status: 200, arrayBuffer: async () => new Uint8Array(WASM).buffer });
}

function makeDomStub() {
  const store = Object.create(null);
  const stub = new Proxy(function () {}, {
    get(_, key) {
      if (key === Symbol.iterator) return function* () {};
      if (key === Symbol.toPrimitive) return () => '';
      if (key === 'then') return undefined;
      if (key === 'length') return 0;
      if (key in store) return store[key];
      return stub;
    },
    set(_, key, value) { store[key] = value; return true; },
    apply() { return stub; },
    construct() { return stub; },
  });
  return stub;
}

const tick = () => new Promise((r) => setImmediate(r));

/* Real terminated/crashed workers silently drop messages; so does this one. */
class FakeWorker {
  constructor(harness) {
    this.h = harness;
    this.dead = false;
    this.onmessage = null;
    this.onerror = null;
    harness.workers.push(this);
    if (harness.failWorkerCtor > 0) { harness.failWorkerCtor--; throw new Error('Worker blocked'); }

    const self = { ...HOST_GLOBALS, fetch: fakeFetch };
    self.self = self;
    self.globalThis = self;
    self.importScripts = () => vm.runInContext(ENGINE_SRC, this.ctx);
    self.postMessage = (msg) => {
      setImmediate(() => { if (!this.dead && this.onmessage) this.onmessage({ data: msg }); });
    };
    this.self = self;
    this.ctx = vm.createContext(self);
    vm.runInContext(WORKER_SRC, this.ctx);
  }

  postMessage(msg) {
    if (msg.wasmModule && this.h.moduleClone === 'throw') {
      const err = new Error('WebAssembly.Module could not be cloned.');
      err.name = 'DataCloneError';
      throw err;
    }
    if (this.dead) return;
    setImmediate(() => {
      if (this.dead) return;
      if (msg.wasmModule && this.h.moduleClone === 'messageerror') {
        if (typeof this.self.onmessageerror === 'function') this.self.onmessageerror({});
        return;
      }
      if (msg.cmd !== 'init' && this.h.trapNext) {
        this.h.trapNext = false;
        this.self.postMessage({ id: msg.id, ok: false, fatal: true, error: 'RuntimeError: unreachable', mem: 0 });
        return;
      }
      if (msg.cmd !== 'init' && this.h.crashNext) {
        this.h.crashNext = false;
        this.crash();
        return;
      }
      this.self.onmessage({ data: msg });
    });
  }

  crash() {
    if (this.dead) return;
    this.dead = true;
    if (this.onerror) this.onerror({ message: 'worker crashed' });
  }

  terminate() { this.dead = true; }
}

async function bootApp(opts = {}) {
  const h = { workers: [], moduleClone: 'ok', trapNext: false, crashNext: false, failWorkerCtor: 0, ...opts };
  const dom = makeDomStub();
  const win = {
    ...HOST_GLOBALS,
    document: dom, navigator: dom, location: dom, localStorage: dom, sessionStorage: dom,
    fetch: fakeFetch,
    Worker: function (url) { return new FakeWorker(h, url); },
    Blob: function () {}, File: function () {},
    URL: { createObjectURL: () => 'blob:x', revokeObjectURL() {} },
    setTimeout: (fn, ms) => { const t = setTimeout(fn, ms); t.unref(); return t; },
    clearTimeout, setInterval: () => 0, clearInterval: () => {},
    requestAnimationFrame: () => 0, matchMedia: () => dom, getComputedStyle: () => dom,
    addEventListener() {}, removeEventListener() {},
  };
  win.window = win;
  win.self = win;
  win.globalThis = win;
  const ctx = vm.createContext(win);
  vm.runInContext(ENGINE_SRC, ctx);
  vm.runInContext(APP_SRC, ctx);
  h.App = win.PDFVaultApp;
  await waitFor(() => h.App.isReady(), 'app to become ready');
  return h;
}

async function waitFor(cond, what, ms = 5000) {
  const end = Date.now() + ms;
  while (!cond()) {
    if (Date.now() > end) throw new Error('Timed out waiting for ' + what);
    await tick();
  }
}

function withTimeout(promise, what, ms = 5000) {
  let t;
  return Promise.race([
    promise.finally(() => clearTimeout(t)),
    new Promise((_, rej) => { t = setTimeout(() => rej(new Error('Timed out: ' + what)), ms); }),
  ]);
}

const analyze = (h) => withTimeout(h.App.rpc('analyze', { password: 'Correct horse battery staple' }), 'analyze rpc');

let passed = 0;
async function test(name, fn) {
  await fn();
  passed++;
  console.log(`  PASS  ${name}`);
}

await test('boot: verified module is sent to the worker and RPCs work', async () => {
  const h = await bootApp();
  assert.equal(h.workers.length, 1);
  assert.ok((await analyze(h)).effective_bits > 0);
});

await test('module clone throws: falls back to bytes and still respawns after a trap', async () => {
  const h = await bootApp({ moduleClone: 'throw' });
  assert.equal(h.workers.length, 1);
  assert.ok((await analyze(h)).effective_bits > 0);

  h.trapNext = true;
  await assert.rejects(analyze(h), /unreachable/);
  assert.ok((await analyze(h)).effective_bits > 0);
  assert.equal(h.workers.length, 2, 'a trapped worker must be replaced before the next job');
});

await test('module fails to deserialize in the worker: init falls back instead of hanging', async () => {
  const h = await bootApp({ moduleClone: 'messageerror' });
  assert.equal(h.workers.length, 1);
  assert.ok((await analyze(h)).effective_bits > 0);

  h.trapNext = true;
  await assert.rejects(analyze(h), /unreachable/);
  assert.ok((await analyze(h)).effective_bits > 0);
  assert.equal(h.workers.length, 2);
});

await test('worker crash mid-job: the job fails, the next job gets a fresh worker', async () => {
  const h = await bootApp();
  h.crashNext = true;
  await assert.rejects(analyze(h), /Worker failed/);
  assert.ok((await analyze(h)).effective_bits > 0);
  assert.equal(h.workers.length, 2);
  assert.ok(h.workers[0].dead);
});

await test('failed restart is retried on the next call', async () => {
  const h = await bootApp();
  h.trapNext = true;
  await assert.rejects(analyze(h), /unreachable/);

  const realInstantiate = WebAssembly.instantiate;
  h.failWorkerCtor = 1;
  WebAssembly.instantiate = () => Promise.reject(new Error('instantiate failed'));
  try {
    await assert.rejects(analyze(h), /instantiate failed/);
  } finally {
    WebAssembly.instantiate = realInstantiate;
  }
  assert.ok((await analyze(h)).effective_bits > 0);
});

console.log(`\nAll ${passed} worker RPC tests passed.`);
