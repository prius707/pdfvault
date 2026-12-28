#!/usr/bin/env node
/**
 * pageBoxes JSON regression tests: node tools/test_page_boxes.mjs
 */
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

function loadEngine() {
  const sandbox = {
    crypto: webcrypto, TextEncoder, TextDecoder, WebAssembly,
    Uint8Array, Uint32Array, Float32Array, DataView, Object, Error, Math, JSON, String,
  };
  sandbox.self = sandbox;
  sandbox.globalThis = sandbox;
  vm.runInNewContext(fs.readFileSync(path.join(ROOT, 'web/engine.js'), 'utf8'), sandbox);
  return sandbox.PDFVaultEngine.createEngine(fs.readFileSync(path.join(ROOT, 'web/pdfvault.wasm')));
}

function makePdf(mediaBoxes) {
  const parts = [];
  let offset = 0;
  const offs = [0];
  const push = (s) => { const b = Buffer.from(s, 'latin1'); parts.push(b); offset += b.length; };
  const beginObj = (id) => { offs[id] = offset; push(`${id} 0 obj\n`); };

  push('%PDF-1.7\n');
  const kids = mediaBoxes.map((_, i) => `${3 + i} 0 R`);
  beginObj(1); push('<< /Type /Catalog /Pages 2 0 R >>\nendobj\n');
  beginObj(2); push(`<< /Type /Pages /Kids [${kids.join(' ')}] /Count ${mediaBoxes.length} >>\nendobj\n`);
  mediaBoxes.forEach((box, i) => {
    beginObj(3 + i);
    push(`<< /Type /Page /Parent 2 0 R /MediaBox [${box.join(' ')}] >>\nendobj\n`);
  });
  const total = 3 + mediaBoxes.length;
  const xrefOff = offset;
  push(`xref\n0 ${total}\n0000000000 65535 f \n`);
  for (let id = 1; id < total; id++) push(String(offs[id]).padStart(10, '0') + ' 00000 n \n');
  push(`trailer\n<< /Size ${total} /Root 1 0 R >>\nstartxref\n${xrefOff}\n%%EOF\n`);
  return new Uint8Array(Buffer.concat(parts));
}

let passed = 0;
async function test(name, fn) {
  await fn();
  passed++;
  console.log(`  PASS  ${name}`);
}

const eng = loadEngine();
await eng.init();

// The PDF lexer caps a token at 127 chars, so this is the widest number a box can hold.
const HUGE = '9'.repeat(127);
const HUGE_NUM = Number(HUGE);

await test('pageBoxes: one very large page box is returned as complete JSON', () => {
  const boxes = eng.pageBoxes(makePdf([[0, 0, HUGE, HUGE], [0, 0, 612, 792]]), '');
  assert.equal(boxes.length, 2);
  assert.deepEqual({ ...boxes[0] }, { w: HUGE_NUM, h: HUGE_NUM, rot: 0 });
  assert.deepEqual({ ...boxes[1] }, { w: 612, h: 792, rot: 0 });
});

await test('pageBoxes: large negative origin keeps full width', () => {
  const neg = '-' + HUGE.slice(1);
  const boxes = eng.pageBoxes(makePdf([[neg, neg, 0, 0]]), '');
  assert.deepEqual({ ...boxes[0] }, { w: -Number(neg), h: -Number(neg), rot: 0 });
});

await test('pageBoxes: many large boxes exceed the old 64 KiB buffer and all come back', () => {
  const n = 1000;
  const boxes = eng.pageBoxes(makePdf(Array.from({ length: n }, () => [0, 0, HUGE, 792])), '');
  assert.equal(boxes.length, n);
  for (const b of boxes) assert.equal(b.w, HUGE_NUM);
});

await test('pageBoxes: 10,000 ordinary pages', () => {
  const boxes = eng.pageBoxes(makePdf(Array.from({ length: 10000 }, () => [0, 0, 612, 792])), '');
  assert.equal(boxes.length, 10000);
  assert.deepEqual({ ...boxes[9999] }, { w: 612, h: 792, rot: 0 });
});

console.log(`\nAll ${passed} pageBoxes tests passed.`);
