#!/usr/bin/env node
/**
 * PDFVault fast zero-dependency verification & benchmark suite.
 *
 *   node tools/test.mjs          # functional + integrity + crypto tests (<1.5s)
 *   node tools/test.mjs --bench  # also run heavy 20 MB / 3000-page / 256 MiB perf benchmarks
 */
import assert from 'node:assert/strict';
import crypto, { webcrypto } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import zlib from 'node:zlib';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const RUN_BENCH = process.argv.includes('--bench');

function sha256Hex(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function sha384Sri(buf) {
  return 'sha384-' + crypto.createHash('sha384').update(buf).digest('base64');
}

function loadEngineFactory(repoRoot) {
  const engineSrc = fs.readFileSync(path.join(repoRoot, 'web/engine.js'), 'utf8');
  const sandbox = {
    crypto: webcrypto,
    TextEncoder,
    TextDecoder,
    WebAssembly,
    Uint8Array,
    Uint32Array,
    Float32Array,
    DataView,
    Object,
    Error,
    Math,
    JSON,
    String,
  };
  sandbox.self = sandbox;
  sandbox.globalThis = sandbox;
  vm.runInNewContext(engineSrc, sandbox);
  return sandbox.PDFVaultEngine;
}

function makeSyntheticPdf({ pages = 5, streamBytes = 256, compress = true, uniquePerPage = true } = {}) {
  const chunks = [];
  let offset = 0;
  const offs = [0];
  const pushStr = (s) => { const b = Buffer.from(s, 'latin1'); chunks.push(b); offset += b.length; };
  const pushBuf = (b) => { chunks.push(b); offset += b.length; };
  const beginObj = (id) => { offs[id] = offset; pushStr(`${id} 0 obj\n`); };

  pushStr('%PDF-1.7\n%\xe2\xe3\xcf\xd3\n');
  const kids = [];
  for (let i = 0; i < pages; i++) kids.push(`${4 + i * 2} 0 R`);

  beginObj(1); pushStr('<< /Type /Catalog /Pages 2 0 R >>\nendobj\n');
  beginObj(2); pushStr(`<< /Type /Pages /Kids [${kids.join(' ')}] /Count ${pages} >>\nendobj\n`);
  beginObj(3); pushStr('<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n');

  const line = 'BT /F1 12 Tf 72 720 Td (PDFVault test stream content!) Tj ET\n';
  const reps = Math.max(1, Math.ceil(streamBytes / line.length));
  const sharedRaw = Buffer.from(line.repeat(reps), 'latin1');
  const sharedStm = compress ? zlib.deflateSync(sharedRaw) : sharedRaw;

  for (let i = 0; i < pages; i++) {
    const pid = 4 + i * 2;
    const cid = pid + 1;
    beginObj(pid);
    pushStr(`<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R >> >> /Contents ${cid} 0 R >>\nendobj\n`);
    let stm = sharedStm;
    if (uniquePerPage) {
      const raw = Buffer.from(`% page ${i}\n` + line.repeat(reps), 'latin1');
      stm = compress ? zlib.deflateSync(raw) : raw;
    }
    beginObj(cid);
    pushStr(`<< /Length ${stm.length}${compress ? ' /Filter /FlateDecode' : ''} >>\nstream\n`);
    pushBuf(stm);
    pushStr('\nendstream\nendobj\n');
  }

  const totalObjs = 4 + pages * 2;
  const xrefOff = offset;
  pushStr(`xref\n0 ${totalObjs}\n0000000000 65535 f \n`);
  for (let id = 1; id < totalObjs; id++) {
    pushStr(String(offs[id]).padStart(10, '0') + ' 00000 n \n');
  }
  pushStr(`trailer\n<< /Size ${totalObjs} /Root 1 0 R >>\nstartxref\n${xrefOff}\n%%EOF\n`);
  return new Uint8Array(Buffer.concat(chunks));
}

function makeLargeBinaryPdf({ pages = 20, bytesPerPage = 1024 * 1024 } = {}) {
  const chunks = [];
  let offset = 0;
  const offs = [0];
  const pushStr = (s) => { const b = Buffer.from(s, 'latin1'); chunks.push(b); offset += b.length; };
  const pushBuf = (b) => { chunks.push(b); offset += b.length; };
  const beginObj = (id) => { offs[id] = offset; pushStr(`${id} 0 obj\n`); };

  pushStr('%PDF-1.7\n%\xe2\xe3\xcf\xd3\n');
  const kids = [];
  for (let i = 0; i < pages; i++) kids.push(`${3 + i * 2} 0 R`);
  beginObj(1); pushStr('<< /Type /Catalog /Pages 2 0 R >>\nendobj\n');
  beginObj(2); pushStr(`<< /Type /Pages /Kids [${kids.join(' ')}] /Count ${pages} >>\nendobj\n`);

  const payload = Buffer.alloc(bytesPerPage);
  for (let i = 0; i < bytesPerPage; i++) payload[i] = (i * 131 + 17) & 0xff;

  for (let i = 0; i < pages; i++) {
    const pid = 3 + i * 2;
    const iid = pid + 1;
    beginObj(pid);
    pushStr(`<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /XObject << /Im0 ${iid} 0 R >> >> >>\nendobj\n`);
    payload[0] = i & 0xff;
    payload[1] = (i >> 8) & 0xff;
    beginObj(iid);
    pushStr(`<< /Type /XObject /Subtype /Image /Width 100 /Height 100 /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length ${payload.length} >>\nstream\n`);
    pushBuf(Buffer.from(payload));
    pushStr('\nendstream\nendobj\n');
  }

  const totalObjs = 3 + pages * 2;
  const xrefOff = offset;
  pushStr(`xref\n0 ${totalObjs}\n0000000000 65535 f \n`);
  for (let id = 1; id < totalObjs; id++) pushStr(String(offs[id]).padStart(10, '0') + ' 00000 n \n');
  pushStr(`trailer\n<< /Size ${totalObjs} /Root 1 0 R >>\nstartxref\n${xrefOff}\n%%EOF\n`);
  return new Uint8Array(Buffer.concat(chunks));
}

let passed = 0;
async function test(name, fn) {
  const t0 = performance.now();
  await fn();
  passed++;
  console.log(`  PASS  ${name} (${(performance.now() - t0).toFixed(1)} ms)`);
}

async function main() {
  const tStart = performance.now();
  const wasmBytes = fs.readFileSync(path.join(ROOT, 'web/pdfvault.wasm'));
  const Factory = loadEngineFactory(ROOT);
  const eng = Factory.createEngine(wasmBytes);

  await test('integrity: WASM SHA-256, SRI, docs/ parity, SHA256SUMS', async () => {
    const wasmHash = sha256Hex(wasmBytes);
    assert.equal(Factory.EXPECTED_WASM_SHA256, wasmHash, 'engine.js EXPECTED_WASM_SHA256 mismatch');

    const indexHtml = fs.readFileSync(path.join(ROOT, 'web/index.html'), 'utf8');
    for (const file of ['style.css', 'engine.js', 'app.js', 'sign.js']) {
      const expectedSri = sha384Sri(fs.readFileSync(path.join(ROOT, 'web', file)));
      assert.ok(indexHtml.includes(expectedSri), `Missing or stale SRI for ${file} in web/index.html`);
    }

    for (const file of ['index.html', 'style.css', 'engine.js', 'worker.js', 'app.js', 'sign.js', 'pdfvault.wasm']) {
      const a = fs.readFileSync(path.join(ROOT, 'web', file));
      const b = fs.readFileSync(path.join(ROOT, 'docs', file));
      assert.ok(a.equals(b), `docs/${file} out of sync with web/${file}`);
    }

    const sums = fs.readFileSync(path.join(ROOT, 'SHA256SUMS'), 'utf8').trim().split('\n');
    for (const line of sums) {
      const [hash, rel] = line.trim().split(/\s+/);
      assert.equal(sha256Hex(fs.readFileSync(path.join(ROOT, rel))), hash, `SHA256SUMS mismatch for ${rel}`);
    }
  });

  await test('engine: init + presets + password generator + analyzer', async () => {
    await eng.init();
    const presets = eng.getPresets();
    assert.ok(presets.length >= 6);
    const pw = eng.generatePreset(0);
    assert.ok(pw.length >= 30);
    const analysis = eng.analyzePassword(pw);
    assert.ok(analysis.effective_bits >= 100);
  });

  const pw = 'CorrectHorseBatteryStaple!2026#Strong';
  const baseOpts = {
    userPassword: pw,
    ownerPassword: '',
    stripMetadata: true,
    sanitizeActive: true,
    addBookmarks: true,
    deduplicateStreams: true,
    allowUnencrypted: false,
    vaultMode: false,
    perms: { allowPrintHigh: true, allowPrintLow: true, allowCopy: true, allowModify: true, allowAnnotate: true, allowForms: true, allowAssemble: true, allowAccess: true }
  };

  const pdf5 = makeSyntheticPdf({ pages: 5, streamBytes: 512, uniquePerPage: false });

  await test('crypto: AES-256 R=6 encrypt -> inspect -> decrypt round-trip + wrong-pw rejection', () => {
    const enc = eng.combineAndEncrypt([{ bytes: pdf5, name: 'doc.pdf', pages: '' }], baseOpts);
    assert.equal(enc.info.total_pages, 5);
    assert.ok(enc.info.deduped_streams >= 4, 'expected duplicate streams to be deduplicated');

    const rep = eng.inspect(enc.bytes, pw);
    assert.equal(rep.encrypted, true);
    assert.equal(rep.R, 6);
    assert.equal(rep.rating, 'MAXIMUM');
    assert.ok(rep.password_status.startsWith('VALID'));

    const badRep = eng.inspect(enc.bytes, 'wrong-password');
    assert.ok(!badRep.password_status.startsWith('VALID'));

    const dec = eng.decrypt(enc.bytes, pw);
    assert.equal(dec.info.role, 'user');
    const decRep = eng.inspect(dec.bytes, '');
    assert.equal(decRep.encrypted, false);
    assert.equal(decRep.page_count, 5);
  });

  await test('crypto: .pdfvault Argon2id + AES-256-GCM round-trip + tamper rejection', () => {
    // Use 8 MiB / 1 pass for fast functional test (GCM + Argon2id path identical)
    const enc = eng.combineAndEncrypt(
      [{ bytes: pdf5, name: 'doc.pdf', pages: '' }],
      { ...baseOpts, vaultMode: true, vaultMemKib: 8192, vaultTCost: 1 }
    );
    const rep = eng.inspect(enc.bytes, pw);
    assert.equal(rep.is_vault, true);
    assert.ok(rep.password_status.startsWith('VALID'));

    const dec = eng.decrypt(enc.bytes, pw);
    assert.equal(dec.info.was_vault, true);
    assert.equal(eng.inspect(dec.bytes, '').page_count, 5);

    // Flip 1 bit in ciphertext and confirm GCM rejects it
    const tampered = enc.bytes.slice();
    tampered[tampered.length - 20] ^= 0x01;
    assert.throws(() => eng.decrypt(tampered, pw));
  });

  await test('crypto: keyfile 2FA binds password + rejects missing keyfile', () => {
    const kf = eng.generateKeyfile(32);
    const enc = eng.combineAndEncrypt(
      [{ bytes: pdf5, name: 'kf.pdf', pages: '' }],
      { ...baseOpts, keyfileBytes: kf }
    );
    assert.throws(() => eng.decrypt(enc.bytes, pw, null));
    const dec = eng.decrypt(enc.bytes, pw, kf);
    assert.equal(eng.inspect(dec.bytes, '').page_count, 5);
  });

  await test('pdf: page subsetting + Sign & Edit applyEdits + pageBoxes', () => {
    // allowUnencrypted does not override a provided userPassword: output stays AES-256 R=6.
    const sub = eng.combineAndEncrypt(
      [{ bytes: pdf5, name: 'doc.pdf', pages: '1-2, 5' }],
      { ...baseOpts, allowUnencrypted: true }
    );
    assert.equal(sub.info.total_pages, 3);
    const encRep = eng.inspect(sub.bytes, pw);
    assert.equal(encRep.encrypted, true);
    assert.equal(encRep.R, 6);

    assert.throws(() => eng.pageBoxes(sub.bytes, ''), /password-protected/);
    assert.throws(() => eng.applyEdits(sub.bytes, '', [
      { kind: 'text', pageIndex: 0, x: 72, y: 72, w: 120, h: 20, fontId: 0, fontSize: 12, rgb: 0x111827, bgRgb: 0xffffff, hasBg: false, text: 'Signed OK' }
    ]), /password-protected/);

    const boxes = eng.pageBoxes(sub.bytes, pw);
    assert.equal(boxes.length, 3);
    assert.equal(boxes[0].w, 612);

    const edited = eng.applyEdits(sub.bytes, pw, [
      { kind: 'text', pageIndex: 0, x: 72, y: 72, w: 120, h: 20, fontId: 0, fontSize: 12, rgb: 0x111827, bgRgb: 0xffffff, hasBg: false, text: 'Signed OK' },
      { kind: 'check', pageIndex: 1, x: 100, y: 100, w: 20, h: 20, strokeWidth: 2, rgb: 0x15803d }
    ]);
    assert.equal(edited.info.applied_edits, 2);
    assert.equal(eng.inspect(edited.bytes, '').page_count, 3);
  });

  console.log(`\nAll ${passed} tests passed in ${(performance.now() - tStart).toFixed(1)} ms.`);

  if (RUN_BENCH) {
    console.log('\n--- Benchmarks (--bench) ---');
    const bench = async (label, fn) => {
      const t0 = performance.now();
      const res = await fn();
      console.log(`  ${label.padEnd(46)} ${(performance.now() - t0).toFixed(1).padStart(8)} ms`);
      return res;
    };
    const pdf20M = makeLargeBinaryPdf({ pages: 20, bytesPerPage: 1024 * 1024 });
    const enc20M = await bench('AES-256 R=6 Encrypt (20 MB, 20p)', () =>
      eng.combineAndEncrypt([{ bytes: pdf20M, name: 'big.pdf', pages: '' }], { ...baseOpts, deduplicateStreams: false }));
    await bench('AES-256 R=6 Decrypt (20 MB, 20p)', () => eng.decrypt(enc20M.bytes, pw));

    const v20M = await bench('Vault 64MiB/4t Encrypt (20 MB)', () =>
      eng.combineAndEncrypt([{ bytes: pdf20M, name: 'big.pdf', pages: '' }], { ...baseOpts, deduplicateStreams: false, vaultMode: true, vaultMemKib: 65536, vaultTCost: 4 }));
    await bench('Vault 64MiB/4t Decrypt (20 MB)', () => eng.decrypt(v20M.bytes, pw));

    const pdfSmall = makeSyntheticPdf({ pages: 5, streamBytes: 256 });
    await bench('Argon2id 64MiB/4t (small PDF)', () =>
      eng.combineAndEncrypt([{ bytes: pdfSmall, name: 's.pdf', pages: '' }], { ...baseOpts, vaultMode: true, vaultMemKib: 65536, vaultTCost: 4 }));
    await bench('Argon2id 256MiB/8t (small PDF)', () =>
      eng.combineAndEncrypt([{ bytes: pdfSmall, name: 's.pdf', pages: '' }], { ...baseOpts, vaultMode: true, vaultMemKib: 262144, vaultTCost: 8 }));
  }
}

main().catch((e) => {
  console.error('TEST FAILED:', e);
  process.exit(1);
});
