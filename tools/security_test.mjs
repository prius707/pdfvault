#!/usr/bin/env node
/* Security and edge-case tests for PDFVault. Run from the repo root:
 *   node tools/security_test.mjs
 */
import fs from 'fs';
import path from 'path';
import vm from 'vm';
import zlib from 'zlib';
import crypto, { webcrypto } from 'crypto';
import { spawn } from 'child_process';
import { fileURLToPath } from 'url';
import http from 'http';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const engineSrc = fs.readFileSync(path.join(ROOT, 'web/engine.js'), 'utf8');
const wasmBytes = fs.readFileSync(path.join(ROOT, 'web/pdfvault.wasm'));

const sandbox = {
  console, crypto: webcrypto, TextEncoder, TextDecoder, Uint8Array, Float32Array,
  WebAssembly, self: null,
};
sandbox.self = sandbox;
sandbox.globalThis = sandbox;
vm.createContext(sandbox);
vm.runInContext(engineSrc, sandbox);

let passed = 0;
let failed = 0;
function check(name, cond, detail) {
  if (cond) {
    passed++;
    console.log('  PASS  ' + name);
  } else {
    failed++;
    console.log('  FAIL  ' + name + (detail ? ' — ' + detail : ''));
  }
}

function miniPdf(text = 'Hello') {
  const content = `BT /F1 12 Tf 72 720 Td (${text}) Tj ET`;
  const objs = [
    '1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n',
    '2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n',
    '3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n',
    `4 0 obj\n<< /Length ${content.length} >>\nstream\n${content}\nendstream\nendobj\n`,
    '5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n',
  ];
  let body = '%PDF-1.4\n';
  const offs = [0];
  for (const o of objs) {
    offs.push(body.length);
    body += o;
  }
  const xref = body.length;
  body += 'xref\n0 6\n0000000000 65535 f \n';
  for (let i = 1; i <= 5; i++) body += String(offs[i]).padStart(10, '0') + ' 00000 n \n';
  body += `trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n${xref}\n%%EOF\n`;
  return new TextEncoder().encode(body);
}

function u32le(n) {
  return [n & 255, (n >> 8) & 255, (n >> 16) & 255, (n >> 24) & 255];
}
function hostileVault(mem, t, lanes) {
  const h = new Uint8Array(66 + 16);
  h.set([0x50, 0x44, 0x46, 0x56, 0x4c, 0x54, 0x30, 0x31], 0);
  h[8] = 1; h[9] = 1;
  h.set(u32le(mem), 10); h.set(u32le(t), 14); h.set(u32le(lanes), 18);
  return h;
}

const defaultPerms = {
  allowAccess: true, allowPrintHigh: true, allowPrintLow: true, allowCopy: true,
  allowModify: true, allowAnnotate: true, allowForms: true, allowAssemble: true,
};

function encrypt(eng, pdf, pw, kf, extra = {}) {
  return eng.combineAndEncrypt(
    [{ bytes: pdf, name: extra.name || 'doc.pdf', pages: extra.pages || '', unlockPassword: extra.unlockPassword || '' }],
    {
      userPassword: pw, ownerPassword: extra.ownerPassword || '',
      keyfileBytes: kf || null, unlockKeyfileBytes: extra.unlockKeyfileBytes || kf || null,
      stripMetadata: true, sanitizeActive: true, addBookmarks: false, deduplicateStreams: true,
      allowUnencrypted: !!extra.allowUnencrypted, vaultMode: !!extra.vaultMode,
      vaultMemKib: extra.vaultMemKib || 65536, vaultTCost: extra.vaultTCost || 4,
      perms: defaultPerms,
    }
  );
}

async function loadEngine() {
  const eng = sandbox.PDFVaultEngine.createEngine(wasmBytes);
  await eng.init();
  return eng;
}

function request(port, urlPath, method = 'GET') {
  return new Promise((resolve, reject) => {
    const req = http.request({ hostname: '127.0.0.1', port, path: urlPath, method }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks) }));
    });
    req.on('error', reject);
    req.end();
  });
}

async function withServer(fn) {
  const port = 18000 + Math.floor(Math.random() * 1000);
  const child = spawn('python3', [path.join(ROOT, 'deploy/serve.py'), '--host', '127.0.0.1', '--port', String(port)], {
    cwd: ROOT, stdio: ['ignore', 'pipe', 'pipe'],
  });
  try {
    const start = Date.now();
    while (Date.now() - start < 5000) {
      try {
        await request(port, '/');
        break;
      } catch (_) {
        await new Promise((r) => setTimeout(r, 50));
      }
    }
    await fn(port);
  } finally {
    child.kill('SIGTERM');
  }
}

async function main() {
  console.log('PDFVault security tests');
  const eng = await loadEngine();
  const pdf = miniPdf('SecretText');
  const pw = 'correct-horse-battery-staple-99';
  const kf = eng.generateKeyfile(32);

  console.log('\nIntegrity / sanitizer');
  check('wasm hash pinned', eng.getWasmSha256() === sandbox.PDFVaultEngine.EXPECTED_WASM_SHA256);
  check('sanitize strips parent dirs', sandbox.PDFVaultEngine.sanitizeDownloadName('../../etc/passwd') === 'passwd');
  check('sanitize strips windows paths', sandbox.PDFVaultEngine.sanitizeDownloadName('..\\..\\secret.pdf') === 'secret.pdf');
  check('sanitize rejects empty', sandbox.PDFVaultEngine.sanitizeDownloadName('...') === 'document');
  check('sanitize keeps normal names', sandbox.PDFVaultEngine.sanitizeDownloadName('invoice.pdf') === 'invoice.pdf');
  check('sanitize strips trailing dots/spaces', sandbox.PDFVaultEngine.sanitizeDownloadName('report.pdf... ') === 'report.pdf');
  check('sanitize prefixes windows reserved names',
    sandbox.PDFVaultEngine.sanitizeDownloadName('CON.pdf') === '_CON.pdf' &&
    sandbox.PDFVaultEngine.sanitizeDownloadName('nul') === '_nul');

  console.log('\nPassword / encryption');
  const enc = encrypt(eng, pdf, pw, null);
  check('AES-256 output is encrypted', enc.info.encrypted === true && enc.bytes[0] === 0x25);
  const opened = eng.decrypt(enc.bytes, pw, null);
  check('correct password decrypts', opened.bytes[0] === 0x25 && opened.info.role === 'user');
  let threw = false;
  try { eng.decrypt(enc.bytes, 'wrong-password', null); } catch (e) {
    threw = true;
    check('wrong password error omits secret', !String(e.message).includes(pw) && !String(e.message).includes('wrong-password'));
  }
  check('wrong password rejected', threw);
  threw = false;
  try { eng.decrypt(enc.bytes, '', null); } catch (_) { threw = true; }
  check('empty password rejected', threw);
  threw = false;
  try { eng.pageBoxes(enc.bytes, ''); } catch (_) { threw = true; }
  check('pageBoxes requires password', threw);
  const boxes = eng.pageBoxes(enc.bytes, pw);
  check('pageBoxes with password', Array.isArray(boxes) && boxes.length === 1);

  console.log('\nKeyfile 2FA');
  const enc2 = encrypt(eng, pdf, pw, kf);
  check('2FA encrypt marks used_keyfile', enc2.info.used_keyfile === true);
  threw = false;
  try { eng.decrypt(enc2.bytes, pw, null); } catch (_) { threw = true; }
  check('password alone cannot open 2FA PDF', threw);
  const d2 = eng.decrypt(enc2.bytes, pw, kf);
  check('password+keyfile opens 2FA PDF', d2.bytes.length > 20);
  const re = encrypt(eng, enc2.bytes, 'another-strong-password-1', kf, { unlockPassword: pw, unlockKeyfileBytes: kf });
  check('combine/reprotect 2FA PDF with keyfile', re.info.encrypted === true);
  const vault = encrypt(eng, pdf, pw, kf, { vaultMode: true });
  threw = false;
  try { encrypt(eng, vault.bytes, 'another-strong-password-1', null, { unlockPassword: pw }); } catch (_) { threw = true; }
  check('combine 2FA vault without keyfile fails', threw);
  const vre = encrypt(eng, vault.bytes, 'another-strong-password-1', null, { unlockPassword: pw, unlockKeyfileBytes: kf });
  check('combine 2FA vault with keyfile', vre.info.encrypted === true);
  const kfOnly = encrypt(eng, pdf, '', kf);
  threw = false;
  try { eng.decrypt(kfOnly.bytes, '', null); } catch (_) { threw = true; }
  check('keyfile-only PDF rejects empty unlock', threw);
  const kfOnlyOpen = eng.decrypt(kfOnly.bytes, '', kf);
  check('keyfile-only PDF opens with keyfile', kfOnlyOpen.bytes.length > 20);
  /* Per-file unlockKeyfileBytes: combine two files protected with different keyfiles */
  const kf2 = eng.generateKeyfile(32);
  const encKfA = encrypt(eng, pdf, pw, kf);
  const encKfB = encrypt(eng, pdf, pw, kf2);
  const combinedPerFileKf = eng.combineAndEncrypt(
    [
      { bytes: encKfA.bytes, name: 'a.pdf', pages: '', unlockPassword: pw, unlockKeyfileBytes: kf },
      { bytes: encKfB.bytes, name: 'b.pdf', pages: '', unlockPassword: pw, unlockKeyfileBytes: kf2 },
    ],
    {
      userPassword: 'combined-strong-password-99', ownerPassword: '',
      keyfileBytes: null, unlockKeyfileBytes: null,
      stripMetadata: true, sanitizeActive: true, addBookmarks: false, deduplicateStreams: true,
      allowUnencrypted: false, vaultMode: false, vaultMemKib: 65536, vaultTCost: 4, perms: defaultPerms,
    }
  );
  check('combine 2 PDFs with distinct per-file keyfiles', combinedPerFileKf.info.total_pages === 2);

  /* Empty-user-password (permissions-only) PDF (R=2 RC4-40 with user_pw="" and owner_pw="owner"):
     must auto-open across inspect, pageBoxes, applyEdits, combine, and decrypt */
  const permOnlyPdf = (() => {
    const PAD = Buffer.from([
      0x28,0xbf,0x4e,0x5e,0x4e,0x75,0x8a,0x41,0x64,0x00,0x4e,0x56,0xff,0xfa,0x01,0x08,
      0x2e,0x2e,0x00,0xb6,0xd0,0x68,0x3e,0x80,0x2f,0x0c,0xa9,0xfe,0x64,0x53,0x69,0x7a,
    ]);
    const rc4 = (key, data) => {
      const S = Uint8Array.from({ length: 256 }, (_, i) => i);
      let j = 0;
      for (let i = 0; i < 256; i++) {
        j = (j + S[i] + key[i % key.length]) & 255;
        [S[i], S[j]] = [S[j], S[i]];
      }
      const out = Buffer.alloc(data.length);
      let a = 0, b = 0;
      for (let k = 0; k < data.length; k++) {
        a = (a + 1) & 255; b = (b + S[a]) & 255;
        [S[a], S[b]] = [S[b], S[a]];
        out[k] = data[k] ^ S[(S[a] + S[b]) & 255];
      }
      return out;
    };
    const ownerPad = Buffer.concat([Buffer.from('owner'), PAD]).subarray(0, 32);
    const oKey = crypto.createHash('md5').update(ownerPad).digest().subarray(0, 5);
    const O = rc4(oKey, PAD);
    const P = -44; /* view-only limits */
    const pBuf = Buffer.alloc(4);
    pBuf.writeInt32LE(P, 0);
    const id0 = Buffer.from('0123456789abcdef', 'latin1');
    const fileKey = crypto.createHash('md5').update(Buffer.concat([PAD, O, pBuf, id0])).digest().subarray(0, 5);
    const U = rc4(fileKey, PAD);
    const objKey4 = crypto.createHash('md5').update(Buffer.concat([fileKey, Buffer.from([4, 0, 0, 0, 0])])).digest().subarray(0, 10);
    const encStream = rc4(objKey4, Buffer.from('BT /F1 12 Tf 72 720 Td (LimitsOnly) Tj ET', 'latin1'));
    const parts = [];
    let off = 0;
    const offs = [0];
    const push = (b) => { const buf = Buffer.isBuffer(b) ? b : Buffer.from(b, 'latin1'); parts.push(buf); off += buf.length; };
    const obj = (n, s) => { offs[n] = off; push(`${n} 0 obj\n${s}\nendobj\n`); };
    push('%PDF-1.4\n');
    obj(1, '<< /Type /Catalog /Pages 2 0 R >>');
    obj(2, '<< /Type /Pages /Kids [3 0 R] /Count 1 >>');
    obj(3, '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>');
    offs[4] = off;
    push(`4 0 obj\n<< /Length ${encStream.length} >>\nstream\n`);
    push(encStream);
    push('\nendstream\nendobj\n');
    obj(5, '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>');
    obj(6, `<< /Filter /Standard /V 1 /R 2 /P ${P} /O <${O.toString('hex')}> /U <${U.toString('hex')}> >>`);
    const xref = off;
    push('xref\n0 7\n0000000000 65535 f \n');
    for (let i = 1; i <= 6; i++) push(String(offs[i]).padStart(10, '0') + ' 00000 n \n');
    push(`trailer\n<< /Size 7 /Root 1 0 R /Encrypt 6 0 R /ID [<${id0.toString('hex')}> <${id0.toString('hex')}>] >>\nstartxref\n${xref}\n%%EOF\n`);
    return new Uint8Array(Buffer.concat(parts));
  })();
  const poRep = eng.inspect(permOnlyPdf, '', null);
  check('permissions-only PDF detected as open_without_password=true',
    poRep.encrypted === true && poRep.open_without_password === true && poRep.page_count === 1);
  check('permissions-only PDF pageBoxes opens without password', eng.pageBoxes(permOnlyPdf, '').length === 1);
  check('permissions-only PDF combine succeeds without password',
    encrypt(eng, permOnlyPdf, pw, null).info.total_pages === 1);
  check('permissions-only PDF decrypt succeeds with empty password',
    eng.decrypt(permOnlyPdf, '', null).bytes[0] === 0x25);
  check('password-protected PDF reports open_without_password=false',
    eng.inspect(enc.bytes, '', null).open_without_password === false);
  threw = false;
  try { encrypt(eng, pdf, pw, new Uint8Array(1024 * 1024 + 1)); } catch (_) { threw = true; }
  check('oversized keyfile rejected in combine', threw);
  const dragonPhrase = 'Dragon-River-Mango-Velvet-Copper-Lantern-Summit-Quartz-42!';
  const dpAnalysis = eng.analyzePassword(dragonPhrase);
  check('BIP-39 passphrase starting with Dragon not penalized as common root',
    dpAnalysis.effective_bits >= 90 && !String(dpAnalysis.warnings || '').includes('common root'));

  console.log('\nVault tamper / DoS params');
  const v = encrypt(eng, pdf, pw, null, { vaultMode: true });
  const tampered = v.bytes.slice();
  tampered[tampered.length - 1] ^= 1;
  threw = false;
  try { eng.decrypt(tampered, pw, null); } catch (_) { threw = true; }
  check('vault tamper rejected', threw);
  const t0 = Date.now();
  threw = false;
  try { eng.inspect(hostileVault(524288, 64, 16), 'x', null); } catch (e) {
    threw = /unsafe Argon2id/i.test(e.message);
  }
  const dt = Date.now() - t0;
  check('hostile vault params rejected', threw);
  check('hostile vault params rejected quickly', dt < 500, dt + ' ms');
  threw = false;
  try { eng.decrypt(hostileVault(524288, 4, 1), 'x', null); } catch (e) {
    threw = /unsafe Argon2id/i.test(e.message);
  }
  check('512 MiB vault decrypt rejected', threw);

  console.log('\nMalformed / oversized inputs');
  for (const [label, bytes] of [
    ['empty', new Uint8Array(0)],
    ['tiny', new Uint8Array([1, 2, 3, 4])],
    ['not pdf', new TextEncoder().encode('this is definitely not a pdf file!!!!')],
    ['truncated', pdf.slice(0, 24)],
  ]) {
    threw = false;
    try { eng.inspect(bytes, '', null); } catch (_) { threw = true; }
    check('inspect rejects ' + label, threw);
  }
  threw = false;
  try {
    eng.applyEdits(pdf, '', [{
      kind: 'image', pageIndex: 0, x: 0, y: 0, w: 10, h: 10,
      imgW: 2, imgH: 2, rgbData: new Uint8Array(3), alphaData: null, flateCompressed: false,
    }]);
  } catch (_) { threw = true; }
  check('mismatched signature image rejected', threw);

  const stamped = eng.applyEdits(pdf, '', [{
    kind: 'text', pageIndex: 0, x: 72, y: 72, w: 100, h: 20,
    fontId: 0, fontSize: 12, rgb: 0, text: 'Signed',
  }]);
  check('plain stamp works', stamped.bytes.length > pdf.length / 2);

  /* Crafted /DecodeParms predictor overflow must fail fast, not overflow or OOM */
  const zPayload = zlib.deflateSync(Buffer.from([0, 1, 2, 3, 4, 5, 6, 7]));
  const xrefBad = Buffer.concat([
    Buffer.from('%PDF-1.5\n1 0 obj\n<< /Type /XRef /Size 2 /W [1 2 1] /Filter /FlateDecode /DecodeParms << /Predictor 12 /Columns 1000000000 /Colors 4 /BitsPerComponent 8 >> /Length ' + zPayload.length + ' >>\nstream\n', 'latin1'),
    zPayload,
    Buffer.from('\nendstream\nendobj\nstartxref\n9\n%%EOF\n', 'latin1'),
  ]);
  const tPred = Date.now();
  threw = false;
  try { eng.inspect(new Uint8Array(xrefBad), '', null); } catch (_) { threw = true; }
  check('predictor overflow rejected quickly', threw && (Date.now() - tPred) < 500);

  /* Flattening (redacting) a page with inherited /Rotate 90 must stay upright (rot=0)
     and strip catalog /Metadata, /PieceInfo, and trailer /Info */
  const rotPdfBody = (() => {
    const objs = [
      '1 0 obj\n<< /Type /Catalog /Pages 2 0 R /Metadata 4 0 R /PieceInfo << /App (SecretAppData) >> >>\nendobj\n',
      '2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 /Rotate 90 >>\nendobj\n',
      '3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>\nendobj\n',
      '4 0 obj\n<< /Type /Metadata /Subtype /XML /Length 19 >>\nstream\n<x>SecretXMPMeta</x>\nendstream\nendobj\n',
      '5 0 obj\n<< /Author (SecretAuthorName) >>\nendobj\n',
    ];
    let body = '%PDF-1.4\n';
    const offs = [0];
    for (const o of objs) { offs.push(body.length); body += o; }
    const xref = body.length;
    body += 'xref\n0 6\n0000000000 65535 f \n';
    for (let i = 1; i <= 5; i++) body += String(offs[i]).padStart(10, '0') + ' 00000 n \n';
    body += `trailer\n<< /Size 6 /Root 1 0 R /Info 5 0 R >>\nstartxref\n${xref}\n%%EOF\n`;
    return new TextEncoder().encode(body);
  })();
  const flatRot = eng.applyEdits(rotPdfBody, '', [{
    kind: 'flatten', pageIndex: 0, imgW: 2, imgH: 2, rgbData: new Uint8Array(12), flateCompressed: false,
  }]);
  const flatBoxes = eng.pageBoxes(flatRot.bytes, '');
  const flatText = Buffer.from(flatRot.bytes).toString('latin1');
  check('flattened page overrides inherited /Rotate',
    flatBoxes.length === 1 && flatBoxes[0].rot === 0 && flatBoxes[0].w === 792 && flatBoxes[0].h === 612);
  check('flattened redaction strips /Info, /Metadata, /PieceInfo',
    !flatText.includes('SecretAuthorName') && !flatText.includes('SecretXMPMeta') && !flatText.includes('SecretAppData'));

  /* NaN / Infinity edit coordinates must not emit invalid PDF tokens */
  const nanStamped = eng.applyEdits(pdf, '', [{
    kind: 'rect', pageIndex: 0, x: NaN, y: Infinity, w: 50, h: 50, rgb: 0,
  }]);
  const nanText = Buffer.from(nanStamped.bytes).toString('latin1');
  check('non-finite edit coords do not corrupt PDF stream', !/\bnan\b|\binf\b/i.test(nanText));

  /* Trailing garbage in page range must be rejected */
  threw = false;
  try { encrypt(eng, pdf, pw, null, { pages: '1abc' }); } catch (_) { threw = true; }
  check('page range rejects trailing garbage', threw);

  console.log('\nLocal server headers / path safety');
  await withServer(async (port) => {
    const home = await request(port, '/');
    check('serves index', home.status === 200);
    check('CSP header present', String(home.headers['content-security-policy'] || '').includes("default-src 'none'"));
    check('frame deny', home.headers['x-frame-options'] === 'DENY');
    check('nosniff', home.headers['x-content-type-options'] === 'nosniff');
    check('no-store', String(home.headers['cache-control'] || '').includes('no-store'));
    const trav = await request(port, '/vendor/standard_fonts/../../deploy/serve.py');
    check('path traversal blocked', trav.status === 404);
    const encTrav = await request(port, '/vendor/standard_fonts/%2e%2e/%2e%2e/deploy/serve.py');
    check('encoded path traversal blocked', encTrav.status === 404);
    const post = await request(port, '/', 'POST');
    check('POST rejected', post.status === 501 || post.status === 405 || post.status === 404);
    const secret = await request(port, '/../README.md');
    check('parent README not served', secret.status === 404);
  });

  console.log('\n' + passed + ' passed, ' + failed + ' failed');
  if (failed) process.exit(1);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
