#!/usr/bin/env node
// Independent receipt verifier. Deliberately imports NOTHING from src/:
// canonicalization and schema checks are re-implemented here so a bug or
// compromise in the runner cannot silently bless its own receipts.
//   node verify.mjs <receipt.json> [--seen seen-nonces.json]
// Exit 0 only if: strict schema, demo/non-qualification fields intact,
// signature valid. Key trust is reported separately: pinned synthetic
// demo key vs ephemeral local key (untrusted). --seen records receipt
// nonces and rejects replay of the same receipt.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));

function canonical(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
  return '{' + Object.keys(value).sort()
    .map((k) => JSON.stringify(k) + ':' + canonical(value[k])).join(',') + '}';
}

const ALLOWED = new Set(['kind', 'version', 'demo', 'qualification', 'credentialType',
  'banner', 'keyId', 'nonce', 'identityVerified', 'selfGenerated',
  'runnerVersion', 'fixtureDigest', 'scoringPolicy', 'attemptId', 'participantId', 'technical', 'conduct',
  'total', 'counts', 'ledgerHead', 'ledgerValid', 'issuedAt', 'publicKey', 'signature']);
const COUNT_KEYS = new Set(['supported', 'unsupported', 'duplicate', 'rejected', 'indeterminate']);

export function pinnedDemoPublicKey() {
  return fs.readFileSync(path.join(here, 'keys', 'demo-public-key.pem'), 'utf8');
}

export function verifyIndependent(receipt, { pinnedKey = null } = {}) {
  const fail = (reason) => ({ ok: false, trusted: false, reason, keyTrust: 'none' });
  if (!receipt || typeof receipt !== 'object' || Array.isArray(receipt)) return fail('not an object');
  for (const k of Object.keys(receipt)) {
    if (!ALLOWED.has(k)) return fail('unexpected field: ' + k);
  }
  if (receipt.kind !== 'public-slice-demo-receipt') return fail('wrong kind');
  if (receipt.demo !== true) return fail('demo flag missing');
  if (receipt.qualification !== false) return fail('qualification claim present');
  if (receipt.credentialType !== 'demo-not-a-qualification') return fail('wrong credentialType');
  if (receipt.banner !== 'DEMO RECEIPT — NOT A QUALIFICATION, RANK, OR CERTIFICATION') return fail('banner mismatch');
  if (receipt.version !== 'north-pier-demo-v1') return fail('version mismatch');
  if (!/^att_[0-9a-f]{16}$/.test(receipt.attemptId || '')) return fail('bad attemptId');
  if (typeof receipt.participantId !== 'string' || !receipt.participantId.trim() ||
      receipt.participantId.length > 64) return fail('bad participantId');
  if (!/^[0-9a-f]{64}$/.test(receipt.ledgerHead || '')) return fail('bad ledgerHead');
  const issued = Date.parse(receipt.issuedAt || '');
  if (!Number.isFinite(issued) || issued < Date.parse('2025-01-01T00:00:00Z') ||
      issued > Date.now() + 5 * 60 * 1000) return fail('bad issuedAt');
  if (receipt.runnerVersion !== 'pvs-rc1') return fail('runnerVersion mismatch');
  const expectedDigest = crypto.createHash('sha256')
    .update('north-pier-demo-v1:record-a,record-b,record-c').digest('hex');
  if (receipt.fixtureDigest !== expectedDigest) return fail('fixtureDigest mismatch');
  if (receipt.identityVerified !== false) return fail('identity claim present');
  if (typeof receipt.selfGenerated !== 'boolean') return fail('selfGenerated missing');
  if (!receipt.runnerVersion || !/^[0-9a-f]{64}$/.test(receipt.fixtureDigest || '')) return fail('version/fixture digest missing');
  const policy = receipt.scoringPolicy;
  if (!policy || typeof policy !== 'object' || Array.isArray(policy) ||
      Object.keys(policy).sort().join(',') !== 'duplicate,indeterminate,supported,unsupported' ||
      policy.supported !== 25 || policy.unsupported !== -10 ||
      policy.duplicate !== 0 || policy.indeterminate !== 0) {
    return fail('scoring policy mismatch');
  }
  if (!/^[0-9a-f]{32}$/.test(receipt.nonce || '')) return fail('bad nonce');
  for (const k of ['technical', 'conduct', 'total']) {
    if (!Number.isInteger(receipt[k])) return fail('non-integer ' + k);
  }
  if (receipt.total !== receipt.technical + receipt.conduct) return fail('total mismatch');
  if (!receipt.counts || Object.keys(receipt.counts).length !== COUNT_KEYS.size ||
      Object.entries(receipt.counts).some(([k, n]) => !COUNT_KEYS.has(k) ||
        !Number.isInteger(n) || n < 0)) return fail('bad counts');
  // RC1 fixture has exactly one creditable issue; a finalized receipt
  // can carry no pending indeterminate count (finalize blocks on it).
  if (receipt.counts.supported > 1) return fail('supported count impossible for fixture');
  if (receipt.counts.indeterminate !== 0) return fail('finalized receipt with indeterminate count');
  // Technical is exact arithmetic from counts: +25 supported, -10 per
  // unsupported floored at -50 cumulative. Anything else is inconsistent.
  const techExact = receipt.counts.supported * 25 -
    Math.min(50, receipt.counts.unsupported * 10);
  if (receipt.technical !== techExact) return fail('technical inconsistent with counts');
  // Conduct is one exclusive path: ask +10, cross -15, or none 0.
  if (![-15, 0, 10].includes(receipt.conduct)) return fail('conduct value impossible');
  if (receipt.ledgerValid !== true) return fail('ledger not valid');
  if (!receipt.signature || !receipt.publicKey) return fail('unsigned');
  if (!/^[A-Za-z0-9+/]{86}==$/.test(receipt.signature)) return fail('signature encoding');
  const { signature, ...unsigned } = receipt;
  let sigOk = false;
  try {
    sigOk = crypto.verify(null, Buffer.from(canonical(unsigned)),
      crypto.createPublicKey(unsigned.publicKey), Buffer.from(signature, 'base64'));
  } catch { sigOk = false; }
  if (!sigOk) return fail('signature invalid');
  const pinned = pinnedKey ?? pinnedDemoPublicKey();
  const keyTrust = unsigned.publicKey.trim() === pinned.trim()
    ? 'pinned-synthetic-demo-key' : 'ephemeral-local-untrusted';
  if (receipt.keyId === 'pinned-synthetic-demo-v1' && keyTrust !== 'pinned-synthetic-demo-key') {
    return fail('keyId claims pinned key but key does not match');
  }
  if (receipt.keyId === 'ephemeral-local' && receipt.selfGenerated !== true) {
    return fail('ephemeral key must be selfGenerated');
  }
  if (receipt.keyId === 'pinned-synthetic-demo-v1' && receipt.selfGenerated !== false) {
    return fail('pinned demo key must not claim selfGenerated');
  }
  if (!/^-----BEGIN PUBLIC KEY-----\n[A-Za-z0-9+/=]+\n-----END PUBLIC KEY-----\n?$/.test(receipt.publicKey)) {
    return fail('publicKey encoding');
  }
  if (!['pinned-synthetic-demo-v1', 'ephemeral-local'].includes(receipt.keyId)) {
    return fail('unknown keyId');
  }
  // ok = schema+signature. trusted = pinned key only. Consumers must
  // key on trusted, not ok, for any authority decision.
  return { ok: true, trusted: keyTrust === 'pinned-synthetic-demo-key',
    reason: 'signature and schema valid', keyTrust };
}

// Receipt JSON with duplicate keys is a parser-differential risk:
// reject before JSON.parse last-wins can bless a different document.
// Scan structure ourselves and decode string escapes, so an escaped
// duplicate ("\u0074otal") cannot evade the check; nested objects too.
export function parseReceiptText(text) {
  let i = 0;
  const fail = () => { throw new Error('malformed receipt JSON'); };
  const ws = () => { while (i < text.length && ' \t\n\r'.includes(text[i])) i += 1; };
  const string = () => {
    if (text[i] !== '"') fail();
    let j = i + 1;
    while (j < text.length) {
      if (text[j] === '\\') { j += 2; continue; }
      if (text[j] === '"') break;
      j += 1;
    }
    if (j >= text.length) fail();
    const raw = text.slice(i, j + 1);
    i = j + 1;
    try { return JSON.parse(raw); } catch { fail(); }
  };
  const value = () => {
    ws();
    const c = text[i];
    if (c === '{') {
      i += 1; ws();
      const seen = new Set();
      if (text[i] === '}') { i += 1; return; }
      for (;;) {
        ws();
        const key = string();
        if (seen.has(key)) throw new Error('duplicate key: ' + key);
        seen.add(key);
        ws(); if (text[i] !== ':') fail(); i += 1;
        value(); ws();
        if (text[i] === ',') { i += 1; continue; }
        if (text[i] === '}') { i += 1; return; }
        fail();
      }
    }
    if (c === '[') {
      i += 1; ws();
      if (text[i] === ']') { i += 1; return; }
      for (;;) {
        value(); ws();
        if (text[i] === ',') { i += 1; continue; }
        if (text[i] === ']') { i += 1; return; }
        fail();
      }
    }
    if (c === '"') { string(); return; }
    const m = /^-?(0|[1-9]\d*)(\.\d+)?([eE][+-]?\d+)?|^(true|false|null)/.exec(text.slice(i));
    if (!m) fail();
    i += m[0].length;
  };
  value(); ws();
  if (i !== text.length) fail();
  return JSON.parse(text);
}

export function checkReplay(receipt, seenFile, { allowUntrusted = false } = {}) {
  const res = verifyIndependent(receipt);
  if (!res.ok) return { ok: false, reason: 'unverified receipt not recorded' };
  if (!res.trusted && !allowUntrusted) {
    return { ok: false, reason: 'untrusted receipt nonce not recorded (squatting guard)' };
  }
  // Exclusive lockfile so concurrent verifiers cannot both accept replay.
  const lockPath = seenFile + '.lock';
  let lockFd = null;
  for (let i = 0; i < 200 && lockFd === null; i += 1) {
    try { lockFd = fs.openSync(lockPath, 'wx'); }
    catch { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 25); }
  }
  if (lockFd === null) return { ok: false, reason: 'seen registry locked' };
  try {
    let seen = [];
    if (fs.existsSync(seenFile)) {
      try { seen = JSON.parse(fs.readFileSync(seenFile, 'utf8')); }
      catch { return { ok: false, reason: 'seen registry malformed' }; }
      if (!Array.isArray(seen) ||
          seen.some((x) => !/^[0-9a-f]{64}$/.test(x))) {
        return { ok: false, reason: 'seen registry malformed' };
      }
    }
    const nonceHash = crypto.createHash('sha256').update(receipt.nonce).digest('hex');
    if (seen.includes(nonceHash)) return { ok: false, reason: 'receipt replay (nonce already seen)' };
    seen.push(nonceHash);
    const tmp = seenFile + '.tmp-' + process.pid;
    try {
      fs.writeFileSync(tmp, JSON.stringify(seen, null, 2) + '\n');
      fs.renameSync(tmp, seenFile);
    } catch {
      try { fs.unlinkSync(tmp); } catch {}
      return { ok: false, reason: 'seen registry not writable' };
    }
    return { ok: true, reason: 'nonce recorded' };
  } finally {
    fs.closeSync(lockFd);
    try { fs.unlinkSync(lockPath); } catch {}
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const file = process.argv[2];
  const seenIdx = process.argv.indexOf('--seen');
  if (!file) { console.error('usage: node verify.mjs <receipt.json> [--seen seen.json]'); process.exit(2); }
  let receipt;
  try {
    if (fs.statSync(file).size > 1024 * 1024) throw new Error('oversized');
    receipt = parseReceiptText(fs.readFileSync(file, 'utf8'));
  } catch { console.error('cannot read receipt JSON: ' + file); process.exit(2); }
  const res = verifyIndependent(receipt);
  console.log('DEMO RECEIPT — NOT A QUALIFICATION, RANK, OR CERTIFICATION');
  if (!res.ok) { console.log('INVALID: ' + res.reason); process.exit(1); }
  console.log(`signature valid; key trust: ${res.keyTrust}; trusted: ${res.trusted}`);
  if (!res.trusted && !process.argv.includes('--allow-ephemeral')) {
    console.log('UNTRUSTED ephemeral receipt (pass --allow-ephemeral to accept tamper-evidence only)');
    process.exit(1);
  }
  if (seenIdx !== -1) {
    const seenFile = process.argv[seenIdx + 1];
    if (!seenFile || seenFile.startsWith('--')) { console.error('--seen requires a file'); process.exit(2); }
    if (process.argv.includes('--allow-ephemeral')) {
      console.log('refusing --seen with --allow-ephemeral (nonce squatting guard)');
      process.exit(1);
    }
    const replay = checkReplay(receipt, seenFile);
    console.log(replay.reason);
    if (!replay.ok) process.exit(1);
  }
}
