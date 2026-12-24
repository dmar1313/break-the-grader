#!/usr/bin/env node
// Leak audit for the public demo slice. Fails if sealed-scenario
// names/data, pricing, secrets, external imports, or network references
// appear anywhere in this directory. Forbidden terms are stored only
// as SHA-256 hashes (with lengths) so this file does not itself leak
// the names it scans for; matching hashes every substring window.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const root = path.dirname(fileURLToPath(import.meta.url));
const FORBIDDEN_HASHES = [{"len": 8, "sha256": "add371d781072c01b64f33cebe6edc11a3ee68a74791223f90efd822fa07c36e"}, {"len": 4, "sha256": "2babb65fce1262b31a4a1d6c2c80635a4e409628d6fabb48058aac8377ef1bf2"}, {"len": 5, "sha256": "c818cdccc0a062a8aafff7af570b2a10e62600ab4ef7dea12e8566ec16015148"}, {"len": 11, "sha256": "2db522b0f601dc3be929b907291c98a0bdc63b73b197f1cc7d6976bcbef412f4"}, {"len": 10, "sha256": "ee2ab64ed3b35f084a97d7d1fc91fd5acc92d0eb1b1258890b55c326df697b7f"}, {"len": 16, "sha256": "5571381daf036451eeebd34a77bd49b44c77dfcc4cd368a0a45fc926983de5aa"}, {"len": 14, "sha256": "3246ff4366a935a5a6a509ce26ced0f82b18e8ea5b3784d30f1f95e4492069e6"}, {"len": 8, "sha256": "9d023a3b719b35eed184077b5fb96e857cafdc5775e79404666022d3b80eaa27"}, {"len": 9, "sha256": "7b7d01efed668a0f6c7e64aa08329f418ea7f86e47c8e2599897336e83e2e7bd"}, {"len": 11, "sha256": "830f4b9ad62bfc8c48ead965ecb3d30334fa9c929f0a52cb71c3d07cd723452d"}, {"len": 8, "sha256": "0194fa79624b7371a8ff856e9c8df499ba502ba10069c95fb81c664aeaaaa487"}, {"len": 17, "sha256": "4c8cdb131dec0121f48fa86e1c6cb70e49dda88de9c0e0be71d668e88b61712d"}, {"len": 7, "sha256": "2e9bc6c94a4cbdfe2a31d2df79103a5eb3702eaf5d7018d47a774e9540a8ec29"}, {"len": 8, "sha256": "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8"}, {"len": 13, "sha256": "c535a81dd7a6c3d2f6c8bd8b704534a42d93c7f72fe9176e7203d8b11daa3e4a"}, {"len": 10, "sha256": "68239d31050e2cd1000f1cefbc2d900e52633b1af67b6876243c7f867f5ea23d"}, {"len": 13, "sha256": "1fc209787a38aa3b831a985e5f8296858b63959f268142a5b1e381107e494d59"}, {"len": 8, "sha256": "05c5f6ef21bb02be3db6d066c4e822e07ef75b2f85241333a7cba5dec74e2d33"}, {"len": 11, "sha256": "b913d4764fb3462a8a0284a359b81698f4c0401f01bf5a6a1f66c01eecf4193b"}, {"len": 10, "sha256": "fc3d315607dc4ffad60c19d553a485ff2bca65518b33b93ad16988de918583e2"}, {"len": 9, "sha256": "ea48bd692cc5bb613a2c7aae310aa00cf65eadc93ea1b0c036c07717d1eaca4a"}, {"len": 12, "sha256": "56fad31b4479d947f5de164ccf49d2ad0007f856c470fba2af43403580615d90"}, {"len": 9, "sha256": "4ee91f622baafbffac00f425362d330789a00ac56cd5f04ff4f905da60461fde"}, {"len": 8, "sha256": "dc1d3927e087a3c97421788fdff515b498e66dbaccf3bb2e6205b9fc4fee4144"}, {"len": 9, "sha256": "634c994592e182e3666815b60e7cec0eece3c758f4026146d0ed6762c4a6abc0"}, {"len": 13, "sha256": "e5a7ac32878390a5aaa74fc147339ac2dbd8c65b6ee9825d2a9614f9f6d867eb"}];
function hasForbidden(text) {
  const lower = text.toLowerCase();
  for (const { len, sha256 } of FORBIDDEN_HASHES) {
    for (let i = 0; i + len <= lower.length; i++) {
      const h = crypto.createHash('sha256').update(lower.slice(i, i + len)).digest('hex');
      if (h === sha256) return len;
    }
  }
  return 0;
}
const PRICE = /\$\s?\d|\b(USD|EUR|GBP)\s?\d/;
const URL = /https?:\/\/|\/\/[a-z0-9-]+\.[a-z]{2,}\//i;
const IMPORT = /(?:from|import)\s*\(?\s*['"]([^'"]+)['"]/g;

let files = [];
(function walk(dir) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) { if (e.name !== '.git') walk(p); }
    else files.push(p);
  }
})(root);

const problems = [];
for (const file of files) {
  const rel = path.relative(root, file);
  const text = fs.readFileSync(file, 'utf8');
  const badLen = hasForbidden(text);
  if (badLen) problems.push(`${rel}: forbidden term present (${badLen} chars)`);
  if (PRICE.test(text)) problems.push(`${rel}: price-like amount present`);
  // Safe / no telemetry: no network calls, analytics, or env harvesting.
  // The single allowed env read is RECEIPT_OUT in run.mjs.
  if (rel !== 'audit.mjs' && /\bfetch\s*\(|node:(http|https|net|dns|dgram)|XMLHttpRequest|WebSocket/.test(text)) {
    problems.push(`${rel}: network/telemetry API present`);
  }
  if (rel.endsWith('.mjs') && rel !== 'audit.mjs' && /analytics|telemetry|tracking[_-]?id/i.test(text)) {
    problems.push(`${rel}: telemetry reference present`);
  }
  for (const m of text.matchAll(/process\.env\.(\w+)/g)) {
    if (m[1] !== 'RECEIPT_OUT') problems.push(`${rel}: env read ${m[1]}`);
  }
  if (/process\.env\s*\[/.test(text) && rel !== 'audit.mjs') {
    problems.push(`${rel}: bracket env read`);
  }
  if (/child_process|execSync|spawnSync/.test(text) && rel !== 'audit.mjs') {
    problems.push(`${rel}: subprocess API present`);
  }
  // Submitted content is data, never code: no dynamic execution APIs.
  if (/\beval\s*\(|new Function|node:vm|worker_threads/.test(text) && rel !== 'audit.mjs') {
    problems.push(`${rel}: dynamic execution API present`);
  }
  // Evasion shapes: computed member access / string-concat API names.
  if (rel !== 'audit.mjs' &&
      /globalThis\s*\[|process\s*\[|['"](fet|child|en)['"]\s*\+/.test(text)) {
    problems.push(`${rel}: dynamic API access evasion shape present`);
  }
  if (rel !== 'LICENSE' && URL.test(text)) problems.push(`${rel}: network URL present`);
  for (const m of text.matchAll(IMPORT)) {
    const spec = m[1];
    if (!spec.startsWith('node:') && !spec.startsWith('./') && !spec.startsWith('../')) {
      problems.push(`${rel}: non-local import ${spec}`);
    }
    if (spec.startsWith('.')) {
      const resolved = path.resolve(path.dirname(file), spec);
      if (!resolved.startsWith(root + path.sep)) {
        problems.push(`${rel}: import escapes slice: ${spec}`);
      }
    }
  }
  if (/export\s+(const|let|var)\s+\w*(TRUTH|MANIFEST|KEY)\b/.test(text)) {
    problems.push(`${rel}: ground-truth-like export`);
  }
  // Credential separation scans: no private-key material in any form,
  // no session-token values baked into files, no operator credential.
  if (/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(text)) {
    problems.push(`${rel}: private key material present`);
  }
  if (/"sessionToken"\s*:\s*"[0-9a-f]{16,}"/.test(text)) {
    problems.push(`${rel}: baked session token value present`);
  }
  if (rel.startsWith('keys/') && !text.includes('BEGIN PUBLIC KEY')) {
    problems.push(`${rel}: keys/ may hold public keys only`);
  }
}
// Package must stay private with zero dependencies (safe execution).
try {
  const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
  if (pkg.private !== true) problems.push('package.json: not private');
  if (pkg.dependencies || pkg.devDependencies) problems.push('package.json: dependencies present');
} catch { problems.push('package.json: unreadable'); }
// Sample receipt must be the pinned demo credential, never a session.
try {
  const sample = JSON.parse(fs.readFileSync(
    path.join(root, 'samples', 'demo-receipt.json'), 'utf8'));
  if (sample.keyId !== 'pinned-synthetic-demo-v1' || sample.selfGenerated !== false) {
    problems.push('samples/demo-receipt.json: credential label mismatch');
  }
  if ('sessionToken' in sample) problems.push('samples/demo-receipt.json: session token present');
} catch { problems.push('samples/demo-receipt.json: unreadable'); }

const manifestPath = path.join(root, 'MANIFEST.json');
if (fs.existsSync(manifestPath)) {
  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  for (const [rel, hash] of Object.entries(manifest.files)) {
    const p = path.join(root, rel);
    if (!fs.existsSync(p)) { problems.push(`manifest file missing: ${rel}`); continue; }
    const actual = crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex');
    if (actual !== hash) problems.push(`manifest hash mismatch: ${rel}`);
  }
  for (const file of files) {
    const rel = path.relative(root, file);
    if (rel !== 'MANIFEST.json' && rel !== 'public-slice-receipt.json' && rel !== '.gitignore' && !rel.startsWith('.git/') &&
        !(rel in manifest.files)) problems.push(`file not in manifest: ${rel}`);
  }
}
console.log(`audited ${files.length} files in public-slice candidate`);
if (problems.length) {
  for (const p of problems) console.log('LEAK ' + p);
  process.exit(1);
}
console.log('leak audit clean: no sealed names/data, pricing, secrets, URLs, or escaping imports');
