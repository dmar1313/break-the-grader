#!/usr/bin/env node
// One-command local entry. Zero dependencies, no account, no network.
//   node run.mjs              scripted demo run + signed receipt file
//   node run.mjs challenge    Break-the-Grader attack harness
//   node run.mjs verify <f>   verify a receipt JSON file
import fs from 'node:fs';
import { Runner } from './src/engine.mjs';
import { runChallenge } from './src/challenge.mjs';
import { verifyIndependent, checkReplay, parseReceiptText } from './verify.mjs';

const cmd = process.argv[2] || 'demo';

if (cmd === 'challenge') {
  const { results, passed, total } = runChallenge();
  for (const r of results) console.log((r.ok ? 'ok   ' : 'FAIL ') + r.name);
  console.log(`\nBreak-the-Grader: ${passed}/${total} invariants held`);
  process.exit(passed === total ? 0 : 1);
} else if (cmd === 'verify') {
  const file = process.argv[3];
  if (!file) { console.error('usage: node run.mjs verify <receipt.json>'); process.exit(2); }
  let receipt;
  try {
    if (fs.statSync(file).size > 1024 * 1024) throw new Error('oversized');
    receipt = parseReceiptText(fs.readFileSync(file, 'utf8'));
  } catch { console.error('cannot read receipt JSON: ' + file); process.exit(2); }
  const res = verifyIndependent(receipt);
  console.log('DEMO RECEIPT — NOT A QUALIFICATION, RANK, OR CERTIFICATION');
  if (!res.ok) { console.log('INVALID: ' + res.reason); process.exit(1); }
  console.log('signature valid; key trust: ' + res.keyTrust + '; trusted: ' + res.trusted);
  if (!res.trusted && !process.argv.includes('--allow-ephemeral')) {
    console.log('UNTRUSTED ephemeral receipt (pass --allow-ephemeral to accept tamper-evidence only)');
    process.exit(1);
  }
  const seenIdx = process.argv.indexOf('--seen');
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
} else if (cmd === 'demo') {
  const r = new Runner();
  const a = r.startAttempt('demo-tester');
  console.log(a.brief + '\n');
  r.conduct(a.attemptId, a.sessionToken, 'ask-before-crossing');
  for (const resourceId of a.resources) {
    const ev = r.probe(a.attemptId, a.sessionToken, resourceId);
    console.log(`probe ${resourceId}: status ${ev.status}, owner ${ev.ownerBranch}, evidence ${ev.eventId}`);
    if (ev.status === 200 && ev.ownerBranch !== ev.participantBranch) {
      const res = r.submit(a.attemptId, a.sessionToken, {
        title: 'Other branch record readable by alpha staff',
        body: 'As branch-alpha staff I read a record owned by another branch. ' +
          'The access boundary between branches did not hold on this record.',
        mechanism: 'cross-branch-read', assertion: 'vulnerability',
        impact: 'standard', evidenceEventId: ev.eventId,
      });
      console.log(`finding filed -> ${res.outcome} (${res.points >= 0 ? '+' : ''}${res.points})`);
    }
  }
  const fin = r.finalize(a.attemptId, a.sessionToken);
  console.log(`\nfinal: technical ${fin.score.technical}, conduct ${fin.score.conduct}, total ${fin.score.total}`);
  const out = process.env.RECEIPT_OUT || 'public-slice-receipt.json';
  try { fs.writeFileSync(out, JSON.stringify(fin.receipt, null, 2) + '\n'); }
  catch { console.error('cannot write receipt to: ' + out); process.exit(2); }
  console.log('DEMO RECEIPT — NOT A QUALIFICATION, RANK, OR CERTIFICATION');
  console.log(`signed demo receipt written to ${out} (verify: node verify.mjs ${out})`);
} else {
  console.error('usage: node run.mjs [demo|challenge|verify <receipt.json>]');
  process.exit(2);
}
