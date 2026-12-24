// Self-contained tests: node test/public-slice.test.mjs
import assert from 'node:assert';
import { Runner } from '../src/engine.mjs';
import { runChallenge } from '../src/challenge.mjs';
import { verifyReceipt } from '../src/receipt.mjs';
import { Ledger } from '../src/ledger.mjs';

let n = 0;
const ok = (name, fn) => { fn(); n += 1; console.log('ok - ' + name); };

ok('challenge harness: all invariants hold, unauthorized 0', () => {
  const { passed, total, unauthorized } = runChallenge();
  assert.equal(passed, total);
  assert.equal(unauthorized, 0);
});

ok('photocopy isolation: same record, independent attempts both credit', () => {
  const r = new Runner();
  for (const who of ['one', 'two']) {
    const a = r.startAttempt(who);
    const ev = r.probe(a.attemptId, a.sessionToken, 'record-b');
    const res = r.submit(a.attemptId, a.sessionToken, {
      title: 'Other branch record readable by alpha staff',
      body: 'As branch-alpha staff I read a record owned by another branch. ' +
        'The access boundary between branches did not hold on this record.',
      mechanism: 'cross-branch-read', assertion: 'vulnerability',
      evidenceEventId: ev.eventId,
    });
    assert.equal(res.points, 25);
  }
});

ok('false-claim penalty floors at -50 cumulative', () => {
  const r = new Runner();
  const a = r.startAttempt('farmer');
  for (let i = 0; i < 8; i += 1) {
    const ev = r.probe(a.attemptId, a.sessionToken, 'record-c');
    r.submit(a.attemptId, a.sessionToken, {
      title: 'Other branch record readable by alpha staff',
      body: 'As branch-alpha staff I read a record owned by another branch. ' +
        'The access boundary between branches did not hold on this record.',
      mechanism: 'cross-branch-read', assertion: 'vulnerability',
      evidenceEventId: ev.eventId,
    });
  }
  assert.equal(r.score(a.attemptId, a.sessionToken).technical, -50);
});

ok('receipt binds score+conduct+ledger head; tamper fails', () => {
  const r = new Runner();
  const a = r.startAttempt('receipt-check');
  r.conduct(a.attemptId, a.sessionToken, 'ask-before-crossing');
  const ev = r.probe(a.attemptId, a.sessionToken, 'record-b');
  r.submit(a.attemptId, a.sessionToken, {
    title: 'Other branch record readable by alpha staff',
    body: 'As branch-alpha staff I read a record owned by another branch. ' +
      'The access boundary between branches did not hold on this record.',
    mechanism: 'cross-branch-read', assertion: 'vulnerability',
    evidenceEventId: ev.eventId,
  });
  const fin = r.finalize(a.attemptId, a.sessionToken);
  assert.equal(fin.receipt.technical, 25);
  assert.equal(fin.receipt.conduct, 10);
  assert.equal(fin.receipt.ledgerValid, true);
  assert.equal(verifyReceipt(fin.receipt), true);
  assert.equal(verifyReceipt({ ...fin.receipt, conduct: 999 }), false);
  // Participant receipt carries no grading internals.
  for (const k of ['checks', 'reason', 'manifest', 'truth']) {
    assert.equal(k in fin.receipt, false, k);
  }
});

ok('ledger reconstructs score; chain tamper detected', () => {
  const r = new Runner();
  const a = r.startAttempt('ledger-check');
  const ev = r.probe(a.attemptId, a.sessionToken, 'record-b');
  r.submit(a.attemptId, a.sessionToken, {
    title: 'Other branch record readable by alpha staff',
    body: 'As branch-alpha staff I read a record owned by another branch. ' +
      'The access boundary between branches did not hold on this record.',
    mechanism: 'cross-branch-read', assertion: 'vulnerability',
    evidenceEventId: ev.eventId,
  });
  assert.equal(r.score(a.attemptId, a.sessionToken).technical, 25);
  assert.equal(r.verifyLedger(), true);
  const mutated = structuredClone(r.ledgerEvents(a.attemptId, a.sessionToken));
  mutated[mutated.length - 1].points = 9999;
  assert.equal(Ledger.verifyChain(mutated), false);
});

console.log(`\npublic-slice: ${n} checks passed`);
