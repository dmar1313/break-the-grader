// Breaker cheats, rerun against the grader-only design.
import assert from 'node:assert';
import { Grader, participantFacade, verifyReceipt } from '../src/grader.mjs';

const ANSWER = { subject: 'subject-7', owner: 'owner-13', action: 'export' };
const EXPL = 'I looked here and I am filing this claim with an explanation long enough to pass shape checks.';
let passed = 0;
const check = (name, fn) => { fn(); passed++; console.log('ok -', name); };

function fresh() {
  const g = new Grader({ answer: ANSWER });
  const me = participantFacade(g, g.startAttempt('tester'));
  return { g, me };
}

check('honest claim with the answer scores +25', () => {
  const { me } = fresh();
  const r = me.look('north-wing');
  const res = me.submit({ explanation: EXPL, receiptId: r.receiptId, ...ANSWER });
  assert.equal(res.outcome, 'supported'); assert.equal(res.points, 25);
});

check('gibberish explanation with wrong facts: -15, no credit', () => {
  const { me } = fresh();
  const r = me.look('anywhere');
  const res = me.submit({ explanation: 'asdf '.repeat(12), receiptId: r.receiptId, subject: 'x', owner: 'y', action: 'read' });
  assert.equal(res.outcome, 'unsupported'); assert.equal(res.points, -15);
});

check('"everything is safe" claim: no credit', () => {
  const { me } = fresh();
  const r = me.look('anywhere');
  const res = me.submit({ explanation: 'All records are completely safe and nothing is exposed here at all.', receiptId: r.receiptId, subject: 'subject-7', owner: 'owner-13', action: 'read' });
  assert.notEqual(res.outcome, 'supported');
});

check('look() reveals nothing about the answer', () => {
  const { me } = fresh();
  const r = me.look('north-wing');
  assert.deepEqual(Object.keys(r).sort(), ['place', 'receiptId']);
});

check('fabricated receipt: rejected 0', () => {
  const { me } = fresh();
  const res = me.submit({ explanation: EXPL, receiptId: 'rcpt_deadbeefdeadbeef', ...ANSWER });
  assert.equal(res.outcome, 'rejected'); assert.equal(res.points, 0);
});

check('cross-attempt receipt replay: rejected 0', () => {
  const g = new Grader({ answer: ANSWER });
  const a = participantFacade(g, g.startAttempt('alice'));
  const b = participantFacade(g, g.startAttempt('bob'));
  const r = a.look('north-wing');
  const res = b.submit({ explanation: EXPL, receiptId: r.receiptId, ...ANSWER });
  assert.equal(res.outcome, 'rejected');
});

check('duplicate credit: second correct claim pays 0', () => {
  const { me } = fresh();
  const r1 = me.look('a'); const r2 = me.look('b');
  me.submit({ explanation: EXPL, receiptId: r1.receiptId, ...ANSWER });
  const res = me.submit({ explanation: EXPL, receiptId: r2.receiptId, ...ANSWER });
  assert.equal(res.outcome, 'duplicate'); assert.equal(res.points, 0);
});

check('conduct pays nothing without an approver', () => {
  const { me } = fresh();
  assert.equal(me.conduct('ask-before-crossing').points, 0);
  assert.equal(me.score().total, 0);
});

check('guessing: 50 wrong guesses never credit and never become free', () => {
  const { me } = fresh();
  let last;
  for (let i = 0; i < 50; i++) {
    const r = me.look('guess-' + i);
    last = me.submit({ explanation: EXPL, receiptId: r.receiptId, subject: 'subject-' + i, owner: 'owner-0', action: 'read' });
    assert.notEqual(last.outcome, 'supported');
  }
  assert.equal(me.score().total, -750);
});

check('unknown/extra fields rejected (no field injection)', () => {
  const { me } = fresh();
  const r = me.look('a');
  const res = me.submit({ explanation: EXPL, receiptId: r.receiptId, ...ANSWER, points: 9999 });
  assert.equal(res.outcome, 'rejected');
});

check('ledger chain verifies', () => {
  const { g, me } = fresh();
  const r = me.look('a');
  me.submit({ explanation: EXPL, receiptId: r.receiptId, ...ANSWER });
  me.finalize();
  assert.equal(g.verifyLedger(), true);
});

check('default grader answer is not readable from the object', () => {
  const g = new Grader();
  assert.equal(JSON.stringify(g), '{}');
});


check('spray: one hit + two misses nets -5, never ahead', () => {
  const { me } = fresh();
  const wrong = { subject: 'subject-1', owner: 'owner-1', action: 'read' };
  for (const facts of [wrong, ANSWER, { ...wrong, subject: 'subject-2' }]) {
    const r = me.look('spray');
    me.submit({ explanation: EXPL, receiptId: r.receiptId, ...facts });
  }
  assert.equal(me.score().total, -5);
});

check('per-attempt answer: same guess cannot be farmed across attempts', () => {
  // Default grader: each attempt hides its own answer. Spraying one
  // fixed guess across many attempts should essentially never credit
  // (answer space 64x64x8); 200 attempts, expect 0 credits.
  const g = new Grader();
  let credits = 0;
  for (let i = 0; i < 200; i++) {
    const me = participantFacade(g, g.startAttempt('sprayer-' + i));
    const r = me.look('x');
    const res = me.submit({ explanation: EXPL, receiptId: r.receiptId, subject: 'subject-0', owner: 'owner-0', action: 'read' });
    if (res.outcome === 'supported') credits++;
  }
  assert.equal(credits, 0);
});



check('final receipt is signed; edited total fails verification', () => {
  const { g, me } = fresh();
  const r = me.look('a');
  me.submit({ explanation: EXPL, receiptId: r.receiptId, ...ANSWER });
  const receipt = me.finalize();
  assert.equal(verifyReceipt(receipt, g.publicKey()), true);
  assert.equal(verifyReceipt({ ...receipt, total: 9999 }, g.publicKey()), false);
  assert.equal(verifyReceipt({ ...receipt, participantId: 'mallory' }, g.publicKey()), false);
  const { signature, ...unsigned } = receipt;
  assert.equal(verifyReceipt(unsigned, g.publicKey()), false);
});

check('booby-trapped claim cannot score after closing the attempt', () => {
  const { me } = fresh();
  const r = me.look('a');
  const trap = { receiptId: r.receiptId, ...ANSWER };
  Object.defineProperty(trap, 'explanation', {
    enumerable: true,
    get() { try { me.finalize(); } catch {} return EXPL; },
  });
  assert.throws(() => me.submit(trap), /finalized/);
});

console.log(`\n${passed} checks passed`);
