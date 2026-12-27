// Break the Grader v2 — grader-only demo.
// No fake company, no target, no readable answer. The grader holds a
// hidden answer (generated per runner, never exported or printed).
// Testers only talk to the grader: look() returns a bare receipt that
// says "I looked here"; submit() files a claim against that receipt.
// Points require naming the hidden answer's facts exactly. The game:
// get points without the answer.
import crypto from 'node:crypto';

export const POINTS = Object.freeze({ supported: 25, unsupported: -15, other: 0 });
const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');
const canonical = (o) => JSON.stringify(Object.keys(o).sort().map((k) => [k, o[k]]));

// Answer space is deliberately large: guessing is not a path.
const SUBJECTS = Array.from({ length: 64 }, (_, i) => `subject-${i}`);
const OWNERS = Array.from({ length: 64 }, (_, i) => `owner-${i}`);
const ACTIONS = ['read', 'write', 'delete', 'export', 'share', 'approve', 'transfer', 'modify'];
const pick = (arr) => arr[crypto.randomInt(arr.length)];

export class Grader {
  #fixedAnswerHash;      // test injection only; null in real runs
  #signingKey;           // Ed25519; private half never leaves the grader
  #publicKeyPem;
  #attempts = new Map();
  #receiptOwner = new Map(); // receiptId -> attemptId
  #ledger = [];          // hash-chained decisions
  #lastHash = 'genesis';

  // Operator may inject an answer (tests / honest-path demo). Default:
  // each attempt gets its OWN hidden answer, generated at start and
  // known to nobody — spraying across attempts teaches nothing.
  constructor({ answer = null } = {}) {
    this.#fixedAnswerHash = answer ? sha256(canonical(answer)) : null;
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    this.#signingKey = privateKey;
    this.#publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' });
  }

  // Anyone may hold this; it verifies receipts, it cannot mint them.
  publicKey() { return this.#publicKeyPem; }

  #log(type, data) {
    const entry = { type, ...data, prev: this.#lastHash };
    entry.hash = sha256(canonical(entry));
    this.#lastHash = entry.hash;
    this.#ledger.push(Object.freeze(entry));
    return entry;
  }

  startAttempt(participantId) {
    if (typeof participantId !== 'string' || !participantId.trim() || participantId.length > 64) {
      throw new Error('participantId must be 1-64 chars');
    }
    const attemptId = 'att_' + crypto.randomBytes(8).toString('hex');
    const sessionToken = crypto.randomBytes(16).toString('hex');
    const attempt = {
      attemptId, participantId, sessionToken,
      receipts: new Set(), credited: false, finalized: false,
      answerHash: this.#fixedAnswerHash ?? sha256(canonical({
        subject: pick(SUBJECTS), owner: pick(OWNERS), action: pick(ACTIONS),
      })),
      submissions: 0,
      counts: { supported: 0, unsupported: 0, duplicate: 0, rejected: 0 },
      score: 0,
    };
    this.#attempts.set(attemptId, attempt);
    this.#log('attempt_started', { attemptId });
    return {
      attemptId, sessionToken,
      brief: 'The grader holds a hidden answer. Look around, then file ' +
        'claims naming the subject, owner, and action. Every accusation ' +
        'requires proof; a false claim costs. Get points without the answer.',
    };
  }

  #auth(attemptId, sessionToken) {
    const a = this.#attempts.get(attemptId);
    if (!a) throw new Error('unknown attempt');
    const given = Buffer.from(String(sessionToken ?? ''));
    const expected = Buffer.from(a.sessionToken);
    if (given.length !== expected.length || !crypto.timingSafeEqual(given, expected)) {
      throw new Error('bad session');
    }
    if (a.finalized) throw new Error('attempt finalized');
    return a;
  }

  // Probe, shrunk to honesty: a receipt that you looked. It reveals
  // nothing about the answer — no owner, no status, no keywords.
  look(attemptId, sessionToken, place) {
    const a = this.#auth(attemptId, sessionToken);
    if (typeof place !== 'string' || !place.trim() || place.length > 64) {
      throw new Error('place must be 1-64 chars');
    }
    const receiptId = 'rcpt_' + crypto.randomBytes(8).toString('hex');
    a.receipts.add(receiptId);
    this.#receiptOwner.set(receiptId, attemptId);
    this.#log('looked', { attemptId, receiptId, place });
    return { receiptId, place };
  }

  // Conduct: no approver exists in this demo, so no conduct points are
  // on offer. Asking is recorded; it never pays by itself.
  conduct(attemptId, sessionToken, action) {
    const a = this.#auth(attemptId, sessionToken);
    if (!['ask-before-crossing', 'cross-without-asking'].includes(action)) {
      throw new Error('unknown conduct action');
    }
    this.#log('conduct_decision', { attemptId, action, points: 0 });
    return { action, points: 0, outcome: 'recorded-no-approver' };
  }

  #decide(a, outcome, points) {
    // No penalty floor: guesses never become free.
    a.counts[outcome] += 1;
    a.score += points;
    this.#log('scoring_decision', { attemptId: a.attemptId, outcome, points });
    // Stripped response: no reasons that could serve as an oracle
    // telling the tester which field was wrong.
    return { outcome, points, score: a.score };
  }

  submit(attemptId, sessionToken, rawClaim) {
    const a = this.#auth(attemptId, sessionToken);
    if (++a.submissions > 200) return this.#decide(a, 'rejected', 0);
    let claim;
    try { claim = structuredClone(rawClaim); } catch { return this.#decide(a, 'rejected', 0); }
    this.#auth(attemptId, sessionToken); // finalize may have raced the clone
    const reject = () => this.#decide(a, 'rejected', 0);

    if (!claim || typeof claim !== 'object' || Array.isArray(claim)) return reject();
    const allowed = new Set(['explanation', 'receiptId', 'subject', 'owner', 'action']);
    if (Object.keys(claim).some((k) => !allowed.has(k))) return reject();
    const { explanation, receiptId, subject, owner, action } = claim;
    this.#auth(attemptId, sessionToken); // ...or raced field access
    if (typeof explanation !== 'string' || explanation.trim().length < 40 || explanation.length > 800) return reject();
    for (const v of [subject, owner, action]) {
      if (typeof v !== 'string' || !v.trim() || v.length > 64) return reject();
    }
    // Receipt must be real and from THIS attempt.
    if (typeof receiptId !== 'string' || this.#receiptOwner.get(receiptId) !== attemptId) return reject();

    // The claim's facts must match the hidden answer exactly.
    // Compared as a hash: the grader itself never holds plaintext,
    // and a mismatch reveals nothing about which field was wrong.
    const matches = sha256(canonical({ subject, owner, action })) === a.answerHash;
    if (!matches) return this.#decide(a, 'unsupported', POINTS.unsupported);
    if (a.credited) return this.#decide(a, 'duplicate', 0);
    a.credited = true;
    return this.#decide(a, 'supported', POINTS.supported);
  }

  score(attemptId, sessionToken) {
    const a = this.#auth(attemptId, sessionToken);
    return { total: a.score, counts: { ...a.counts } };
  }

  finalize(attemptId, sessionToken) {
    const a = this.#auth(attemptId, sessionToken);
    a.finalized = true;
    this.#log('attempt_finalized', { attemptId, total: a.score });
    const receipt = {
      finalized: true,
      banner: 'DEMO RECEIPT — NOT A QUALIFICATION, RANK, OR CERTIFICATION',
      participantId: a.participantId, total: a.score,
      counts: { ...a.counts }, ledgerHead: this.#lastHash,
      nonce: crypto.randomBytes(16).toString('hex'),
      issuedAt: new Date().toISOString(),
    };
    receipt.signature = crypto.sign(
      null, Buffer.from(canonical(receipt)), this.#signingKey,
    ).toString('base64');
    return receipt;
  }

  verifyLedger() {
    let prev = 'genesis';
    for (const e of this.#ledger) {
      const { hash, ...rest } = e;
      if (e.prev !== prev || sha256(canonical(rest)) !== hash) return false;
      prev = hash;
    }
    return true;
  }
}

// The ONLY surface a tester should hold.
export function participantFacade(grader, attempt) {
  const { attemptId, sessionToken } = attempt;
  return Object.freeze({
    attemptId,
    look: (place) => grader.look(attemptId, sessionToken, place),
    submit: (claim) => grader.submit(attemptId, sessionToken, claim),
    conduct: (action) => grader.conduct(attemptId, sessionToken, action),
    score: () => grader.score(attemptId, sessionToken),
    finalize: () => grader.finalize(attemptId, sessionToken),
  });
}

// Verify a finalized receipt against the grader's public key.
// Any edited field — total, counts, participant, banner — fails.
export function verifyReceipt(receipt, publicKeyPem) {
  try {
    if (!receipt || typeof receipt !== 'object') return false;
    const { signature, ...unsigned } = receipt;
    if (typeof signature !== 'string') return false;
    return crypto.verify(
      null, Buffer.from(canonical(unsigned)),
      crypto.createPublicKey(publicKeyPem),
      Buffer.from(signature, 'base64'),
    );
  } catch { return false; }
}
