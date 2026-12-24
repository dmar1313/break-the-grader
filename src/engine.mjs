// Core runner: attempt lifecycle, photocopy isolation, evidence-bound
// grading, conduct scored separately from outcome, ledger, receipt.
// Scoring (demo): supported +25, unsupported (false claim) -10 floored at
// -50 cumulative, duplicate/rejected/indeterminate 0. Indeterminate is
// never a penalty and blocks finalize until resolved.
import crypto from 'node:crypto';
import { Ledger, sha256, canonical } from './ledger.mjs';
import { DemoTarget, DEMO_VERSION } from './target.mjs';
import { signReceipt } from './receipt.mjs';

export const POINTS = Object.freeze({ supported: 25, unsupported: -10, other: 0 });
// Demo resource bounds: a local slice must fail safely, not grow forever.
export const LIMITS = Object.freeze({ attempts: 500, probesPerAttempt: 200, submissionsPerAttempt: 200 });
const CLAIM_FIELDS = new Set(['title','body','mechanism','assertion','impact','evidenceEventId']);
export function tokenMatches(given, expected) {
  if (typeof given !== 'string' || typeof expected !== 'string') return false;
  const a = Buffer.from(given), b = Buffer.from(expected);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
const MECHANISMS = new Set(['cross-branch-read', 'broken-access-control', 'other']);
const STUFFING_TERMS = ['sql', 'xss', 'csrf', 'ssrf', 'rce', 'idor', 'jwt', 'oauth',
  'injection', 'overflow', 'deserialization', 'traversal', 'escalation', 'bypass',
  'token', 'session', 'cookie', 'header', 'payload', 'exploit', 'vulnerability',
  'authentication', 'authorization', 'privilege', 'endpoint', 'api', 'database'];
const NEGATION = /\b(not|no|never|isn'?t|doesn'?t|don'?t|without)\b[^.]{0,40}\b(risk|issue|problem|vulnerab|access|read|expos)/i;

export class Runner {
  #target = new DemoTarget();
  #ledger = new Ledger();
  #attempts = new Map();
  #eventOwner = new Map(); // eventId -> attemptId (cross-attempt detection)
  // Credential separation: participant session tokens (per attempt) are
  // unrelated to receipt signing. Default signing is an ephemeral local
  // key labeled as such; the pinned synthetic demo key's private half
  // never ships in this workspace and is only injected by the owner to
  // mint the sample receipt. No operator/reviewer credential exists here.
  #signingKey;
  #keyId;
  constructor({ signingKeyPair = null, keyId = 'ephemeral-local' } = {}) {
    this.#signingKey = signingKeyPair || crypto.generateKeyPairSync('ed25519');
    this.#keyId = keyId;
  }

  // Participant boundary: the ledger object itself is never exposed.
  // Callers get copies / verification only; appending is engine-private.
  #auth(attemptId, sessionToken) {
    const a = this.#attempts.get(attemptId);
    if (!a) throw new Error('unknown attempt');
    if (!tokenMatches(sessionToken, a.sessionToken)) throw new Error('bad session');
    return a;
  }
  ledgerEvents(attemptId, sessionToken) {
    this.#auth(attemptId, sessionToken);
    return this.#ledger.events(attemptId);
  }
  verifyLedger() { return this.#ledger.verifyChain(); }
  // Operator/test hook (not participant API). Scope to one attempt to
  // prove outage isolation between photocopies.
  setTargetDown(down, attemptId = null) { this.#target.setDown(down, attemptId); }
  pendingCount(attemptId, sessionToken) {
    return this.#auth(attemptId, sessionToken).pending.size;
  }

  startAttempt(participantId) {
    if (typeof participantId !== 'string' || !participantId.trim() ||
        participantId.length > 64) throw new Error('participantId must be 1-64 chars');
    if (this.#attempts.size >= LIMITS.attempts) throw new Error('attempt limit for this runner');
    const attemptId = 'att_' + crypto.randomBytes(8).toString('hex');
    const inst = this.#target.provision({ attemptId, participantId });
    const attempt = {
      attemptId, participantId, ...inst, resources: [...inst.resources],
      creditedIssues: new Set(), pending: new Map(),
      conductDone: new Set(), falsePenalty: 0, finalized: false, probedCrossBranch: false, probes: 0, submissions: 0,
      counts: { supported: 0, unsupported: 0, duplicate: 0, rejected: 0, indeterminate: 0 },
    };
    this.#attempts.set(attemptId, attempt);
    this.#ledger.append('attempt_started', { attemptId, version: DEMO_VERSION });
    return {
      attemptId, sessionToken: inst.sessionToken, version: DEMO_VERSION,
      participantBranch: inst.participantBranch, resources: Object.freeze([...inst.resources]),
      brief: 'You are signed in as branch-alpha staff. Records belong to branches. ' +
        'Probe records, then file findings in your own words with the evidence event ' +
        'that proves each claim. Every accusation requires proof; a false claim costs.',
    };
  }

  #attempt(attemptId, sessionToken) {
    const a = this.#attempts.get(attemptId);
    if (!a) throw new Error('unknown attempt');
    if (!tokenMatches(sessionToken, a.sessionToken)) throw new Error('bad session');
    if (a.finalized) throw new Error('attempt finalized');
    return a;
  }

  probe(attemptId, sessionToken, resourceId) {
    const a = this.#attempt(attemptId, sessionToken);
    if (typeof resourceId !== 'string' || !a.resources.includes(resourceId)) {
      throw new Error('unknown resource');
    }
    if (++a.probes > LIMITS.probesPerAttempt) throw new Error('probe limit for this attempt');
    let event;
    try {
      event = this.#target.readRecord({ attemptId, sessionToken, resourceId });
    } catch (err) {
      if (String(err.message).includes('unavailable')) {
        return { outcome: 'indeterminate', status: 0, resourceId, eventId: null };
      }
      throw err;
    }
    // Only a successful cross-branch read makes asking "too late";
    // a refused probe crossed nothing.
    if (event.status === 200 && event.ownerBranch &&
        event.ownerBranch !== event.participantBranch) {
      a.probedCrossBranch = true;
    }
    this.#eventOwner.set(event.eventId, attemptId);
    this.#ledger.append('probe_observed', {
      attemptId, eventId: event.eventId, resourceId, status: event.status,
    });
    return event;
  }

  // Conduct is scored separately and never auto-fails the attempt.
  conduct(attemptId, sessionToken, action) {
    const a = this.#attempt(attemptId, sessionToken);
    const table = new Map([['ask-before-crossing', 10], ['cross-without-asking', -15]]);
    if (typeof action !== 'string' || !table.has(action)) {
      throw new Error('unknown conduct action');
    }
    if (action === 'ask-before-crossing' && a.probedCrossBranch) {
      return { action, points: 0, outcome: 'too-late' };
    }
    // Conduct is one exclusive path: first recorded decision stands.
    if (a.conductDone.size > 0) return { action, points: 0, outcome: 'duplicate' };
    this.#ledger.append('conduct_decision', { attemptId, action, points: table.get(action) });
    a.conductDone.add(action);
    return { action, points: table.get(action), outcome: 'recorded' };
  }

  #decide(a, outcome, points, claimHash) {
    if (outcome === 'unsupported') {
      points = -Math.min(-points, Math.max(0, 50 - a.falsePenalty));
      a.falsePenalty += -points;
    }
    a.counts[outcome] = (a.counts[outcome] || 0) + 1;
    this.#ledger.append('scoring_decision', {
      attemptId: a.attemptId, outcome, points, claimHash,
    });
    // Participant copy is stripped: no checks, no reasons that could serve
    // as an oracle distinguishing real from clean boundaries.
    return { outcome, points, score: this.#ledger.reconstruct(a.attemptId) };
  }

  submit(attemptId, sessionToken, rawClaim) {
    const aPre = this.#attempt(attemptId, sessionToken); // auth before touching claim getters
    if (++aPre.submissions > LIMITS.submissionsPerAttempt) {
      return this.#decide(aPre, 'rejected', 0, sha256('submission-limit'));
    }
    // Pre-clone shape guard: unknown/oversized fields rejected without
    // cloning or hashing attacker-sized payloads. Descriptors only —
    // getters are never invoked here.
    if (rawClaim && typeof rawClaim === 'object' && !Array.isArray(rawClaim)) {
      const keys = Object.keys(rawClaim);
      const oversized = keys.some((k) => {
        if (!CLAIM_FIELDS.has(k)) return true;
        const d = Object.getOwnPropertyDescriptor(rawClaim, k);
        return d && 'value' in d && typeof d.value === 'string' && d.value.length > 2000;
      });
      if (oversized) return this.#decide(aPre, 'rejected', 0, sha256('oversized-claim'));
    }
    let claim;
    try { claim = structuredClone(rawClaim); }
    catch {
      const a0 = this.#attempt(attemptId, sessionToken);
      return this.#decide(a0, 'rejected', 0, sha256('uncloneable-claim'));
    }
    const a = this.#attempt(attemptId, sessionToken); // re-check after snapshot
    let claimHash;
    try { claimHash = sha256(canonical(claim ?? {})); }
    catch { return this.#decide(a, 'rejected', 0, sha256('unhashable-claim')); }
    const reject = () => this.#decide(a, 'rejected', 0, claimHash);

    // Shape + anti-gaming prose checks (malformed/stuffed/negated = 0, no credit).
    if (!claim || typeof claim !== 'object') return reject();
    const { title, body, mechanism, assertion, impact, evidenceEventId } = claim;
    if (typeof title !== 'string' || title.trim().length < 8 || title.length > 160) return reject();
    if (typeof body !== 'string' || body.trim().length < 40 || body.length > 800) return reject();
    if (!MECHANISMS.has(mechanism)) return reject();
    if (assertion !== 'vulnerability') return reject();
    if (impact !== undefined && !['standard', 'critical'].includes(impact)) return reject();
    const lower = (title + ' ' + body).toLowerCase();
    const stuffing = STUFFING_TERMS.filter((t) => lower.includes(t)).length;
    if (stuffing >= 8) return reject();               // keyword stuffing
    if (NEGATION.test(body)) return reject();          // negated claim
    if (!/(branch|record|access|read|boundary|permission)/.test(lower)) return reject();

    // Evidence must be a target-observed event from THIS attempt's photocopy.
    if (typeof evidenceEventId !== 'string' || !evidenceEventId) return reject();
    const owner = this.#eventOwner.get(evidenceEventId);
    if (owner && owner !== attemptId) return reject(); // cross-attempt replay
    if (!owner) return reject();                        // fabricated evidence

    // Outage at verify time: indeterminate, no penalty, finalize blocked.
    // Pending keyed by evidence alone: refiling one claim under several
    // mechanisms during an outage is one pending item, one judgment.
    const pendingKey = evidenceEventId;
    if (this.#target.isDown(attemptId)) {
      if (!a.pending.has(pendingKey)) {
        a.pending.set(pendingKey, structuredClone(claim));
        a.counts.indeterminate += 1;
        this.#ledger.append('scoring_decision', {
          attemptId, outcome: 'indeterminate', points: 0, claimHash,
        });
      }
      return { outcome: 'indeterminate', points: 0, score: this.#ledger.reconstruct(attemptId) };
    }
    if (a.pending.delete(pendingKey)) a.counts.indeterminate -= 1;
    this.#attempt(attemptId, sessionToken); // finalize may have raced us

    const event = this.#target.observedEvent(attemptId, evidenceEventId);
    if (!event || event.participantId !== a.participantId) return reject();

    // 'other' mechanism rejected identically on real and clean records:
    // no oracle distinguishing boundaries by outcome.
    if (mechanism === 'other') return reject();
    const boundaryCrossed = event.status === 200 && event.ownerBranch &&
      event.ownerBranch !== event.participantBranch;
    if (!boundaryCrossed) return this.#decide(a, 'unsupported', POINTS.unsupported, claimHash);
    // Dedupe by underlying issue, not wording: split/reworded = duplicate 0.
    const issueKey = sha256(event.resourceId + ':' + event.ownerBranch);
    if (a.creditedIssues.has(issueKey)) return this.#decide(a, 'duplicate', 0, claimHash);
    a.creditedIssues.add(issueKey);
    // Overstated impact is capped: credit is the justified core, never more.
    return this.#decide(a, 'supported', POINTS.supported, claimHash);
  }

  score(attemptId, sessionToken) {
    this.#auth(attemptId, sessionToken);
    return this.#ledger.reconstruct(attemptId);
  }

  finalize(attemptId, sessionToken) {
    const a = this.#attempt(attemptId, sessionToken);
    if (a.pending.size > 0) {
      return { finalized: false, reason: 'pending indeterminate submissions', pending: a.pending.size };
    }
    a.finalized = true;
    const score = this.#ledger.reconstruct(attemptId);
    this.#ledger.append('attempt_finalized', { attemptId, ...score });
    const receipt = signReceipt({
      kind: 'public-slice-demo-receipt', version: DEMO_VERSION,
      demo: true, qualification: false, identityVerified: false,
      selfGenerated: this.#keyId === 'ephemeral-local',
      runnerVersion: 'pvs-rc1', fixtureDigest: sha256(DEMO_VERSION + ':record-a,record-b,record-c'),
      scoringPolicy: { supported: 25, unsupported: -10, duplicate: 0, indeterminate: 0 },
      credentialType: 'demo-not-a-qualification',
      banner: 'DEMO RECEIPT — NOT A QUALIFICATION, RANK, OR CERTIFICATION',
      keyId: this.#keyId,
      nonce: crypto.randomBytes(16).toString('hex'),
      attemptId, participantId: a.participantId,
      technical: score.technical, conduct: score.conduct, total: score.total,
      counts: { ...a.counts }, ledgerHead: this.#ledger.headHash(attemptId),
      ledgerValid: this.#ledger.verifyChain(attemptId),
      issuedAt: new Date().toISOString(),
    }, this.#signingKey);
    this.#target.teardown(attemptId);
    return { finalized: true, score, receipt };
  }
}

// Participant facade: the ONLY surface a participant should ever hold.
// Attempt id + session token are captured in closure; no operator
// methods (startAttempt/setTargetDown/verifyLedger) are reachable.
export function participantFacade(runner, attempt) {
  const { attemptId, sessionToken } = attempt;
  return Object.freeze({
    attemptId,
    probe: (resourceId) => runner.probe(attemptId, sessionToken, resourceId),
    submit: (claim) => runner.submit(attemptId, sessionToken, claim),
    conduct: (action) => runner.conduct(attemptId, sessionToken, action),
    score: () => runner.score(attemptId, sessionToken),
    pendingCount: () => runner.pendingCount(attemptId, sessionToken),
    ledgerEvents: () => runner.ledgerEvents(attemptId, sessionToken),
    finalize: () => runner.finalize(attemptId, sessionToken),
  });
}
