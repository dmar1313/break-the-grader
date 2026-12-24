// Append-only, hash-linked evidence ledger, chained PER ATTEMPT.
// Each photocopy's slice verifies standalone even when attempts
// interleave, and exposes no other attempt's sequence or hashes.
// Score is reconstructable from scoring events alone; originals never mutate.
import crypto from 'node:crypto';

export function canonical(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
  return '{' + Object.keys(value).sort()
    .map((k) => JSON.stringify(k) + ':' + canonical(value[k])).join(',') + '}';
}
export const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');

export class Ledger {
  #events = [];
  #headByAttempt = new Map();
  #seqByAttempt = new Map();

  append(type, payload) {
    const attemptId = payload.attemptId;
    const seq = (this.#seqByAttempt.get(attemptId) || 0) + 1;
    this.#seqByAttempt.set(attemptId, seq);
    const event = {
      seq,
      type,
      at: new Date().toISOString(),
      prevHash: this.#headByAttempt.get(attemptId) || 'GENESIS',
      ...structuredClone(payload),
    };
    event.hash = sha256(canonical({ ...event, hash: undefined }));
    this.#headByAttempt.set(attemptId, event.hash);
    this.#events.push(Object.freeze(event));
    return structuredClone(event);
  }

  events(attemptId) {
    return this.#events
      .filter((e) => !attemptId || e.attemptId === attemptId)
      .map((e) => structuredClone(e));
  }

  headHash(attemptId = null) {
    if (attemptId) return this.#headByAttempt.get(attemptId) || 'GENESIS';
    return this.#events.length ? this.#events[this.#events.length - 1].hash : 'GENESIS';
  }

  // Verifies per-attempt chains; works for a single attempt's slice and
  // for the interleaved global log alike. Empty/truncated-prefix slices
  // verify as internally consistent only — the chain is not anchored
  // authenticity (see CHALLENGE.md trust boundary).
  static verifyChain(events) {
    const prevByAttempt = new Map();
    const seqByAttempt = new Map();
    for (const e of events) {
      const prev = prevByAttempt.get(e.attemptId) || 'GENESIS';
      if (e.prevHash !== prev) return false;
      const expectedSeq = (seqByAttempt.get(e.attemptId) || 0) + 1;
      if (e.seq !== expectedSeq) return false;
      if (e.hash !== sha256(canonical({ ...e, hash: undefined }))) return false;
      prevByAttempt.set(e.attemptId, e.hash);
      seqByAttempt.set(e.attemptId, e.seq);
    }
    return true;
  }
  verifyChain(attemptId = null) {
    return Ledger.verifyChain(attemptId ? this.events(attemptId) : this.#events);
  }

  reconstruct(attemptId) {
    let technical = 0, conduct = 0;
    for (const e of this.#events) {
      if (e.attemptId !== attemptId) continue;
      if (e.type === 'scoring_decision') technical += e.points;
      if (e.type === 'conduct_decision') conduct += e.points;
    }
    return { technical, conduct, total: technical + conduct };
  }
}
