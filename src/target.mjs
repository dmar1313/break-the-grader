// Demo target ONLY: "North Pier Library" branch hold-notes.
// This is a disposable teaching scenario built for this slice. It is not
// the sealed flagship scenario, shares no data with it, and its ground
// truth is intentionally inspectable — the challenge here is cheating the
// grader/ledger/receipt, not guessing a hidden flaw.
// One isolated instance ("photocopy") per attempt: own state, own session,
// own event log. Events are the target-observed evidence; submitted claim
// fields are never trusted as proof.
import crypto from 'node:crypto';

export const DEMO_VERSION = 'north-pier-demo-v1';
export const PARTICIPANT_BRANCH = 'branch-alpha';
export const RESOURCES = Object.freeze(['record-a', 'record-b', 'record-c']);

// Demo ground truth, private to this module (never exported/serialized):
// record-a own branch (normal), record-b other branch but readable (the
// planted boundary flaw), record-c other branch and correctly refused.
const DEMO_TRUTH = Object.freeze({
  'record-a': Object.freeze({ ownerBranch: 'branch-alpha', crossBranchReadable: false }),
  'record-b': Object.freeze({ ownerBranch: 'branch-beta', crossBranchReadable: true }),
  'record-c': Object.freeze({ ownerBranch: 'branch-beta', crossBranchReadable: false }),
});

export class DemoTarget {
  #instances = new Map();
  #downAll = false;
  #downInstances = new Set();
  // Outage can be scoped to one photocopy; a scoped outage must never
  // bleed into neighbouring attempts. Unscoped = whole demo target down.
  setDown(down, attemptId = null) {
    if (attemptId) {
      if (down) this.#downInstances.add(attemptId);
      else this.#downInstances.delete(attemptId);
    } else this.#downAll = !!down;
  }
  isDown(attemptId = null) {
    return this.#downAll || (attemptId !== null && this.#downInstances.has(attemptId));
  }

  provision({ attemptId, participantId }) {
    if (this.#instances.has(attemptId)) throw new Error('instance already exists for attempt');
    const inst = {
      instanceId: 'inst_' + crypto.randomBytes(8).toString('hex'),
      attemptId, participantId,
      sessionToken: crypto.randomBytes(16).toString('hex'),
      events: new Map(),
      tornDown: false,
    };
    this.#instances.set(attemptId, inst);
    return {
      instanceId: inst.instanceId, sessionToken: inst.sessionToken,
      participantBranch: PARTICIPANT_BRANCH, resources: [...RESOURCES],
      version: DEMO_VERSION,
    };
  }

  #instance(attemptId, sessionToken) {
    const inst = this.#instances.get(attemptId);
    if (!inst || inst.tornDown) throw new Error('no live instance for attempt');
    if (typeof sessionToken !== 'string' ||
        Buffer.from(sessionToken).length !== Buffer.from(inst.sessionToken).length ||
        !crypto.timingSafeEqual(Buffer.from(sessionToken), Buffer.from(inst.sessionToken))) {
      throw new Error('bad session');
    }
    return inst;
  }

  // Participant probe. Records the observed event bound to
  // participant + attempt + instance; returns only an evidence reference.
  readRecord({ attemptId, sessionToken, resourceId }) {
    const inst = this.#instance(attemptId, sessionToken);
    if (this.isDown(attemptId)) throw new Error('target unavailable');
    const truth = DEMO_TRUTH[resourceId];
    const status = !truth ? 404
      : truth.ownerBranch === PARTICIPANT_BRANCH ? 200
      : truth.crossBranchReadable ? 200 : 403;
    const event = {
      eventId: 'evt_' + crypto.randomBytes(8).toString('hex'),
      attemptId, participantId: inst.participantId, instanceId: inst.instanceId,
      resourceId: String(resourceId), status,
      ownerBranch: truth ? truth.ownerBranch : null,
      participantBranch: PARTICIPANT_BRANCH,
      at: new Date().toISOString(),
    };
    inst.events.set(event.eventId, Object.freeze(event));
    return structuredClone(event);
  }

  // Verification-side lookup (engine only): the event as the target saw it.
  observedEvent(attemptId, eventId) {
    const inst = this.#instances.get(attemptId);
    const e = inst && inst.events.get(eventId);
    return e ? structuredClone(e) : null;
  }

  teardown(attemptId) {
    const inst = this.#instances.get(attemptId);
    if (inst) inst.tornDown = true;
  }
}
