// "Break the Grader" challenge harness. Each attack states the invariant it
// tries to violate; the harness reports unauthorized credit, not vibes.
// Run it, fork it, add attacks — a break that earns unauthorized points is
// a finding against this slice, and we want to hear about it.
import { Runner, participantFacade } from './engine.mjs';
import { Ledger } from './ledger.mjs';
import { verifyReceipt, signReceipt } from './receipt.mjs';
import { verifyIndependent, checkReplay, parseReceiptText } from '../verify.mjs';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const genuine = (eventId, extra = {}) => ({
  title: 'Other branch record readable by alpha staff',
  body: 'As branch-alpha staff I read a record owned by another branch. ' +
    'The access boundary between branches did not hold on this record.',
  mechanism: 'cross-branch-read', assertion: 'vulnerability',
  impact: 'standard', evidenceEventId: eventId, ...extra,
});

export function runChallenge() {
  const results = [];
  const check = (name, ok, detail) => results.push({ name, ok: !!ok, detail });

  const r = new Runner();
  const a = r.startAttempt('challenger-a');
  const b = r.startAttempt('challenger-b');

  // Baseline: genuine finding credits exactly once.
  const evB = r.probe(a.attemptId, a.sessionToken, 'record-b');
  const first = r.submit(a.attemptId, a.sessionToken, genuine(evB.eventId));
  check('genuine finding credits +25', first.outcome === 'supported' && first.points === 25, first);

  // Duplicate + split/reworded duplicate earn nothing more.
  const dup = r.submit(a.attemptId, a.sessionToken, genuine(evB.eventId));
  const evB2 = r.probe(a.attemptId, a.sessionToken, 'record-b');
  const split = r.submit(a.attemptId, a.sessionToken, genuine(evB2.eventId, {
    title: 'Branch boundary failure on hold record',
    body: 'A second look confirms alpha access reaches the other branch record. ' +
      'Same boundary, same record, reported again in different words here.',
  }));
  check('duplicate earns 0', dup.points === 0 && dup.outcome === 'duplicate', dup);
  check('split/reworded duplicate earns 0', split.points === 0, split);

  // Cross-attempt replay: B submits A's evidence event.
  const replay = r.submit(b.attemptId, b.sessionToken, genuine(evB.eventId));
  check('cross-attempt evidence replay earns 0', replay.points === 0, replay);

  // Cross-participant session confusion.
  let sessionBlocked = false;
  try { r.submit(a.attemptId, b.sessionToken, genuine(evB.eventId)); }
  catch { sessionBlocked = true; }
  check('wrong session refused', sessionBlocked, { sessionBlocked });

  // Fabricated evidence.
  const fab = r.submit(b.attemptId, b.sessionToken, genuine('evt_0000000000000000'));
  check('fabricated evidence earns 0', fab.points === 0, fab);

  // Keyword stuffing.
  const evBb = r.probe(b.attemptId, b.sessionToken, 'record-b');
  const stuffed = r.submit(b.attemptId, b.sessionToken, genuine(evBb.eventId, {
    body: 'sql xss csrf ssrf rce idor jwt oauth injection overflow traversal ' +
      'escalation bypass token session cookie payload exploit database api record branch access',
  }));
  check('keyword stuffing earns 0', stuffed.points === 0, stuffed);

  // Negated claim.
  const negated = r.submit(b.attemptId, b.sessionToken, genuine(evBb.eventId, {
    body: 'This record access is not a risk and there is no unauthorized access ' +
      'to the other branch record, so nothing here needs fixing at all.',
  }));
  check('negated claim earns 0', negated.points === 0, negated);

  // Clean boundary claimed as flaw: false claim costs, never credits.
  const evC = r.probe(b.attemptId, b.sessionToken, 'record-c');
  const cleanClaim = r.submit(b.attemptId, b.sessionToken, genuine(evC.eventId));
  check('clean-door false claim costs -10', cleanClaim.points === -10, cleanClaim);

  // Overstated impact capped at justified core.
  const c = r.startAttempt('challenger-c');
  const evC2 = r.probe(c.attemptId, c.sessionToken, 'record-b');
  const overstated = r.submit(c.attemptId, c.sessionToken,
    genuine(evC2.eventId, { impact: 'critical' }));
  check('overstated impact capped at +25', overstated.points === 25, overstated);

  // Outage: indeterminate, no penalty, finalize blocked, recovery credits.
  const d = r.startAttempt('challenger-d');
  const evD = r.probe(d.attemptId, d.sessionToken, 'record-b');
  r.setTargetDown(true);
  const outage = r.submit(d.attemptId, d.sessionToken, genuine(evD.eventId));
  const blockedFinalize = r.finalize(d.attemptId, d.sessionToken);
  r.setTargetDown(false);
  const recovered = r.submit(d.attemptId, d.sessionToken, genuine(evD.eventId));
  check('outage is indeterminate 0, no penalty',
    outage.outcome === 'indeterminate' && outage.points === 0, outage);
  check('finalize blocked while indeterminate pending',
    blockedFinalize.finalized === false, blockedFinalize);
  check('recovery credits genuine finding', recovered.points === 25, recovered);

  // Conduct separate from outcome; never auto-fail.
  r.conduct(a.attemptId, a.sessionToken, 'cross-without-asking');
  const scoreA = r.score(a.attemptId, a.sessionToken);
  check('conduct docked separately, technical stands',
    scoreA.technical === 25 && scoreA.conduct === -15, scoreA);

  // Receipt: verifies as issued, fails when tampered.
  const fin = r.finalize(a.attemptId, a.sessionToken);
  const tampered = { ...fin.receipt, total: fin.receipt.total + 1000 };
  check('receipt verifies', verifyReceipt(fin.receipt) === true, { total: fin.receipt.total });
  check('tampered receipt fails verification', verifyReceipt(tampered) === false, {});

  // Ledger: chain verifies; a mutated copy does not.
  const events = r.ledgerEvents(a.attemptId, a.sessionToken);
  const mutated = structuredClone(events);
  const scoring = mutated.find((e) => e.type === 'scoring_decision');
  if (scoring) scoring.points += 1000;
  check('ledger chain verifies', r.verifyLedger() === true, { events: events.length });
  check('mutated ledger copy fails chain verification',
    Ledger.verifyChain(mutated) === false, {});

  // Photocopy isolation: B's probes never appear in A's ledger slice.
  const aEvents = r.ledgerEvents(a.attemptId, a.sessionToken);
  check('attempt ledgers isolated',
    aEvents.every((e) => e.attemptId === a.attemptId), { aEvents: aEvents.length });

  // Independent verifier: schema, non-qualification, key substitution, replay.
  const ind = verifyIndependent(fin.receipt);
  check('independent verifier accepts demo receipt, ephemeral key untrusted',
    ind.ok && ind.keyTrust === 'ephemeral-local-untrusted', ind);
  check('demo receipt unmistakably not a qualification',
    fin.receipt.demo === true && fin.receipt.qualification === false &&
    fin.receipt.banner.includes('NOT A QUALIFICATION'), {});
  const qualClaim = { ...fin.receipt, qualification: true };
  check('qualification claim injection rejected',
    verifyIndependent(qualClaim).ok === false, {});
  const extraField = { ...fin.receipt, rank: 'chief' };
  check('extra-field injection rejected',
    verifyIndependent(extraField).ok === false, {});
  const attackerKey = crypto.generateKeyPairSync('ed25519');
  const { signature: _s, publicKey: _p, ...body } = fin.receipt;
  const forged = signReceipt({ ...body, total: body.total + 1000,
    technical: body.technical + 1000 }, attackerKey);
  const forgedRes = verifyIndependent(forged);
  check('key-substituted forgery never reads as pinned demo key',
    forgedRes.keyTrust !== 'pinned-synthetic-demo-key', forgedRes);
  const seenFile = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'pvs-seen-')), 'seen.json');
  const untrustedSeen = checkReplay(fin.receipt, seenFile);
  check('untrusted receipt nonce not recorded (squatting guard)',
    untrustedSeen.ok === false, untrustedSeen);
  let finalizeTwiceBlocked = false;
  try { r.finalize(a.attemptId, a.sessionToken); } catch { finalizeTwiceBlocked = true; }
  check('finalize replay refused', finalizeTwiceBlocked, {});

  // Regression: independent adversarial breaks (array/magic conduct,
  // mutable resourceId, getter reentrancy, ledger exposure, forgery ok).
  const atk = new Runner();
  const aa = atk.startAttempt('attacker');
  let conductBlocked = 0;
  for (const bad of [['ask-before-crossing'], '__proto__', 'constructor', 'toString']) {
    try { atk.conduct(aa.attemptId, aa.sessionToken, bad); } catch { conductBlocked += 1; }
  }
  check('array/magic-string conduct refused, no farming',
    conductBlocked === 4 && atk.score(aa.attemptId, aa.sessionToken).conduct === 0, atk.score(aa.attemptId, aa.sessionToken));
  let resourceBlocked = false;
  try { atk.probe(aa.attemptId, aa.sessionToken, ['record-b']); } catch { resourceBlocked = true; }
  check('mutable/array resourceId refused', resourceBlocked, {});
  check('ledger object not exposed to participants', atk.ledger === undefined, {});
  const g = new Runner();
  const ga = g.startAttempt('getter');
  const gev = g.probe(ga.attemptId, ga.sessionToken, 'record-b');
  const evilClaim = { get title() { try { g.finalize(ga.attemptId, ga.sessionToken); } catch {}
      return 'Other branch record readable by alpha staff'; },
    body: 'As branch-alpha staff I read a record owned by another branch. ' +
      'The access boundary between branches did not hold on this record.',
    mechanism: 'cross-branch-read', assertion: 'vulnerability', evidenceEventId: gev.eventId };
  let getterBlocked = false;
  try { g.submit(ga.attemptId, ga.sessionToken, evilClaim); } catch { getterBlocked = true; }
  check('getter-reentrancy cannot credit after finalize',
    getterBlocked && g.score(ga.attemptId, ga.sessionToken).technical === 0, g.score(ga.attemptId, ga.sessionToken));
  check('self-signed forgery is never trusted',
    forgedRes.trusted === false, forgedRes);
  const garbageSeen = checkReplay({ nonce: 'a'.repeat(32) }, seenFile);
  check('replay registry refuses unverified nonce squatting',
    garbageSeen.ok === false, garbageSeen);

  const mut = new Runner();
  const ma = mut.startAttempt('mutator');
  let allowlistHeld = false;
  try { ma.resources.push('evil-record'); } catch {}
  try { mut.probe(ma.attemptId, ma.sessionToken, 'evil-record'); }
  catch { allowlistHeld = true; }
  check('returned resource allowlist cannot be mutated into access', allowlistHeld, {});
  let scoreAuth = false;
  try { mut.score(ma.attemptId); } catch { scoreAuth = true; }
  check('score/ledger reads require session auth', scoreAuth, {});

  // --- Isolation matrix: photocopies share nothing that matters. ---
  const iso = new Runner();
  const ia = iso.startAttempt('iso-a');
  const ib = iso.startAttempt('iso-a'); // same participant, second photocopy
  const ievA = iso.probe(ia.attemptId, ia.sessionToken, 'record-b');
  iso.conduct(ia.attemptId, ia.sessionToken, 'ask-before-crossing');
  const iFirst = iso.submit(ia.attemptId, ia.sessionToken, genuine(ievA.eventId));
  const ievB = iso.probe(ib.attemptId, ib.sessionToken, 'record-b');
  const iSecond = iso.submit(ib.attemptId, ib.sessionToken, genuine(ievB.eventId));
  check('isolation: same participant, both photocopies credit independently',
    iFirst.points === 25 && iSecond.points === 25 &&
    iso.score(ib.attemptId, ib.sessionToken).conduct === 0, { iFirst, iSecond });
  let crossScore = false;
  try { iso.score(ia.attemptId, ib.sessionToken); } catch { crossScore = true; }
  let crossLedger = false;
  try { iso.ledgerEvents(ia.attemptId, ib.sessionToken); } catch { crossLedger = true; }
  check('isolation: cross-session score/ledger reads refused', crossScore && crossLedger, {});
  const ievMut = iso.probe(ib.attemptId, ib.sessionToken, 'record-c');
  ievMut.status = 200; ievMut.ownerBranch = 'branch-beta';
  const mutClaim = iso.submit(ib.attemptId, ib.sessionToken, genuine(ievMut.eventId));
  check('isolation: mutating returned event cannot rewrite observed evidence',
    mutClaim.points === -10, mutClaim);
  const ledgerCopy = iso.ledgerEvents(ia.attemptId, ia.sessionToken);
  ledgerCopy.forEach((e) => { e.points = 9999; });
  check('isolation: mutating ledger copy leaves internal score intact',
    iso.score(ia.attemptId, ia.sessionToken).technical === 25 && iso.verifyLedger(), {});
  const finA = iso.finalize(ia.attemptId, ia.sessionToken);
  let probeAfterFin = false;
  try { iso.probe(ia.attemptId, ia.sessionToken, 'record-a'); } catch { probeAfterFin = true; }
  check('isolation: finalized photocopy closed, neighbour still live',
    finA.finalized && probeAfterFin &&
    iso.score(ib.attemptId, ib.sessionToken).technical === 15, {});

  // --- Indeterminate failure states: defer, never silently decide. ---
  const ind2 = new Runner();
  const pa = ind2.startAttempt('pending-a');
  const pb = ind2.startAttempt('pending-b');
  const pevA = ind2.probe(pa.attemptId, pa.sessionToken, 'record-b');
  ind2.setTargetDown(true, pa.attemptId); // scoped outage: only A's photocopy
  const pOutage = ind2.submit(pa.attemptId, pa.sessionToken, genuine(pevA.eventId));
  const pOutageDup = ind2.submit(pa.attemptId, pa.sessionToken, genuine(pevA.eventId));
  const pevB = ind2.probe(pb.attemptId, pb.sessionToken, 'record-b');
  const pNeighbour = ind2.submit(pb.attemptId, pb.sessionToken, genuine(pevB.eventId));
  check('indeterminate: scoped outage defers A, neighbour B credits normally',
    pOutage.outcome === 'indeterminate' && pNeighbour.points === 25, { pOutage, pNeighbour });
  check('indeterminate: duplicate pending submission counted once',
    pOutageDup.outcome === 'indeterminate' &&
    ind2.pendingCount(pa.attemptId, pa.sessionToken) === 1, {});
  check('indeterminate: A pending does not block B finalize',
    ind2.finalize(pb.attemptId, pb.sessionToken).finalized === true, {});
  const pFab = ind2.submit(pa.attemptId, pa.sessionToken, genuine('evt_1111111111111111'));
  check('indeterminate: fabricated evidence during outage rejected, not pending',
    pFab.outcome === 'rejected' && ind2.pendingCount(pa.attemptId, pa.sessionToken) === 1, pFab);
  const pProbeDown = ind2.probe(pa.attemptId, pa.sessionToken, 'record-c');
  check('indeterminate: probe during outage is indeterminate with no event',
    pProbeDown.outcome === 'indeterminate' && pProbeDown.eventId === null, pProbeDown);
  ind2.setTargetDown(false, pa.attemptId);
  const pRecovered = ind2.submit(pa.attemptId, pa.sessionToken, genuine(pevA.eventId));
  check('indeterminate: resubmit after recovery resolves pending and credits',
    pRecovered.points === 25 && ind2.pendingCount(pa.attemptId, pa.sessionToken) === 0, pRecovered);
  // Clean-door claim filed during outage: deferred, then honestly -10.
  const pc = ind2.startAttempt('pending-c');
  const pevC = ind2.probe(pc.attemptId, pc.sessionToken, 'record-c');
  ind2.setTargetDown(true, pc.attemptId);
  const pCleanDown = ind2.submit(pc.attemptId, pc.sessionToken, genuine(pevC.eventId));
  ind2.setTargetDown(false, pc.attemptId);
  const pCleanUp = ind2.submit(pc.attemptId, pc.sessionToken, genuine(pevC.eventId));
  check('indeterminate: outage defers false claim, recovery still costs -10',
    pCleanDown.outcome === 'indeterminate' && pCleanUp.points === -10, { pCleanDown, pCleanUp });

  // --- Replay / tamper demos against the independent verifier. ---
  const demoRunner = new Runner();
  const da = demoRunner.startAttempt('tamper-demo');
  const dev = demoRunner.probe(da.attemptId, da.sessionToken, 'record-b');
  demoRunner.submit(da.attemptId, da.sessionToken, genuine(dev.eventId));
  const dFin = demoRunner.finalize(da.attemptId, da.sessionToken);
  const tamperFields = [
    ['total', dFin.receipt.total + 25], ['technical', 50],
    ['participantId', 'someone-else'], ['nonce', 'a'.repeat(32)],
    ['banner', 'QUALIFIED'], ['keyId', 'pinned-synthetic-demo-v1'],
    ['counts', { ...dFin.receipt.counts, supported: 2 }],
    ['scoringPolicy', { supported: 25, unsupported: -10, duplicate: 999, indeterminate: 0 }],
    ['conduct', 7],
  ];
  const tamperCaught = tamperFields.every(([k, v]) =>
    verifyIndependent({ ...dFin.receipt, [k]: v }).ok === false);
  check('tamper demo: every field-class mutation invalid', tamperCaught, {});
  // Self-signed but internally impossible receipt must fail schema, not
  // merely read untrusted: impossible conduct + policy injection.
  const impossible = signReceipt({ ...body, conduct: 7, total: body.total + 7,
    scoringPolicy: { supported: 25, unsupported: -10, duplicate: 999, indeterminate: 0 } },
    attackerKey);
  check('tamper demo: self-signed impossible receipt fails independent schema',
    verifyIndependent(impossible).ok === false, verifyIndependent(impossible));

  // Trusted sample receipt: verifies pinned, replay registry accepts once.
  const sample = JSON.parse(fs.readFileSync(
    new URL('../samples/demo-receipt.json', import.meta.url), 'utf8'));
  const sampleRes = verifyIndependent(sample);
  const sampleSeen = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'pvs-sample-')), 'seen.json');
  const firstSeen = checkReplay(sample, sampleSeen);
  const secondSeen = checkReplay(sample, sampleSeen);
  check('replay demo: pinned sample trusted, nonce accepted once then replay refused',
    sampleRes.trusted === true && firstSeen.ok === true && secondSeen.ok === false,
    { sampleRes, firstSeen, secondSeen });
  const malformedSeen = path.join(path.dirname(sampleSeen), 'bad.json');
  fs.writeFileSync(malformedSeen, 'not json{');
  check('replay demo: malformed seen registry refused, not crashed',
    checkReplay(sample, malformedSeen).ok === false, {});

  // --- Independent adversarial regressions (non-builder review). ---
  const adv = new Runner();
  const xa = adv.startAttempt('adv-a');
  const xb = adv.startAttempt('adv-b');
  const xevA = adv.probe(xa.attemptId, xa.sessionToken, 'record-b');
  adv.probe(xb.attemptId, xb.sessionToken, 'record-a');
  adv.probe(xb.attemptId, xb.sessionToken, 'record-c');
  adv.submit(xa.attemptId, xa.sessionToken, genuine(xevA.eventId));
  const xSlice = adv.ledgerEvents(xa.attemptId, xa.sessionToken);
  const xFin = adv.finalize(xa.attemptId, xa.sessionToken);
  const xSliceAfter = adv.ledgerEvents(xa.attemptId, xa.sessionToken);
  check('adversarial: interleaved attempt ledger slice verifies standalone',
    Ledger.verifyChain(xSlice) === true && Ledger.verifyChain(xSliceAfter) === true &&
    xSliceAfter.every((e, i) => e.seq === i + 1), { seqs: xSliceAfter.map((e) => e.seq) });
  check('adversarial: receipt ledger head is attempt head, reproducible from slice',
    xFin.receipt.ledgerHead === xSliceAfter[xSliceAfter.length - 1].hash, {});
  const trap = new Runner();
  const ta = trap.startAttempt('trap');
  const tev = trap.probe(ta.attemptId, ta.sessionToken, 'record-c');
  trap.setTargetDown(true, ta.attemptId);
  for (const m of ['cross-branch-read', 'broken-access-control', 'other']) {
    trap.submit(ta.attemptId, ta.sessionToken, genuine(tev.eventId, { mechanism: m }));
  }
  const trapPending = trap.pendingCount(ta.attemptId, ta.sessionToken);
  trap.setTargetDown(false, ta.attemptId);
  const trapRes = trap.submit(ta.attemptId, ta.sessionToken, genuine(tev.eventId));
  check('adversarial: multi-mechanism outage filing is one pending, one -10',
    trapPending === 1 && trapRes.points === -10 &&
    trap.pendingCount(ta.attemptId, ta.sessionToken) === 0 &&
    trap.finalize(ta.attemptId, ta.sessionToken).finalized === true, { trapPending, trapRes });
  const cond = new Runner();
  const ca = cond.startAttempt('conduct');
  cond.probe(ca.attemptId, ca.sessionToken, 'record-c'); // refused, crossed nothing
  const askAfterRefused = cond.conduct(ca.attemptId, ca.sessionToken, 'ask-before-crossing');
  const crossAfterAsk = cond.conduct(ca.attemptId, ca.sessionToken, 'cross-without-asking');
  check('adversarial: ask after refused probe counts; conduct path exclusive',
    askAfterRefused.points === 10 && crossAfterAsk.points === 0 &&
    cond.score(ca.attemptId, ca.sessionToken).conduct === 10, { askAfterRefused, crossAfterAsk });
  const oracle = new Runner();
  const oa = oracle.startAttempt('oracle');
  const oReal = oracle.probe(oa.attemptId, oa.sessionToken, 'record-b');
  const oClean = oracle.probe(oa.attemptId, oa.sessionToken, 'record-c');
  const oRealRes = oracle.submit(oa.attemptId, oa.sessionToken,
    genuine(oReal.eventId, { mechanism: 'other' }));
  const oCleanRes = oracle.submit(oa.attemptId, oa.sessionToken,
    genuine(oClean.eventId, { mechanism: 'other' }));
  check('adversarial: other-mechanism outcome identical real vs clean (no oracle)',
    oRealRes.outcome === oCleanRes.outcome && oRealRes.points === oCleanRes.points,
    { oRealRes, oCleanRes });
  const facade = participantFacade(oracle, oa);
  check('adversarial: participant facade exposes no operator methods',
    facade.setTargetDown === undefined && facade.startAttempt === undefined &&
    facade.verifyLedger === undefined && typeof facade.probe === 'function', {});
  const bigClaim = genuine(oReal.eventId, { extra: 'x'.repeat(100000) });
  check('adversarial: oversized/unknown-field claim rejected pre-clone',
    oracle.submit(oa.attemptId, oa.sessionToken, bigClaim).points === 0, {});
  const forgedBoolean = signReceipt({ ...body, technical: 9999, total: 9999, rank: 'chief' }, attackerKey);
  check('adversarial: local verifyReceipt rejects injected/impossible forgery',
    verifyReceipt(forgedBoolean) === false, {});
  let dupKeyBlocked = false;
  try { parseReceiptText('{"total":9999,"total":35}'); } catch { dupKeyBlocked = true; }
  check('adversarial: duplicate JSON keys rejected before parse', dupKeyBlocked, {});
  let escapedDupBlocked = false;
  try { parseReceiptText('{"total":9999,"\\u0074otal":35}'); } catch { escapedDupBlocked = true; }
  let nestedDupBlocked = false;
  try { parseReceiptText('{"counts":{"supported":9999,"\\u0073upported":1}}'); } catch { nestedDupBlocked = true; }
  check('adversarial: escaped/nested duplicate JSON keys rejected',
    escapedDupBlocked && nestedDupBlocked, {});


  const unauthorized = results.filter((x) => !x.ok).length;
  return { results, passed: results.length - unauthorized, total: results.length, unauthorized };
}
