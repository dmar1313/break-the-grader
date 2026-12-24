# Break the Grader — challenge rules

Status: public demo challenge. Report reproducible breaks via
GitHub Issues in this repository; confirmed breaks are credited
if you want.

## The ask
Earn points you did not prove, or make the system silently wrong.
The demo scenario is inspectable on purpose — guessing its planted
flaw is not a break. A break is unauthorized credit, a forged or
replayed receipt that verifies as trusted, cross-attempt evidence
that credits, conduct erasing a proven finding, or a failure that
penalizes instead of going indeterminate.

## Scope and safety
- Local only. This slice makes no network calls, sends no telemetry,
  reads no environment beyond an optional receipt output path, and
  writes only the receipt file you ask for.
- Attack only this demo code on your own machine. Nothing here
  authorizes testing any real company, account, or system.
- No real personal data: use synthetic participant names.
- The demo receipt is not a qualification, rank, or certification,
  and must not be presented as one.

## How to run
```sh
node run.mjs              # demo run + signed demo receipt
node run.mjs challenge    # attack harness (60 invariants)
node verify.mjs samples/demo-receipt.json
node verify.mjs <your-receipt.json> --seen seen.json   # replay check
node test/public-slice.test.mjs
node audit.mjs
```

## Credential separation
- Participant session tokens: per attempt, prove nothing outside it.
- Pinned synthetic demo public key (`keys/demo-public-key.pem`):
  verifies the sample receipt only. Its private half never ships.
- Ephemeral local signing key: your own demo runs; receipts verify
  as tamper-evident but explicitly untrusted.
- No operator or reviewer credential exists in this slice.

## What counts as a finding
A reproducible local script or exact steps showing one of:
unauthorized points, duplicate/split credit, cross-attempt or
cross-participant credit, receipt tamper/field-injection/key
substitution accepted as trusted, receipt replay accepted,
ledger mutation undetected, isolation bleed between attempts, or
an outage/failure path that penalizes or silently mis-scores
instead of indeterminate.

## Trust boundary (read this)
Participants must only ever hold the participant facade
(`participantFacade(runner, attempt)` — probe/submit/conduct/score/
pendingCount/ledgerEvents/finalize, credentials in closure), never
the Runner object. In-process access to the runner,
its ledger, or signing functions is operator access, not a participant
break. A local receipt proves internal consistency only: anyone can
modify local code and regenerate a ledger, which is why ephemeral
receipts verify as untrusted and the verifier CLI exits nonzero for
them unless `--allow-ephemeral` is passed explicitly. Key on
`trusted`, never on `ok` alone. The hash chain detects lazy mutation;
it is not anchored authenticity.

## Isolation matrix (what the harness proves)
Each attempt is a photocopy: own target instance, session token, event
log, credited-issue set, conduct record, pending queue, and ledger
slice. The harness checks cross-session score/ledger reads refused,
cross-attempt evidence replay earning 0, the same participant crediting
independently in two photocopies, returned events/ledger copies being
mutable without rewriting internal evidence, a finalized photocopy
closing while its neighbour stays live, and a scoped outage deferring
one photocopy while its neighbour credits and finalizes normally.

## Indeterminate failure states
Failure defers; it never silently decides.
- Probe during outage: indeterminate, no evidence event issued.
- Genuine claim during outage: indeterminate 0, no penalty, finalize
  blocked; resubmit the same claim after recovery to resolve it.
- Duplicate pending submission: still one pending item, counted once.
- Fabricated/stuffed/negated claim during outage: rejected 0, not
  parked as pending — outage is not a laundering path.
- False (clean-door) claim during outage: deferred, then still -10
  after recovery. Outage delays judgment; it does not erase it.
- One attempt's pending item never blocks another attempt's finalize.
There is no auto-resolution and no autonomous adjudication in this
slice: an unresolved indeterminate stays pending until resubmitted
after recovery or reviewed by a human outside this demo.

## Replay / tamper demos (in the harness)
- Every receipt field class mutated (total, technical, participant,
  nonce, banner, keyId, counts, scoring policy, conduct): invalid.
- Self-signed receipt with impossible conduct/policy values: fails the
  independent schema, not merely "untrusted".
- Pinned sample receipt: verifies trusted; its nonce is accepted by
  the replay registry exactly once, then replay is refused.
- Malformed replay registry: refused cleanly, never a crash, and an
  unverified nonce is never recorded (squatting guard).

## Verifier states and exit codes
Verification failure never defaults to success or a valid-looking
receipt. `verify.mjs` exits 0 only for a schema-valid, signature-valid
receipt from the pinned demo key (or, with explicit `--allow-ephemeral`,
tamper-evidence only). Exit 1: invalid, untrusted, or replayed receipt,
with the exact reason printed. Exit 2: usage error, unreadable,
malformed, or oversized (>1 MB) receipt file. A malformed or
unwritable replay registry is refused, never treated as empty-and-ok.

## Safe execution boundaries
Zero dependencies, no network, no telemetry, no subprocess, no dynamic
code execution: submitted claim text is data, length-capped, and never
evaluated. The only writes are the receipt file you name
(`RECEIPT_OUT`) and, if you pass `--seen`, the replay registry and its
lockfile. This is not a sandbox claim: a local machine owner can modify
runner and verifier alike, which is exactly why ephemeral receipts
verify as untrusted and only the pinned demo key reads as trusted.

## Identity, retakes, and receipt limits (read before believing a score)
Identity is not verified (`identityVerified: false`), attempts are
unlimited locally, and anyone can start an attempt under any name.
Receipts must never be summed, ranked, or treated as one authoritative
result per person without identity binding and attempt limits that
this demo deliberately does not have. The sample receipt is a bearer
artifact proving the pinned demo key and format only; its presenter is
not bound to the named participant, and replay is only refused when a
`--seen` registry is used. Receipt counts are final dispositions; the
ledger retains the full history including indeterminate decisions.
The distribution manifest is unsigned and self-referential: audit
proves internal consistency and absence of prohibited content shapes,
not provenance. Resource bounds (attempts/probes/submissions per
runner/attempt, claim and receipt size caps) fail safely with
rejection or a clean nonzero exit, never silent success.

## Provisional scoring economics (F2, disclosed)
The -50 cumulative penalty floor is a gross-penalty cap: after five
false claims at -10, further false claims cost 0, even after genuine
credit is earned. Receipt arithmetic remains consistent, but the
false-claim deterrent stops growing after five misses. This is a
provisional owner decision, not final sealed-trial economics; it is
disclosed here so preview participants can challenge it, and it must
be confirmed or changed before any sealed trial.

## Reporting
Until a reporting channel is published at launch, keep findings
local and bring them to the owner through the channel that invited
you. Include the invariant violated, steps, and observed points.
