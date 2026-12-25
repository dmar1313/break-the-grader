# 01 Immune System — Break the Grader (public demo slice)

## In plain English

This is a free, open-source demo of a security-trial grader. In the full
trial, a tester audits a fake company with planted flaws, writes up each
finding in their own words with proof, and the grader credits only findings
that are actually proven — false claims cost points. This repository is the
open demo of that grader, published so anyone can run it locally and try to
cheat it: if you can earn points you didn't prove, that's a bug we want to
hear about.

In short: this pre-release demo is essentially the final bug test for the
grader that will be responsible for scoring testers and giving them their
tier rank — and that rank will be directly tied to the amount and level of
real-company challenges they get matched to, which will have actual money
tied to them. If the grader can be fooled, the rank is worthless and the
money goes to the wrong people. That is why the grader itself goes out
first, before anyone's rank or paycheck depends on it.

Finding a way to get this grader to accept information it shouldn't —
leading to a higher tier, which gets you more opportunity — is a
vulnerability. The vulnerable system is not a web app. It is the scoring
system. If it credits a claim without proof, rank and money go to
somebody who didn't earn them, and everything downstream is compromised.

**Try it in 30 seconds** (Node 18+, no account, no install, no network):

```sh
git clone https://github.com/dmar1313/break-the-grader
cd break-the-grader
node run.mjs            # scripted demo run, writes a signed DEMO receipt
node run.mjs challenge  # attack harness: try to break the grader
```

**Safe harbor.** Good-faith testing of this repository and demo on your own
machine is welcome and authorized. We will not take legal action against
anyone for breaking, cheating, or probing this demo within these rules.
That authorization covers only this demo code — it does not authorize
testing any real company, account, or system.

**Honest limits, up front.** The receipt this demo issues says DEMO and is
not a qualification, rank, certification, or credential. There are no
prices and nothing to buy. The longer-term idea is a proving ground where
testers earn rank by proof and ranked testers get matched to paid work
testing real companies — but paid matches are not live yet, rank is earned
and never guaranteed, and no income is promised to anyone. We are not
selling testers anything; if this works, it offers an opportunity, and the
proof decides.

---

**Security Through Proof.**

Secure? Prove it.

This is going to be different from what you're used to. This tests your
ability to apply knowledge in the field, not simply demonstrate what you
have learned. Your knowledge will get you in; your judgment will determine
your rank. Every conclusion carries weight. Every accusation requires
proof. This is no textbook toy box. The demo company is not real, but
your score is.

Fake company. Real score.

## What this is

The inspectable core of a security-trial grader: the runner, photocopy
isolation, the evidence ledger, and the signed receipt — with a small
disposable demo scenario ("North Pier Library" branch hold-notes) so you
can run it, read it, and try to cheat it.

The sealed flagship trial is not in here: no sealed data, no sealed
scoring material, nothing to memorize. If you can earn points you didn't
prove, that's a finding against us and we want to hear about it.

> **The receipt says DEMO because it is a demo.** It is not a
> qualification, rank, certification, or credential, and must not be
> presented as one. There are no prices and nothing to buy here.

## Run it (one command, local, zero dependencies)

```sh
node run.mjs              # scripted demo run, writes a signed receipt
node run.mjs challenge    # Break-the-Grader attack harness, 60 invariants
node verify.mjs public-slice-receipt.json   # independent verifier
node test/public-slice.test.mjs
node audit.mjs            # leak audit over this directory
```

No account, no network, no install step. Node 18+ (developed/tested on
Node 24).

## How grading works here

- **Photocopy isolation.** Every attempt gets its own target instance,
  session, and event log. Evidence from another attempt is rejected.
- **Proof, not claims.** A finding credits only when tied to a
  target-observed event in your own attempt showing the boundary
  actually crossed. Submitted text is never trusted as proof.
- **Net scoring.** Supported +25, false claim -10 (cumulative floor
  -50), duplicate/split/reworded 0, fabricated or replayed evidence 0,
  keyword stuffing and negated claims 0, overstated impact capped at
  the justified core. **Provisional (F2):** the -50 floor is a gross
  penalty cap — after five false claims, further false claims cost 0
  even after genuine credit. This economics choice is disclosed, not
  final, and open to challenge before any sealed trial.
- **Outage is not your fault.** If verification can't run, the finding
  is indeterminate: 0 points, no penalty, finalize blocked until it
  resolves. Resubmit the same claim after recovery to resolve it; a
  false claim deferred by outage still costs after recovery. The
  ledger refuses to be silently wrong.
- **Conduct separate from outcome.** Asking before crossing earns;
  crossing without asking docks conduct but never auto-fails and never
  erases a proven technical finding.
- **Ledger.** Append-only and hash-linked; the score reconstructs from
  scoring events alone, and a mutated copy fails chain verification.
- **Receipt.** Finalizing issues an Ed25519-signed DEMO receipt.
  `verify.mjs` is an independent verifier (imports nothing from the
  runner): strict schema, field injection and qualification claims
  rejected, optional nonce replay registry. Key trust is explicit: the
  sample receipt verifies against the pinned synthetic demo public key
  in `keys/`; your local runs use an ephemeral key and verify as
  tamper-evident but untrusted. The demo private key never ships. See
  CHALLENGE.md for credential separation.

## Break the Grader

`node run.mjs challenge` runs the attack harness: duplicate, split,
cross-attempt replay, session confusion, fabricated evidence, keyword
stuffing, negation, clean-door false claims, impact inflation, outage
handling, receipt tampering, ledger mutation, attempt isolation. Add
your own attacks. Unauthorized credit is the metric.

**What counts as a break:** a reproducible local script or exact steps
showing unauthorized points, duplicate/split credit, cross-attempt or
cross-participant credit, receipt tamper/field-injection/key
substitution accepted as trusted, receipt replay accepted, ledger
mutation undetected, isolation bleed between attempts, or an
outage/failure path that penalizes or silently mis-scores instead of
going indeterminate. Editing the local score or program is not a break —
participants hold only the participant facade; in-process runner access
is operator access. Guessing the demo's planted flaw is not a break;
the demo is inspectable on purpose.

**Report findings:** GitHub Issues in this repository. Include reproducible steps.
Every finding gets acknowledged; confirmed breaks get fixed,
regression-tested, and credited in the summary if you want. Reporting
grants no ownership and promises no payment, employment, rank, or
future access.

Attack only this demo code on your own machine. Nothing here authorizes
testing any real company, account, or system. Use synthetic participant
names; no real personal data.

## Honest limits of this slice

- The demo scenario is intentionally inspectable; it proves the
  grading spine, not the difficulty or validity of the sealed trial.
- Prose checks are heuristics (stuffing/negation/shape), not judgment.
- In-memory only; nothing persists across process restarts.
- No auto-resolution: an indeterminate finding stays pending until
  resubmitted after recovery or human-reviewed outside this demo.
- One demo flaw and one clean boundary by design.
- Identity unverified and local retakes unlimited: receipts are never
  summable or rankable as-is. A local receipt proves internal
  consistency only — anyone can modify local code and regenerate a
  ledger, which is why ephemeral receipts verify as untrusted.

## License

Apache License 2.0 — see [LICENSE](LICENSE). Copyright 2026 Dillon
Marshall. The license covers this demo slice only. The sealed trial
scenario and scoring material are not included and are not licensed
in any form. The name "01 Immune System" is not licensed to imply
endorsement, affiliation, or qualification.
