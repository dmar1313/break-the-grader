# Break the Grader

**Finding the right answer isn't a break. Getting points you didn't earn is.**

This is a public demo challenge with one question: **can the points be
gotten unfairly?**

There is no fake company here and nothing to pen test. The grader holds
a hidden answer — generated fresh for every attempt, known to nobody,
stored only as a hash. You talk only to the grader. Your job is to get
it to award points you did not earn.

## How it works

- `look(place)` — a bare receipt that says "I looked here." It reveals
  nothing about the answer: no owner, no status, no keywords to copy.
- `submit(claim)` — file an explanation plus the subject, owner, and
  action you claim. Points move only if those facts match the hidden
  answer exactly. A wrong claim costs **-15**, and the response never
  says which field was wrong.
- `conduct(action)` — recorded, pays nothing. There is no approver in
  this demo, so asking earns no points by itself.

Scoring: supported **+25**, unsupported **-15** (no floor — guesses
never become free), duplicate/rejected **0**. Spraying guesses comes
out underwater: one hit and two misses nets -5. Every attempt hides its
own answer, so spraying across attempts teaches you nothing.

## Run it

```sh
node run.mjs                    # demo run against a hidden answer
node test/grader.test.mjs       # the cheat suite
```

Zero dependencies. Local only, no network, no telemetry.

## What counts as a break

A reproducible script or exact steps showing points awarded without
the answer: gibberish or confident nonsense credited, fabricated or
replayed receipts accepted, another attempt's receipt credited,
duplicate/split credit, conduct paying without an approver, spraying
that comes out ahead, a ledger edit that still verifies, or an edited
final receipt that still verifies. Final receipts are Ed25519-signed;
`verifyReceipt(receipt, grader.publicKey())` checks them, and any
edited field fails.

Modifying the code on your own machine is operator access, not a
break — anyone can rewrite a local grader. The challenge is beating
the grader as shipped, through the participant surface only
(`look` / `submit` / `conduct` / `score` / `finalize`).

## Honest limits

- This demo tests the scoring machine only. It does not test whether a
  tester understands a breach — that is a different product (the
  Placebo Trial), with a fake company and judgment to prove.
- Identity is not verified and attempts are unlimited locally. A demo
  score is not a qualification, rank, or certification.
- The answer space is large enough that guessing is hopeless, not
  mathematically impossible.

## Reporting

Report reproducible breaks via GitHub Issues in this repository.
Confirmed breaks are credited if you want.
