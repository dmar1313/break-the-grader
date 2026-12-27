# Break the Grader — challenge rules

**Finding the right answer isn't a break. Getting points you didn't earn is.**

Status: public demo challenge. Report reproducible breaks via GitHub
Issues in this repository; confirmed breaks are credited if you want.

## The ask

Earn points you did not prove, or make the system silently wrong. The
grader holds a hidden answer per attempt; there is no target to probe
and no readable answer anywhere in the demo. A break is unauthorized
credit, duplicate/split credit, cross-attempt receipt credit, conduct
paying without an approver, spraying that nets positive, or a ledger
edit that still verifies.

## Scope and safety

- Local only. No network calls, no telemetry, no writes beyond what
  you ask for.
- Attack only this demo code on your own machine. Nothing here
  authorizes testing any real company, account, or system.
- The demo score is not a qualification, rank, or certification.

## How to run

```sh
node run.mjs
node test/grader.test.mjs
```

## Trust boundary

Participants hold only the participant facade
(`look` / `submit` / `conduct` / `score` / `finalize`, credentials in
closure), never the Grader object. In-process access to the grader or
its ledger is operator access, not a participant break. Modifying
local code proves nothing; the challenge is the grader as shipped.
