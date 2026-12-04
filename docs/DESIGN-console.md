# Console and attack-path mode: design

Status: design agreed with the maintainer on 2026-12-05. Part 1 is built except opening the console when AIRT starts; parts 2 to 4 are not built.
This file states what each part does, its bounds, and how it is accepted. It holds no test content.

## Goal

A security lead starts AIRT, fills in one form, ticks what to assess, approves once in the desktop popup, and
comes back to a report that shows how far an attacker could get and why each step is believed.

## Done when

- The console covers the whole flow without the command line: start, approve (popup), watch, stop, read the report.
- A lab with one real path and four decoys produces a report with one path and four decoys flagged, none of the
  decoys reported as findings. The number is published in `docs/BENCHMARK.md`.
- Every rule below is enforced by code and has a test.

## Rules that hold in every part

1. One door: every capability is a typed operation that passes the scope check, the budget and the event log.
2. Nothing sends traffic until the popup has named it. The console never approves anything.
3. Reach, prove, stop: AIRT goes as far as the approved bounds allow, records evidence that the next step is
   possible, does not take it, and returns.
4. No real data is taken. Access is shown by structure, counts, masked captures and hashes.
5. Nothing is left running on a host. Everything AIRT creates is listed in an exit ledger and removed or flagged.
6. The client's logs and security tooling are read only when the client provides them, and are never changed.
7. People are out of scope: the approval does not cover them.
8. A step that changes state needs its own popup approval and is off by default.

## Part 1: console basics (extends `airt ui`)

- Start form: assessor name; effort preset minimal, medium, maximum (the intake presets `light`, `standard`, `deep`).
- Findings list for the selected run.
- Run-level pause, resume and stop, wired to the existing operations.
- Activity viewer: a read-only feed of the run's event log, with the budget used.
- In-page report view: built. Later in this part: opening the console when AIRT starts (still open).

## Part 2: recon, select, go

- Mode switch on the start form: assessment of the given target, or attack-path mode.
- Attack-path mode runs recon on the given domain first (its own popup, recon only).
- AIRT lists candidate scopes with the evidence that ties each to the client. Hosts that belong to a third party
  are flagged and unticked by default.
- The analyst ticks scopes and presses Go. The popup names exactly those scopes, the internal ranges and the hop
  limit. One approval, then the run goes on alone until the report.
- The run pauses and asks on anything unexpected: an unlisted host, shared infrastructure, a rise in errors.

## Part 3: reach and the stop-line record

- From a confirmed weakness, AIRT maps what is reachable inside the approved ranges, read-only, up to the hop limit.
  Each hop is checked against scope before it is sent, because traffic that starts on a client host does not pass
  AIRT's own proxy.
- Each entry point gets a verdict: real, likely decoy, undetermined, with the evidence. Decoys are logged with
  timestamps and are not reported as findings.
- Every path ends in a stop-line record:
  1. how AIRT got here (the chain of findings),
  2. what it saw (evidence ids),
  3. what the next step would do, labelled "inferred, not performed",
  4. the confidence tier with its reasons: observed, inferred, assumed,
  5. why AIRT stopped.
- Planted markers, when used, are named in the popup, tracked in the exit ledger and removed.

## Part 4: detection scorecard

- The event log doubles as an activity ledger: time, source address, step id, technique reference.
- The client's team marks each step caught, late or missed. A block or disconnect AIRT met is recorded as a
  response observation.
- Pacing is a rate limit and an agreed test window with a contact on the client side.

## Build order

Part 1, then part 2, then the lab extension (internal segment, decoys), then part 3 against that lab, then part 4.
Part 3 is not built or run unattended before the lab can measure it.

## Not in this design

Messages to staff, anything that hides AIRT's activity from its own log, long-lived agents on client hosts,
copying real data.
