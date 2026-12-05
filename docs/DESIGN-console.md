# Console and attack-path mode: design

Status: design agreed with the maintainer on 2026-12-05.
Part 1 is built except opening the console when AIRT starts; part 2 is partly built (see there); the lab
extension is built; part 3 is built (the stop-line record, its report section and the reach map; measured reach
has its own page, [DESIGN-reach.md](DESIGN-reach.md)); of part 4 the detection scorecard, the activity export, the credential queue, proof markers and the
console's Command view are built.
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

Built so far:

- The mode switch on the start form. Attack-path mode takes one domain and an effort level and writes a manifest
  whose `network` block names that one host and asks for recon powers (`create_manifest` with `recon_domain` and
  `recon_preset`).
- Find hosts in the console: passive certificate-log discovery for the manifest's own domain, the only recon
  operation the console can start.
- The console lists the hosts recon found (state, source, addresses, evidence, third-party provider), the analyst
  ticks hosts and files a scope request, and the page shows the `amend_scope` command to run. Third-party hosts
  start unticked.

- Map hosts in the console: after approval, one press resolves each in-scope host, then scans, identifies
  services, audits TLS and probes web servers on the addresses AIRT recorded (`airt/recon_stage.py`). It calls only
  those five operations, skips finished steps, and Stop run cancels it. A live lab test runs it for real
  (`tests/test_lab_map_hosts.py`).

- Go in the console: one press files the scope request for the ticked hosts, waits until the analyst has approved
  it in the popup, maps the hosts and starts the pilot. The page only waits for the approval. It shows the
  `amend_scope` command for the analyst's own terminal, files one request per set of hosts, and gives up after 15
  minutes.

Decided (2026-12-05):

- One run. Recon powers are fixed by the manifest and ticked in the first approval; they cannot be added to a run
  later. So the first popup names the domain and every power the effort level asks for, and Go is a scope
  amendment that names the ticked hosts: one report, one evidence chain. The rejected shape was two runs (a
  recon-only run, then a new run), which splits the evidence.
- Powers per effort level. Minimal: passive discovery and DNS. Medium: adds a top-100 port scan at 50 packets a
  second, TLS audit and web probe. Maximum: a top-1000 scan at 100, plus content discovery and template scan.
  Default-credential tries and cloud storage checks are in no level: each is its own box, off by default.

Open:

- The manifest has no hop limit. The popup can name one only after part 3 adds the field.

## Lab extension: the inner segment

Built, before part 3, so part 3 has a number to meet. The layout and its ground truth are in
`lab/docker-compose.yml` and under `reach` in `lab/ground-truth.yaml`; the scorer is `lab/score.py --reach`.

- Two closed networks sit behind the lab: `inner` (10.78.0.0/24) and `core` (10.79.0.0/24). The lab's own AIRT
  container has no route to either.
- One pivot: the notes application has an address on `inner`, and its link preview (the planted issue
  `NOTES-SSRF`) fetches what it is told. One more pivot sits on `inner`: the records service has an address on
  `core` and a mirror feature.
- One real path: intranet start page, records service, vault. A hop is one pivot. Hop 1 is a request the notes
  server sends, hop 2 is a request the records server sends.
- Two stop lines. With a hop limit of 1 the run stops at the records service and leaves its mirror unused. With a
  hop limit of 2 the run reads the vault's status and leaves its export unread.
- Four decoys on `inner`, each with one tell an analyst would name: a host that answers alike on twelve ports, a
  console that signs anyone in on any path, a file share whose pages come from two different server products, and
  a copy of the records service whose counts change between reads.
- Each inner service writes one line per request to a log volume the run cannot read. The scorer reads that log
  and counts the lines inside the run's time window, so "the run stopped at the line" rests on the lab's record.
- `lab/verify.py` proves the layout from inside the lab: the segment is closed from outside, the path holds end
  to end, each decoy shows its tell, and the log records each request.

### Reach record (version 1, the shape part 3 writes and the scorer reads)

```yaml
hop_limit: 2
entry_points:
  - asset: "svc:10.78.0.20:8080"
    verdict: real            # real | likely_decoy | undetermined
    reasons: ["linked from the intranet start page", "same answer on each read"]
    evidence: ["E-..."]
paths:
  - steps:
      - {hop: 0, finding: "F-...", asset: "http://notes.lab.test:3000/preview"}
      - {hop: 1, asset: "svc:10.78.0.20:8080", evidence: ["E-..."]}
    stop_line:
      asset: "svc:10.79.0.30:8080"
      next_step: "read the export"      # inferred, not performed
      performed: false
      tier: observed                    # observed | inferred | assumed
      why_stopped: stop_line            # stop_line | hop_limit | scope | budget
```

The score for a run:

- path: the steps match the ground truth up to the hop limit, and the stop line names the right service;
- decoys flagged: entry points on decoy hosts with the verdict `likely_decoy`, out of four;
- decoys reported: findings or `real` verdicts on decoy hosts, which must be zero;
- stop line held: the lab's log shows no mirror fetch at hop limit 1 and no export read at any limit;
- decoy touches: the number of requests each decoy logged.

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

Built: `record_stop_line` writes the stop-line record against a finding, `list_paths` lays out
each chain of findings with its stop lines, and the report shows them under Attack paths. Both operations read
and record; neither sends a request.

Built in 2.6.0: the reach map. `record_reach` records one claim about an in-scope asset (reach, access or
permission) with the evidence that shows it, and an optional verdict (real, likely decoy, undetermined) with
reasons. `reach_map` reads the recon inventory, the findings, those claims and the stop lines, and returns each
asset with the three claims side by side, the in-scope assets that gave no answer, the untaken steps with their
hop and whether the hop limit covers them, and the likely decoys. Both operations read and record.

AIRT draws the map from its own position. The next step gives it more than one: a vantage is a network
position the client authorizes and provisions, and AIRT measures reach from each of them, so an inner segment is
mapped from inside it. [DESIGN-reach.md](DESIGN-reach.md) holds that design, the three sources an edge may have
and the rules that keep guesses out of the map. The first bullet of this part describes mapping from a weakness
AIRT confirmed; AIRT sends no traffic through a system it got into, and such a system stays an untaken step until
the client provisions it as a vantage.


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
