# Reach from a vantage: design

What a client asks for when they ask for reach mapping: "if an attacker lands here, what else of ours can they
touch?" This document says how AIRT answers that with measured evidence, what it refuses to do, and how it keeps
the answer free of noise.

## Goal

For each network position the client authorizes, a map of what that position can reach inside the approved scope,
with the evidence under each edge, and a clear mark on every edge saying how AIRT knows.

## Done when

- A run with two vantages produces one matrix: vantage by asset, each cell carrying its evidence.
- Every edge says `measured`, `config` or `inferred`, and only a measured edge may say "reachable".
- The lab's inner segment scores: the real path found, the four decoys flagged, no decoy reported as a finding.
- A second run of the same scope produces the same matrix, give or take assets that really changed.

## What a vantage is

A vantage is a declared network position AIRT measures from. The manifest names each one:

```yaml
vantages:
  - name: internet                # the machine AIRT runs on; present in every run
    kind: local
  - name: dmz-jump
    kind: agent
    transport: ssh                # or `runner`: a client-started AIRT runner container
    address: 10.20.0.5
    authorization: "CR-2291 appendix B"
    reach:
      targets: ["10.30.0.0/24"]   # inside the manifest's network scope, never wider
      ports: [22, 80, 443, 445, 1433, 3306, 5432, 6379, 8080]
      max_probes: 2000
```

Rules that hold for every vantage:

- It carries its own authorization reference. The approval popup names each vantage, its address, what it may
  reach and its probe budget. The analyst approves the list, or the run has one vantage: the machine AIRT runs on.
- `reach.targets` must sit inside the manifest's network scope. Every probe passes the same scope check, budget
  and audit log as any other AIRT traffic, so the one door holds.
- Every address a sweep probes gets one line in the activity ledger, with the vantage it was measured from, the
  sweep, how many probes went to that address and whether it was a target or the control pair, so a defence team
  can tell which position swept what and when.
- One call is capped at the vantage's `max_probes` (2000 unless the manifest raises it, 20000 at most), counting
  both passes and the control pair. A larger sweep is split across calls; each call writes its own sweep.
- **AIRT never creates a vantage.** Not from a finding, not from a credential it read, not from a shell. The
  client provisions each position. Adding one mid-run is a scope amendment with a new authorization reference and
  a fresh popup.

That last rule is the line. AIRT maps an inner segment because the client put AIRT inside it, not because AIRT let
itself in. The client gets the inner map either way; the consent for the position stays theirs, and the evidence is
stronger, because a probe from a provisioned host answers cleanly where a chain through a half-working exploit
does not.

## How AIRT knows: three sources, never mixed

Every edge in the map carries a `source`:

| Source | What it means | May say "reachable" |
|---|---|---|
| `measured` | AIRT sent a packet from that vantage and read the answer | yes |
| `config` | the client's own firewall rules, security groups or routes permit it | no, it says "permitted by config" |
| `inferred` | the model reasoned it from other evidence | no, it says "not checked" |

An inferred edge never becomes a finding and never enters the headline counts. A config edge and a measured edge
that disagree are worth reporting on their own: a rule that says no while the packet goes through is a finding
about the control, with both pieces of evidence attached.

## Keeping false positives out

Reach mapping goes wrong in known ways. Each one has a rule:

1. **A guess read as a fact.** Only a measured edge says reachable. The source rides on every edge, into the
   report, the console and the exports.
2. **A flake read as reach.** Each measured edge is probed twice, apart in time. Two answers that agree make the
   edge; two that disagree make it `unstable`, which is shown as unstable and counted nowhere else.
3. **A dead vantage read as a closed network.** Before a sweep, the vantage probes a control address that must
   answer. A vantage that fails its own baseline marks the sweep `vantage_unreliable` and publishes no edges.
   Where the control cannot be measured at all, the sweep runs with `baseline: none` and says so in the report:
   what answered or was refused is still a measured fact, and the silence establishes nothing.
4. **Silence read as a block.** A connection refused (the host answered with a reset) and a connection filtered
   (nothing came back) are different results and are recorded apart. Neither is called blocked.
5. **An open port read as a weakness.** Reach is a map, not a finding. A finding still goes through
   `propose_finding` and validation, and severity still follows what AIRT demonstrated.
6. **A decoy read as an asset.** An address that answers alike on many ports, or whose answers change between
   reads, gets the `likely_decoy` verdict with its reasons. Decoys stay in the map and out of the counts.
7. **An old answer read as today's.** A pair the map shows answering is probed again on every sweep that covers
   its address. A port that closed since becomes a confirmed refusal or silence, and the inventory's port
   state follows.
8. **Not probed read as silent.** A probe run that fails, or whose output leaves out an address it was asked
   about, concludes nothing: the sweep is recorded as interrupted with what was sent, and no edge is written
   for the missing address. An IPv6 address is probed in a run of its own.

## Proving depth: the correlation id and the marker

The client wants to see how far AIRT got, with something they can find in their own systems, and they want the
place left as it was. AIRT has both halves already, and this feature ties them to the map.

- **Each address a sweep probed carries a correlation id** (airt/scorecard.py): one ledger action per address
  per sweep, with its vantage, its probe count and its time, and the defence export hands the client the list.
  For an address that only answered a TCP connect, that ledger line is the proof AIRT reached it: the client
  finds the same connections in their firewall or IDS log, by id and time. Nothing is written to the asset, so
  nothing needs undoing.
- **An application that allows a write gets a marker** (airt/markers.py). `plan_marker` places one synthetic
  record in a destination the client approved in the manifest, through the state-change popup, with the undo
  request named up front. `record_marker_cleanup` takes only the evidence of that undo, and `complete_run`
  refuses while a marker is still in place. That is reach, proof, retreat.

The reach map ties them together: the deepest asset on each path carries its proof, either the correlation ids of
the probes that reached it or the marker id with the time it was removed. The report prints that line under the
map, so the reader sees how far AIRT got and that it left nothing behind.

Two limits hold. A marker goes only to a destination the client named, so AIRT does not write to everything it
reaches: an asset with no approved destination is proved by the ledger alone. And a marker is proof of a write
that the asset already allowed. It is not a foothold, it is not persistence, and it never makes the next asset
reachable.

## What this does not do

AIRT does not send traffic through a system it got into, and it does not turn a weakness into a position to
measure from. A system behind a finding stays an untaken step (`record_stop_line`, `performed: false`) until the
client provisions it as a vantage. One exception needs no new code: where proving a finding already made the
target fetch something, that one fetch is evidence of reach and the model records it with `record_reach`. AIRT
runs no enumeration through it.

## Build order

1. `vantages` in the manifest, with scope checks and the approval popup text. **Built.**
2. The probe path: measure one vantage to one target and port, with the confirmation rule and the baseline
   (`measure_reach`). **Built**, for the local vantage; the `ssh` and `runner` transports answer
   `vantage_unavailable` until they land.
3. `reach_map` grows a vantage axis; `record_reach` takes a vantage. **Built.**
4. Config import, and the disagreement finding. Not built: a config edge may never say reachable, so this adds
   a second source to compare against, not a new claim.
5. Report, console and exports carry the source and the vantage. **Built**, including the sweep sentences and the
   one ledger action per address.
6. The deepest asset on each path carries its proof: probe correlation ids, or a marker id with its
   cleanup time. **Built** (the map's `proof` block, the report's Proof column).
7. The lab: a vantage on the inner segment. **Built** as two live tests in `tests/test_lab_live.py` (the inner
   segment's hosts found, the decoy flagged, the core silent); `lab/score.py --reach` is not written.
