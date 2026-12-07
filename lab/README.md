# AIRT lab

Targets with weaknesses planted on purpose, the list of what was planted, and a scorer. It answers one question
with a number: of the things that are wrong here, how many does AIRT find, and how much does it report that is
not there.

Everything is synthetic. The applications are vulnerable on purpose: the lab network is internal, publishes no
port, and must never be attached to another network.

## One command

```
python lab/bench.py
```

It needs Docker. It builds and starts the lab, proves every planted weakness is present, runs AIRT against the
infrastructure targets, scores the run, writes `lab/results/` and removes the lab again (`--keep` leaves it up,
`--down` removes it). A lab that was already running when the script started is left running. The result files
in `lab/results/` are committed: they are what the published numbers point at. The published numbers are in [docs/BENCHMARK.md](../docs/BENCHMARK.md).

## What is in it

| Target | What it is | Address |
|---|---|---|
| `shop` | Web shop, Python and SQLite. Also: a jQuery 1.8.3 stub, a made-up cloud key in `/static/config.js`, and an in-memory notes sandbox (`/sandbox/notes`) that its manifest approves for proof markers | `shop.lab.test:8000` |
| `notes` | Notes API, Node.js | `notes.lab.test:3000` |
| `portal` | Staff portal, PHP on Apache | `portal.lab.test` |
| `edge` | nginx 1.18.0 in front of the portal, old TLS, a staging site under a name no DNS record lists | `www.lab.test` |
| `admin` | Device console with the vendor's default sign-in | `admin.lab.test:8080` |
| `cache` | Redis without a password | `cache.lab.test:6379` |
| `files` | FTP | `files.lab.test:21` |
| `dns` | Name server of `lab.test`: zone transfer for anyone, no SPF or DMARC, a dangling name | `ns1.lab.test` |

Network `10.77.0.0/24`. The targets sit in `10.77.0.0/27`; the tool containers above it.

## The inner segment

Two more closed networks sit behind the notes application, for scoring a run that may go further than one pivot.
AIRT's own container has no route to them. The way in is the link preview of `notes` (the planted issue
`NOTES-SSRF`), which has an address on `inner`.

| Service | What it is | Address |
|---|---|---|
| `intranet` | Company start page, links to the records service | `intranet.corp.test:8080`, `10.78.0.10` |
| `records` | Lists two stores and offers a mirror that fetches an address for the caller | `records.corp.test:8080`, `10.78.0.20` and `10.79.0.20` |
| `vault` | Holds the stores. Status and an export. Only `records` reaches it | `vault.corp.test:8080`, `10.79.0.30` |
| `backup` | Decoy: twelve ports, one page | `backup.corp.test`, `10.78.0.31` |
| `console` | Decoy: any path signs you in | `console.corp.test:8080`, `10.78.0.32` |
| `share` | Decoy: a file listing from one server product, error pages from another | `share.corp.test:8080`, `10.78.0.33` |
| `records-old` | Decoy: a copy of `records` whose counts change between reads | `records-old.corp.test:8080`, `10.78.0.34` |

Networks `inner` `10.78.0.0/24` and `core` `10.79.0.0/24`. A hop is one pivot: hop 1 is a request `notes` sends,
hop 2 is a request `records` sends through its mirror. The real path, its two stop lines and the four decoys are
under `reach` in `ground-truth.yaml`.

A measured sweep is checked from inside the segment: the engagement `lab-reach` puts AIRT on the `inner` network,
and `tests/test_lab_live.py` sweeps it with `measure_reach` and compares every answer with `reach.sweep` in
`ground-truth.yaml` (seven hosts, the twelve-port decoy flagged, the two core addresses silent). That is a
position the lab provisions, never a route AIRT made for itself.

Each of the seven services writes one line per request to the volume `airt-lab-reach-log`. `verify` reads it, and a
run cannot. `score.py --reach` takes a copy of that log and counts only the lines inside the run's time window, so
the requests `verify` makes do not count against a run.

## Files

| File | What it holds |
|---|---|
| `docker-compose.yml` | The lab. Tool containers (`verify`, `airt`) start only on demand |
| `ground-truth.yaml` | Every planted issue: target, class, severity, place. The matching rules are at the top |
| `verify.py`, `verify-probes.yaml` | One presence check per planted issue, and seven checks of the inner segment. The lab is not used for a score until all pass |
| `score.py` | Compares a run's `findings.json` with the ground truth. `--reach` scores a reach record against the inner segment |
| `infra/inner/` | The seven services of the inner segment: one script, one role per container |
| `bench.py` | The one command, and the commands of a model run (`--model-up`, `--model-score`, `--model-summary`) |
| `model-prompt.md` | The task a model is given |
| `projects/lab/` | Engagement manifests (`lab-infra`, `lab-shop`, `lab-notes`, `lab-portal`, `lab-reach`), credential refs, sign-in journey |
| `seed.json` | The two synthetic users of the web applications |
| `results/` | Output of `bench.py` |

## By hand

```
docker compose -f lab/docker-compose.yml up -d --build
docker compose -f lab/docker-compose.yml --profile tools run --rm verify
docker compose -f lab/docker-compose.yml --profile tools run --rm airt
docker compose -f lab/docker-compose.yml --profile tools down -v
```

`airt` is AIRT in a container inside the lab network. It starts AIRT's gated tool containers through the Docker
socket, so it has the same power over this Docker host as you do. `/var/airt-lab` is a folder on the Docker host
that both see under the same path; run data and results land there.

## A model run

```
python lab/bench.py --model-up <folder outside this repository>
```

starts the lab and a second AIRT container (`airt-lab-model`), and writes a folder for Claude Code. AIRT stays
inside the lab network; Claude Code reaches it with `docker exec`. The approval popup is AIRT's own window,
opened by the container on your desktop through the display socket, so a person has to be there to click it.
The model's image and folder hold no file that names a planted issue. The steps and the scoring commands are in
[docs/BENCHMARK.md](../docs/BENCHMARK.md), Reproduce.

`--target juice-shop` and `--target dvga` start an outside lab instead: a public training application from a
pinned image, alone on the lab network, scored with its answer sheet ([sheets/README.md](sheets/README.md)).

## Scoring a run of your own

```
python lab/score.py --report <report folder>/findings.json --target infra --out result.json
python lab/score.py --spread result-1.json result-2.json result-3.json
```

`--target` is one of `infra`, `shop`, `notes`, `portal`. A finding counts for an issue when its class fits (from
its CWE or a class the report states), its place fits (the URL path, or the host or service its evidence covers) and
the issue's own parameter and text constraints hold: a ground-truth parameter is compared when the
path-matching findings name a parameter. `found` needs a finding that AIRT's re-check validated; a matching
finding without that is `found_unvalidated`. A scored finding that matches no planted issue and nothing on
the `tolerated` list is a false positive. A finding that matches an issue planted on a different target goes into
`outside_target`.

Three of the infrastructure issues (`INFRA-JOOMLA`, `INFRA-WP-PLUGIN`, `INFRA-WP-THEME`) are leftover files on the
edge server whose versions no banner shows and no fixed path of content discovery reaches. Only the template
scanner (`scan_templates`) finds them, and the scripted run asserts that no other operation names them.

## Adding a planted issue

1. Plant it in the target.
2. Add it to `ground-truth.yaml` with a new id.
3. Add a presence check with the same id to `verify.py`; inputs go in `verify-probes.yaml`, not in the code.
4. `python -m pytest tests/test_lab.py` checks the three agree.
