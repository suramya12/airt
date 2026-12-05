# Roadmap

What comes after 2.6.1, in order. [STATUS.md](STATUS.md) says what is tested today and how, and
[LIMITATIONS.md](LIMITATIONS.md) says what AIRT does not do. [Back to the README](../README.md)

## 1. Measure it with models

Two model runs are on record: Claude Opus 5.5 found 15 of the lab's 16 infrastructure issues and Claude Sonnet 5.5
found 11, one run each ([BENCHMARK.md](BENCHMARK.md)). Next:

- Run the released kit from a clean folder against the practice targets (web applications, an API, a GraphQL
  service, known-vulnerable services and ten XBOW challenges) with Sonnet 5.5 and Opus 5.5, score each target and
  fix what the runs show. The aim is a mid-size model that scores like a strong one.
- Run the lab's three web applications with a model. Repeat each run three times and publish the spread, the
  tokens and the cost.
- Drive what no model has used yet: the payload sweep, the identity check (it has never called a real provider),
  a proof marker with its undo, a scorecard filled from a defence team's file, approvals given up front, a recheck
  of a fixed finding, the session pack, the reach map and its sweeps, firewall labelling, component and secret
  leads, and stop-line records.

## 2. Reach from more positions

- The `ssh` and `runner` transports. Today a sweep measures from the machine AIRT runs on. A second vantage can
  be declared and approved, and it answers `vantage_unavailable`.
- Reach read from configuration the client hands over, and a finding where configuration and measurement
  disagree. A configuration edge never says reachable.
- `lab/score.py --reach` for sweeps.
- A check that the evidence behind a reach claim came from the asset it names. Today AIRT checks that the asset
  is in scope and that the evidence belongs to the run; the reviewer reads the evidence.

## 3. Proofs still owed

- A guard refusal watched inside Codex. In Claude Code the guard refused a call during a model run.
- The sealed runner on Linux and macOS Docker, `setup.sh` with a full engagement on Linux, and any run on macOS.
- Live runs of the adapters: ZAP passive and active, a Burp Pro scan, a newman collection.
- sqlmap, ffuf and nuclei through `run_shell` in the sealed runner against a live target. Their tests use stub
  programs.
- Pilot mode with a live free model, and the built-in chat with a paid provider and a real OS keychain.

## 4. Depth

- Infrastructure: UDP, directory services, cloud beyond storage, default sign-ins beyond HTTP Basic.
- The payload sweep for classes that need a callback or a second request (SSRF, XXE, stored XSS).
- Checklist rows for the eight passive scanner alerts that link to none.
- A stronger approval path (an organisation channel or an OS key signature) and signed manifests.
- Coverage surfaces keyed by origin as well as by method and path.
