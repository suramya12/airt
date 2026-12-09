# AIRT

[![Version 2.7.0](https://img.shields.io/badge/version-2.7.0-1E3A5F)](CHANGELOG.md)

AIRT runs checklist-driven web security assessments and records what it tested, what it found, and what needs
review. Use it through an AI coding client such as Claude Code or Codex, or through AIRT's built-in chat.
The engagement manifest defines the authorized targets and limits. Use AIRT only with permission to test them.

## A run from scope to report

```mermaid
flowchart TD
    Scope["Scope manifest and checklist"] --> Start["Create the run"]
    Guard["Client guard hook when required"] -.-> Start
    Start --> Passive["Passive checks and mapping"]
    Start --> Popup["Analyst run approval popup when required"]
    Start -->|Routine active work under auto| Active["Authorized active work"]
    Popup --> General["General: per-step approval or a standing allowance"]
    Popup --> Master["Master: up-front approval for enabled steps"]
    General --> Active
    Master --> Active
    Passive --> Evidence["Evidence and coverage"]
    Active --> Evidence
    Evidence --> Draft["Draft report"]
    Evidence --> Proof["Finding proposal and validation"]
    Proof --> Draft
    Proof -.-> Review["Analyst confirms findings in a separate popup"]
    Review --> Final["Final report"]
```

The analyst sets the scope and authorization reference before testing. Passive checks can run before the approval
popup. `active_testing: auto` pre-authorizes routine active operations. Model-written requests, autonomous mode
and requested recon powers still require the popup. In Claude Code and Codex, the [guard hook](docs/GUARD.md)
must see the start call and restricts other tools while the run is open.

The popup's General and Master settings both apply within the run's scope, budget and time window. Master covers
manifest-enabled state-changing proofs and their recorded undo requests, proof markers, consequential checklist
steps and credential identity checks. AIRT records each covered decision. Scope amendments, finding confirmation
and retest decisions have separate analyst approvals. [Approval details](docs/GUIDE.md#who-approves-what)

The local **TSUBA** console shows the assessment name and target in the header and browser tab. It selects the
most recently started run that is still running, or the newest run if none is running. It respects a manual selection.
It shows live activity, findings and approvals that need your attention.

## What the run tested

```mermaid
flowchart TD
    Cell["A surface, parameter and applicable class"] --> Open["Open"]
    Open --> Evidence["Matching evidence"]
    Evidence -->|Clean depth floor met or finding linked| Tested["Tested: clean or vulnerable"]
    Open -->|One request of the class shows it has nothing to work on| NA["Not applicable"]
    Open -->|Record a refusal| Skipped["Not tested"]
```

A clean result needs evidence that meets the class's depth floor, the minimum number of distinct test families.
A vulnerable cell needs evidence and a linked finding. A cell is recorded not applicable only after one request of
the class reached it (`not_shown` until then); AIRT itself closes the classes whose technology the run never saw.
AIRT reports the share of applicable cells tested.
Checklist rows have their own states and verdicts.

- **Payload sweeps** use deterministic detectors. A strong signal becomes a candidate after it repeats and a fresh
  control supports it. XPath injection has its own class and detector. AIRT records sweep evidence for review.
- **Access replay** (`access_replay`) compares responses to an eligible signed-in request across available sessions
  and anonymous access. It records observations and returns leads for review.
- **Browser XSS proof** uses `browser_xss_check` and `browser_xss_sweep` to observe script execution against a
  baseline. `browser_xss_watch` observes execution on a page that displays stored content.
- **Sessions** stay on the host. When enabled for an approved autonomous run, a gained session links back to the
  sign-in evidence. `session_reopen` can restore an account, gained or token session.
- **Hints and reflection lenses** flag questions for the tester. The coverage gate checks for lens answers after
  the other completion requirements are met. A hard stop can end the run with coverage gaps.
- **Target silence** stops a request batch from starting further items, which return `not_sent`. AIRT refuses
  repeats of suspect tests with `preceded_outage`; once `target_health` sees the target answer again, a GET that
  asked no work of the server may go out once more. The silence section of the report lists what ran beforehand.

[Coverage classes and depth floors](docs/FEATURES.md#vulnerability-classes)

## Infrastructure and reach

```mermaid
flowchart TD
    Scope["Approved network scope and recon powers"] --> Recon["Map in-scope hosts, ports, services and TLS"]
    Scope --> Discovery["Discover host names"]
    Recon --> Inventory["Asset inventory with scope status"]
    Discovery --> Inventory
    Inventory -->|In-scope hosts and services| Cells["Infrastructure coverage cells"]
    Cells -->|Required recon complete| Tests["Eligible infrastructure tests"]
    Inventory -->|Unapproved discoveries| Untested["Listed without active testing"]
    Tests --> Surface["Attack surface section"]
    Untested --> Surface
    Inventory --> Surface
    Scope -.-> Reach["Measure reach from declared network positions"]
    Reach --> Map["Reach map in the report"]
```

AIRT requires the gated runner for recon operations that use network tools. Reach measurements distinguish
answered, refused, no answer and unstable. Only a confirmed answer establishes measured reach.
[Network scope](docs/SCOPE.md) · [Recon operations](docs/RECON.md) · [Reach measurements](docs/DESIGN-reach.md)

## Install and quick start

Install Python 3.11 or newer. First setup needs internet access for the Python packages and the browser.

```sh
git clone https://github.com/suramya12/airt.git
cd airt
```

Windows (PowerShell)

```powershell
powershell -ExecutionPolicy Bypass -File .\setup.ps1
.\airt.ps1 start --builtin
```

macOS and Linux

```sh
chmod +x airt.sh
sh ./setup.sh
./airt.sh start --builtin
```

1. Choose a provider in the built-in chat, then open **New engagement**. Enter an authorized target, its
   authorization reference and environment. The console uses the bundled web checklist by default.
2. Ask the chat to run the passive checklist checks and use **Status** to follow the run. If AIRT requests
   active approval, the console shows the analyst's terminal command. The popup displays scope, powers and budgets.
3. Use **Build report**, then **View report**. The HTML report shows coverage gaps, findings with cited evidence
   and remediation. The final report includes findings the analyst confirmed.

The launcher menu also shows commands for external clients. See the [user guide](docs/GUIDE.md) for setup
options, client wiring, signed-in assessments, reports and retests.

## Documentation

- [Features](docs/FEATURES.md) covers the assessment stages and test classes.
- [Operations](docs/OPERATIONS.md) lists registered operations and the traffic they send.
- [Tools](docs/TOOLS.md) covers scanner integrations and the sealed runner. ZAP and Burp scanners send their own
  traffic outside AIRT's request proxy.
- [Trust boundary](docs/TRUST-BOUNDARY.md) and [guard hook](docs/GUARD.md) describe enforcement.
- [Status](docs/STATUS.md) lists verified capabilities. [Benchmarks](docs/BENCHMARK.md) records lab results.
- [Changelog](CHANGELOG.md) records release changes. [Contributing](CONTRIBUTING.md) covers development and tests.

## License

[MIT](LICENSE).

Built with the assistance of Claude Code.
