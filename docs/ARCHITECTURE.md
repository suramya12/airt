# AIRT architecture

AIRT is a single Python package (`airt/`) with one operation registry. Every client (Claude Code over MCP,
Codex CLI over the launcher, the built-in `airt chat`) calls the same registered operations, and every operation
goes through the same scope, approval and budget checks in the registry and in the operation before it touches the
target. The model never reaches the target any other way. ZAP and Burp send their own traffic: AIRT scope-checks
what it imports from them, and the report says so.

![How AIRT is built: chat client, AIRT's typed operations with scope, approval and budget checks for each operation, the evidence log, what AIRT drives (ZAP and Burp send their own traffic), the authorized target and the report](img/airt-architecture.svg)

## Components

```mermaid
flowchart LR
  subgraph People["People"]
    A["Analyst"]
    POP["Approval popup<br/>(trust/provider.py)"]
  end

  subgraph Clients["Chat clients"]
    CC["Claude Code<br/>MCP (mcp_server.py)"]
    CX["Codex CLI<br/>launcher (cli.py)"]
    AC["airt chat<br/>chat.py, chat_workers.py,<br/>review_chat.py"]
    PI["Pilot mode (built-in chat)<br/>pilot.py, pilot_detect.py<br/>AIRT drives, model answers JSON jobs"]
  end

  subgraph Core["AIRT core"]
    BR["Bridge + op registry<br/>bridge.py, ops.py<br/>(human_only ops hidden)"]
    AZ["Authorization<br/>authz.py, decisions.py"]
    SC["Scope<br/>scope.py, manifest"]
    COV["Coverage engine<br/>coverage.py, workflow.py,<br/>tech.py, depth floors"]
    FIND["Findings<br/>review.py, findings.py,<br/>critique.py, escalate.py"]
    EV["Evidence + redaction<br/>evidence.py, redact.py"]
    LOG["Hash-chained audit log<br/>auditlog.py"]
    DB[("SQLite store<br/>store.py (WAL)")]
    REP["Report<br/>report.py, report_doc.py"]
  end

  subgraph Egress["Ways out to the target"]
    PR["send_request<br/>probe.py, sessions.py"]
    BRW["Playwright browser<br/>browser/ (scope router)"]
    PX["Scope proxy<br/>proxy.py, traffic.py"]
    SH["run_shell + toolbelt<br/>shell.py, toolbelt.py"]
    RUN["Sealed Docker runner<br/>runner.py, runner/"]
    ADP["Scanner adapters<br/>adapters/ (ZAP, Burp, newman, HAR)"]
  end

  T["Authorized target"]
  OUT["report.html / .pdf / .docx<br/>.md / .json / .sarif"]

  A -->|types| Clients
  A -->|clicks| POP
  POP --> AZ
  CC --> BR
  CX --> BR
  AC --> BR
  PI --> BR
  BR --> AZ
  BR --> SC
  BR --> COV
  BR --> FIND
  BR --> PR
  BR --> BRW
  BR --> SH
  BR --> ADP
  SH --> PX
  SH -.->|"isolation: required"| RUN
  RUN -->|"internal network + relay"| PX
  PR --> T
  BRW --> T
  PX --> T
  ADP -->|"ZAP/Burp send directly"| T
  PR --> EV
  BRW --> EV
  ADP --> FIND
  EV --> DB
  COV --> DB
  FIND --> DB
  AZ --> DB
  DB --> LOG
  DB --> REP
  REP --> OUT
```

## One request, start to finish

What happens when the model sends its own payload with `send_request` in an autonomous run.

```mermaid
sequenceDiagram
  autonumber
  participant M as Model (chat client)
  participant B as Bridge / op registry
  participant Z as Authorization
  participant S as Scope + budgets
  participant P as probe.py
  participant T as Target
  participant E as Evidence + store + log

  M->>B: send_request(url, payload, test_class, test_family)
  B->>Z: run approved in the popup? autonomy on?
  Z-->>B: yes (bound to the manifest digest)
  B->>S: URL in scope? method allowed? budget left? not paused?
  S-->>B: ok (or out_of_scope / budget_exhausted: final)
  B->>P: build request (no Cookie/Authorization/Host from the model)
  P->>T: HTTP request (session jar added host-side if named)
  T-->>P: response
  P->>E: redact secrets, store body under SHA-256, record family tried
  E-->>M: status, headers, body excerpt, evidence_id
  Note over M,E: record_coverage(tested_clean) is refused with depth_not_met<br/>until enough distinct families were tried on that cell.
```

## Coverage gate

```mermaid
flowchart LR
  C["browser_crawl,<br/>browser_attack_surface,<br/>proxy traffic"] --> M["Coverage matrix<br/>page x param x class"]
  M --> P["next_task<br/>work packet + open hints"]
  P --> T["send_request / toolbelt<br/>tagged with test_family"]
  T --> H["hints in results<br/>ack_hint: tested or dismissed"]
  H --> D{"Enough families<br/>for the class?"}
  D -- no --> T
  D -- yes --> R["record_coverage"]
  R --> S{"every cell<br/>closed?"}
  S -- no --> P
  S -- yes --> L{"six lenses answered<br/>(record_lens)?"}
  L -- "no: new cells" --> P
  L -- yes --> K["critique_findings (10 gates)<br/>plan_escalation"]
  K --> F["complete_run<br/>build_report (draft)"]
  F --> A["Analyst confirms findings<br/>(popup), then final report"]
```

The coverage stop gate is enforced three ways: the Claude Code Stop hook (`airt hook-stop`), the auto-continue loop
in `airt chat`, and written rules for Codex. Codex has a `PreToolUse` guard but no coverage `Stop` hook.

## Trust boundaries

| Boundary | Enforced by | What crosses it |
|---|---|---|
| Model to AIRT | `bridge.py`: only registered, non-`human_only` ops; typed inputs | Op calls and JSON results; never secrets or cookie values |
| Analyst approval | `trust/provider.py` popup, bound to the manifest digest | One run-level approval per run; confirming findings; retest outcomes |
| AIRT to target | `scope.py` on every URL and redirect hop; budgets; pause/stop | In-scope HTTP from `send_request`, the browser and the proxy |
| Shell tools to network | `proxy.py`; with `isolation: required`, `runner.py` (internal Docker network, `--cap-drop ALL`, read-only root, uid 1000) | Only proxy-routed traffic; the sealed runner has no other route |
| Evidence at rest | `evidence.py` (SHA-256 per file), `auditlog.py` (hash chain) | AIRT stores evidence under its SHA-256 and checks the hash when evidence is retrieved, verified or exported; edits show as `evidence_tampered` or a broken chain |

Scanner traffic (ZAP, Burp) goes from those tools to the target directly. AIRT keeps ZAP inside a scope context
built from the manifest, but its proxy and budgets don't see that traffic. See [TRUST-BOUNDARY.md](TRUST-BOUNDARY.md)
for the full threat model.

## Where things live

| Path | What it holds |
|---|---|
| `airt/ops.py`, `airt/bridge.py` | The operation registry and the model-facing tool specs |
| `airt/catalog/` | Checks, `coverage-rules.yaml` (38 application and 13 infrastructure classes, families, depth floors), `toolbelt.yaml`, references |
| `.agents/skills/`, `.claude/skills/` | Workflow skills, 50 class playbooks (`airt-pb-*`, plus the triage playbook), 13 `airt-fw-*` framework packs (mirrored) |
| `airt/providers/` | Chat providers for `airt chat` (Anthropic, OpenAI-compatible, presets) |
| `runner/` | The sealed runner image (Dockerfile, checksum-verified tool fetch, relay, probes) |
| `projects/<project>/` | Your scope manifests and credential profiles |
| data folder | SQLite store, evidence files, audit log, run work folders (read through ops only) |
