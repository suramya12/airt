---
name: airt-pb-triage-and-chaining
description: Method skill for AIRT runs. Use before proposing or validating a finding, when deciding severity, when preparing evidence and figures, when linking findings into a chain, when planning an escalation pass, and before calling a run complete.
---

# Triage, evidence hygiene and chaining

Read this before propose_finding for any class, and again before you finish the run. It is method, not a vulnerability class: no coverage cell closes it.

## Fingerprint
- You hold a lead and must decide whether it is a finding, what severity it earns and what evidence the report needs.
- Two or more findings may combine, or one finding may reach further (escalation).
- `critique_findings` reports FAIL gates, or `coverage_status` lists a finding as incomplete.

## Families
- `seven_questions` (Seven questions per lead): Q1 write the exact request, setup, result and impact; if you cannot write the request, stop. Q2 impact on something the program cares about. Q3 root cause in an in-scope production asset. Q4 attacker needs no privilege they could not realistically get. Q5 not already acknowledged behaviour (docs, changelog, design notes). Q6 impact beyond "technically possible", else downgrade. Q7 not on a never-report list except as a chain component. Shapes: write the request first, the finding second. Read: a lead that answers every question with a request you can write and an impact you can name stands; any unanswered question means stop or retest.
- `four_gates` (Four gates before a finding stands): Reality check (does it reproduce from a fresh session), impact validation (a concrete walk-away sentence: who loses what), duplicate check (same root cause, boundary and endpoint as another finding), report quality (title, replayable request, evidence, severity with CVSS, fix, no hedged wording). Shapes: a sentence of the form "an attacker does X and gets Y". Read: a finding that passes all four gates stands; a failed gate sends it back to retest or to a lead, never to a report.
- `severity_check` (Severity above Medium): Before Critical or High: the whole chain validated, the chain reproduced twice, no open gate, a stated reason the class is not by design. Hygiene-only items (headers, cookie flags, banners, mail policy) stay Low unless a chain is shown. Shapes: reproduce twice, record both evidence ids. Read: a High or Critical rating needs the validated chain and the reasons above; without them lower it and say why.
- `retraction_log` (Failed claims stay visible): A claim that fails reproduction is logged with the reason instead of deleted; a prior negative closes only the exact angle, a different mechanism is a new angle. Shapes: a note on the cell naming what was tried. Read: a claim that fails reproduction is logged with its reason; a prior negative closes only the exact angle it tested.
- `evidence_hygiene` (Evidence capture and redaction): Mask session cookies, authorization headers and session-bound tokens; mask other people's names, emails, phones and ids; keep your own test identifiers and request ids visible; capture request and response with capture_evidence_screenshot rather than a screen of headers; search captures for the cookie name and the first token characters. Shapes: numbered steps: pre-state, action, negative read, positive read. Read: evidence with secrets masked and other people's data redacted is ready; unmasked captures are not, so redact first.
- `chain_composition` (Chain composition): Combine findings only when each step's output feeds the next input. Label each step Observed, Confirmed, Inferred or Not tested; chain severity never exceeds the evidence; co-located findings stay separate until a dependency is shown. Shapes: output-to-input arrows between findings. Read: a chain where each step's output feeds the next input stands; a step that is only inferred is labelled as such.
- `escalation_pass` (Escalation pass): For a confirmed finding, read its class playbook's Chain ideas, try each within scope, and link new evidence with propose_finding and chained_from. Peer or earlier results never replace an untested angle. Shapes: plan_escalation for the finding, then one test per idea. Read: new proof linked to the finding is the result; an idea that is out of scope or untested is left as a note.
- `duplicate_identity` (Duplicate identity): Compare root cause, trust boundary, endpoint, primitive and fix, never titles. Uncertain means possible duplicate, not distinct. Shapes: same class plus same normalized endpoint and parameter. Read: the same root cause, boundary, endpoint, primitive and fix is a duplicate; uncertainty means possible duplicate, not distinct.
- `blocked_is_not_clean` (Blocked and dead claims): A host or route called dead needs a real-browser attempt and a note on challenge pages or WAF evidence; a scripted client alone can be blocked. Shapes: browser_screenshot of the page that "does not exist". Read: a route or host called dead after a browser attempt and a note is closed; a scripted failure alone is not.

## Proof
- A finding stands when a request-response pair proves the claim, a control request shows the difference, the impact sentence is concrete, and the report fields and figures exist. State what the evidence establishes and what it does not.
- Words such as could, might, possibly or future work in a claim mean the proof is missing: either run the test or drop the claim.
- When the coverage cell needs more families, the result is "not yet tested", never `tested_clean`.
- Name the weakness by what the proof shows, with one CWE. A response that hands the caller data it should not
  see (other users' records, password hashes, internal fields) on a request the caller may send is information
  exposure: CWE-200, or CWE-213 for fields the API returns that no client needs. The access-control CWEs are for a
  caller who reaches an object or an action its role must not reach: 639 for another owner's object by its id,
  862 or 863 for a missing or wrong role check, 284 only when nothing narrower fits. CWE-915 is for fields the
  client should not be able to set. When two fit, take the one the fix names (filter the answer, or check the
  role).

## Traps
- Reporting hygiene findings (missing headers, banners) as high impact. A username is not a credential. File upload is not code execution. Internal reachability is not control of the internal service.
- Several low-confidence steps add uncertainty, not confidence. A severity set by the first idea rather than by the proof. Out-of-band callbacks need a listener that is in scope: without one, say so instead of claiming a blind result.

## Chain ideas
- Typical shapes: information leak to targeted access; `idor` read to write to `account_takeover`; `mass_assignment` role field to `access_control_matrix` admin action; `ssrf` to metadata identity; `open_redirect` to `oauth_oidc` code theft; `host_header` to `password_reset` takeover.
- Link each hop with its evidence ids so the report can show the path.
- Reach, prove, stop. When a finding shows that a further step is possible (credentials an attacker could take, another system they could reach, a change they could make), do not take it: call `record_stop_line` with the finding, the next step in plain words (what it would do, 20 to 400 characters), the evidence ids that show it is possible, a tier and why you stopped (`stop_line`, `hop_limit`, `scope` or `budget`). The record says five things: how AIRT got here, what it saw, what the next step would do (inferred, never performed), how sure AIRT is and why, and why it stopped. Tiers: `observed` (AIRT saw the thing itself), `inferred` (the evidence implies it; give reasons) and `assumed` (typical for this stack, no evidence; give reasons). `list_paths` shows each chain of findings ending in its stop line; the report prints them under Attack paths.
- Keep the reach map current. When evidence shows an in-scope asset answered, let an account in or allowed a named operation, call `record_reach` with `establishes` (`reach`, `access` or `permission`) and the evidence ids. Each is its own claim: reach never implies access, and access never implies permission. An asset that looks like a decoy gets `verdict: likely_decoy` with your reasons and no finding. Read `reach_map` before `complete_run`. Map from AIRT's own position only: never send requests through a system you got into to see what lies behind it.

## Safe limits
- Compound testing may need authority beyond a single finding: stay in scope and on test accounts. Never use real user data or broad credential testing to bridge a missing step.
- Keep unredacted originals out of the report; secrets are redacted before sharing. Rotate any test credential that appears in a capture after the run.
