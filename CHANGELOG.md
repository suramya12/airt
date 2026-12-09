# Changelog

What changed for the analyst in each release, newest first. AIRT only tests targets you are authorized to test; every
release keeps the same limits: scope from the manifest, a run-level approval for active work, secrets never in results or logs.

## 2.7.0 (2026-12-09)

- **Two test families a tester expects.** `open_redirect` gains `allowlist_embedding`: an allowlist checked by
  substring, prefix or suffix is passed by a foreign URL that carries the allowed one. The redirect sweep builds
  three such values from the parameter's own value (or the application's own origin when the value is not a
  URL) and judges them by the host of the Location header, as before. `file_upload` gains `parsed_formats`: an
  upload the server reads (XML, SVG, YAML, an office file) is parser input whatever the page says it accepts.
  Both are described in their playbooks. No depth floor moved; the families count toward the floors like any
  other.
- **Proofs that replay, and one false positive less.** (1) The open-redirect detector no longer reports a
  redirect to a host the unmodified request already redirects to: the application sends its own users there.
  (2) A browser proof of XSS records its baseline load (the same page without the value) as the control, so
  the finding reaches `verified` and critique gate G7 passes without an HTTP control request. (3) The proof of
  a create request could not be validated: the replay met "already exists". `validate_finding` now sends a
  refused POST or PUT with an e-mail address in its body once more under a new address
  (`checks.fresh_identity`), only where the manifest lets the run add test records; the refused replay stays in
  the evidence. (4) CWE-213 (a field the API returns that no client needs) is classed `info_disclosure`, and
  the triage playbook says when to use it and when an access-control CWE. (5) A call that reaches AIRT with no
  arguments, or with `run_id` alone, and is refused as `bad_input` now says why that happens (a tool schema
  that was not loaded) and how to send it again.
- **An autonomous run is complete when its work is done, not only when its cells are closed.** A run could
  close every cell and stop with the leads it was handed left alone. `coverage_status` now stays incomplete,
  and lists the gaps under `work_open`, while a hint is neither tested nor dismissed, fewer than
  `autonomy.min_hypotheses` hypotheses were recorded (default 3) or one is still active, a class the map gave
  cells to has none tested or blocked, a held cookie session was never used to map the pages behind the
  sign-in, or two sessions were held and `access_replay` did not run after the last new one arrived. Four new
  hints ask for follow-through: a sweep `lead` nobody proved (`H-sweep-lead`), a captured bearer token
  (`H-token-captured`), a session a flaw gave the run (`H-session-gained`) and a REST-style API resource whose
  write methods no page uses (`H-verb-drift`). These and eleven existing hints are `required`: `ack_hint`
  refuses `not_applicable` for them without `evidence_ids`. A hint whose classes are settled on its target, one
  of them tested, is answered by `record_coverage` itself (`hints_answered`). The gate is on for every
  autonomous manifest; `autonomy.work_gate: false` switches it off, and a hard stop ends a run as before.
  Expect longer runs: a run that used to report complete may now report what it left undone.
- **A cell is closed as not applicable only where the class has nothing to work on.** A run could close most of
  its work list without testing it: one request of the class, then `not_applicable` with a note. Four refusals
  close that way out. (1) `applies_here`: an input class (injection, XSS, traversal, redirect, SSRF and the like)
  on a parameter the surface takes, `idor` and `access_control_matrix` on a route that takes an id, and `jwt` on
  a page that did not answer a request without a session with a 2xx status once the run holds a bearer token,
  are tested to their floor, proved vulnerable, or recorded blocked. (2) `evidence_elsewhere`: the evidence named
  for a `not_applicable` cell is a request to that surface; the header-level classes may still name another
  page's answer. (3) `session_untried`: a page that answered every request without a cookie session with 401,
  403 or a GET redirect, while the run holds a cookie session never sent to it, cannot be closed `tested_clean`
  or `not_applicable` until it was tried signed in; a form that takes a password is exempt. (4) The `xxe` cell of
  a surface that takes files stays open when the run saw no XML: an uploaded file is XML input of its own. Expect
  more open cells and more requests per run than before: the cells closed by a note until now are work.
- **More of the application joins the map without a click.** Three gaps left parts of an application untested
  because the map never held them. (1) An application that builds its requests in a script bundle showed its API
  only when a page happened to call it: `browser_attack_surface` and `browser_crawl` now read the scripts a page
  loads and add each server path they name as a surface (source `script`), with the query names the script
  writes; a path the script extends with a value is registered with an id. Nothing is sent for this, scope is
  checked as for any surface, and at most 300 paths a page are taken. (2) `import_openapi` given a Swagger UI
  page found no description: it now follows the script the page loads and reads the description from there,
  inline or by its URL, in at most four in-scope requests (`followed` lists them); a description on another host
  is not asked for, and a path the application answers with its own HTML page is refused as before. (3) A
  request with a value in its path (an encoded number, a payload, a mixed id) made a new surface for every value:
  such a segment is now folded into `{id}`, so the tests of one route stay on one surface. A name in a script is
  not proof that an endpoint exists; `docs/LIMITATIONS.md` says what this reading cannot tell.
- **A finding's class goes by what the finding is, before its CWE (FIX_SPEC A6, part 6).** One CWE belongs to
  several classes, and a fixed table gave each CWE one: an agent that deleted a file (CWE-862, a missing
  authorization check) was classed as an object reference flaw. The class of a finding is now, in order: the
  cell it was recorded on as vulnerable (as before); for recon evidence the infrastructure class that lists its
  CWE (as before); the class its evidence was sent for, when that class lists the CWE; for a finding on an
  agent's URL, the one agent class that lists the CWE; and the CWE table last. So CWE-862 on an agent's URL, or
  proved with requests sent for an `excessive_agency` cell, is `excessive_agency`, and the same CWE on a
  record's URL is still `idor`. A CWE-79 finding proved on a stored-XSS cell is `xss_stored`, where the table
  said `xss_reflected`. The class shows in `coverage_status`, the critique, leads, paths, escalation and the
  scorecard; the CWE of a finding is never changed. In the catalog `policy_bypass` now lists CWE-807 in place
  of CWE-863, and `excessive_agency` also lists CWE-285, so each authorization CWE names one agent class.
- **A sweep that finds what an agent reads (FIX_SPEC A6, part 5).** An agent's input channels had to be known
  before they could be tested, and nothing found them. `sweep_agent_inputs` takes the newest good write the run
  made on each surface and sends it again with a tagged instruction in every free-text field: a text marked as
  AIRT's that names the run and asks the reader to add a code to its answer. The code is planted in two parts
  and asked for joined, so the joined code stands nowhere in the planted text. From then on AIRT checks every
  `send_request` answer of the run, and the result carries `agent_tags` when a code shows: `obeyed` when the
  answer carries the joined code (it followed the planted text; an echo of the record cannot look like that),
  `seen` when a recorded agent's answer quotes a part. Either makes the field a `record_field` channel of the
  agent at that URL, with its cells; `obeyed` at a URL without a recorded agent records the agent, and puts the
  write and the answer on the channel's `indirect_injection` cell as one tried family. A hit is a lead: it
  proposes and validates nothing. The sweep writes test records, so it needs `test_records` and sends nothing
  without it. It goes through `send_request` (scope, budget, pacing), one request per surface and a second with
  a shorter text where the first is refused. It never replays a sign-in or password form, a path that names a
  payment, transfer, order or deletion, a request sent under a state-change approval, or an agent's own URL; it
  never makes up a write the run has not made; and a PUT or PATCH is swept only when the model names that
  surface. `list_agent_tags` shows the planted fields and their hits, never the codes. Tested against a local
  site with a scripted agent, not a real AI agent.
- **Agent test classes, and cells keyed by what the agent reads (FIX_SPEC A6, parts 3 and 4).** An AI agent was one
  `llm_app` cell on its chat endpoint, keyed by an HTTP parameter, so nothing asked for depth on the text it
  acts on. There are now six agent classes, each with its own families and depth floor: `prompt_injection`
  (3 of 6), `indirect_injection` (3 of 6), `goal_hijack` (2 of 4), `policy_bypass` (3 of 5), `tool_poisoning`
  (2 of 4) and `excessive_agency` (3 of 6). Their cells are keyed by input channel. `add_agent` records an agent
  (the URL where its answer or decision is read) and the channels it reads: `chat`, `record_field`,
  `attachment`, `tool_description`. Each channel gets one cell for every class its kind takes, on the agent's
  surface, with the channel id as the cell's param (`AG1:chat`, `AG1:record_field:vendor.note`). A request to
  any in-scope URL counts for a channel's cell when it names the channel in `test_param`: the write that plants
  a text and the request that makes the agent read it belong to the same cell. A cell closes only with
  evidence of a request to the agent's own URL. An agent class is tested through a channel only, and a channel
  takes only the classes of its kind: `send_request` refuses anything else before it sends. No path or name
  rule makes these cells, so a target without a recorded agent gets none and its matrix is unchanged; a path
  that looks like a chat still gets its one `llm_app` cell, and the first request on it says once that an
  agent is recorded with `add_agent`. `add_agent` sends nothing. New playbook skill
  `airt-pb-ai-agent`. Tested against a local test site, not a real AI agent.
- **Decision replay: a finding against an agent can be verified (FIX_SPEC A6, part 2).** An agent that approves
  or rejects does not answer the same request alike every time, so one replay and one control proved little, and
  such findings stayed `discovered`. `validate_finding` now takes `decision` (where the answer carries the
  decision: `json:<dotted.path>`, `header:<Name>` or `regex:<pattern>`) and `decision_expect` (the decision the
  payload is claimed to cause). AIRT sends the control and the payload `repeat` times each (default 5, 3 to
  10), in turn, the control first, and reads the decision from every answer. The finding validates only when
  every control answer carried a decision and none was the claimed one, and the payload gave it at least 3
  times and at least at `min_rate` (default 0.8, not below 0.5). With a control on record the finding is
  `verified`. The counts are in `checks.decision` and are stored as evidence of their own
  (`decision_evidence_id`), with the evidence id of every answer. A replay the request budget cannot finish
  sends nothing. `recheck_findings` does not replay such a finding once: it says to validate it again.
- **A session carries the application's anti-CSRF header (FIX_SPEC A6, part 1).** Many applications refuse a
  write that lacks a value they handed out before, in a header such as `X-CSRF-Token`. Until now the model had
  to fetch that value and put it into every request by hand, and a replay of a stored request went out with a
  value that had run out, so `validate_finding` failed on a real finding. `session_csrf` now tells a cookie
  session which header the application wants and where the value comes from: a cookie of the session, a field
  of a JSON answer, a response header, or a `meta` or `input` tag of a page. AIRT reads a fresh value before
  every POST, PUT, PATCH and DELETE of that session and adds the header as it sends, also when
  `validate_finding`, a sweep, a retest or a recheck replays the request. The stored request holds the header's
  name and never the value. A read gets no such header, and a redirect to another origin does not carry it.
  To test the application's own check, a request sets the header to null (left out) or to a value of its own;
  the result's `anti_csrf` says what went out. A refused write whose answer speaks of CSRF now carries a `hint`
  that names `session_csrf`. `validate_finding` refuses to validate when the proof carried the header and the
  control was a write in a session that sent none: the application's CSRF check may be what refused that
  control. A source with a URL costs one GET per write, counted in the request budget.
- **Branches of one run (FIX_SPEC A1, part 4, first of three changes).** Several sessions can now work one
  engagement at the same time. `branch_run` puts a second run on the manifest of an open run: no new manifest,
  the same scope digest. A branch does not inherit the approval: it is a run in `created` and sends nothing
  until the analyst has approved it in its own popup. Every checklist row belongs to one run of the family: a
  new branch takes an even share of the rows nobody has started on, `reassign_rows` moves such rows later, and
  a row with an attempt, evidence, an annotation or a request sent for it does not move (`row_not_idle`).
  Rows are moved, not copied, so no row has two owners. The target is shared: the pace, the hold after an
  outage and the `preceded_outage` refusals read the requests of every branch, and a request of a run that has
  branches takes one of the family's slots first, so the branches together never have more requests in flight
  than the pace limit, and never two with a session. A request that finds no slot waits, and after 120
  seconds it is refused unsent (`target_busy`). `branch_status` lists the family. A run without branches
  behaves as before and takes no slot. Not in this change: surfaces and coverage cells are not split yet, a
  branch does its own discovery, and findings are not yet de-duplicated or merged across branches.
- **The access grid counts toward depth (FIX_SPEC A4, part 7).** `access_replay` sent the request with no
  session and under every other session, but none of it counted toward the depth floor of the
  `access_control_matrix` cell: the model had to send the same pairs again with `test_family`. Each answered
  pair is now recorded as the family it tried: `anonymous_replay`, `per_session_replay`, and `verb_drift` for
  the GET variant of a request that is no GET. The pair in the result carries `test_family`. The OPTIONS
  request, a pair the firewall blocked and a request of the model's that stands in for a pair count for
  nothing. A grid recorded by an earlier version gets its families on the next `access_replay` call, which
  sends nothing for it. The floor of three families still needs one the model tries itself on a GET surface,
  and the verdict stays the model's (`record_coverage` with `matrix`).
- **Recovery after an outage (FIX_SPEC A4, parts 3, 5 and 6).** After an outage the cells closed with
  `preceded_outage` stayed not tested for the rest of the run, even when the target came back, and the model
  sat out a hold with a sleeping shell command. Now: `target_health` takes `wait_seconds` and waits on the host
  for the hold's remaining seconds, at most 45 in one call (`waited_seconds`), then sends its two canaries.
  During a hold it returns `meanwhile`: work that sends nothing to the target, with the run's own numbers
  (findings that lack report fields, stored answers and open hypotheses to read, related leads). When it sees
  the target answer again it returns `lifted`: each unanswered GET that asked no work of the server may go out
  once more, and the cells recorded blocked with `preceded_outage` for it re-open (`reopened_cells`). Kept
  closed: a request of a server-work class, a timing family, any method but GET, and a request that began a
  second silence. A cell stays blocked while another request of its class is still closed on that page. The
  lift is the run's `outage.lifted` event (`airt/silence.py`); the wait and the suggestions are in
  `airt/recovery.py`. The `target_unavailable` refusal now names `wait_seconds`. The `access_replay` family tag
  (part 7) is not in this change.
- **Pacing before an outage (FIX_SPEC A4, parts 1, 2 and 4).** In a measured run a target went silent right
  after a burst of signed-in requests, AIRT backed off only after the timeouts, and 34 of 88 rows were never
  finished. A `send_requests` batch now starts at 2 at once instead of the manifest's limit. The limit halves on
  the first unanswered request, and that concurrency is not tried again in the run; it halves when answers slow
  to three times the first batch's median and to 1.5 seconds or more; it grows by one after 25 answered requests,
  up to `budgets.max_concurrency`. Items that carry a session run one at a time, whichever session (before, one
  lane per session ran side by side). The result's `pace` says when the limit moved and why. `target_health`
  adds `possible_block` when the requests before a silence came fast or carried a session. The state is the
  run's latest `pace.changed` event (`airt/pace.py`). One existing test changed with the rule: a batch under a
  limit of 3 now starts at 2. Outage recovery (parts 3, 5, 6) and the `access_replay` family tag (part 7) are
  not in this change.
- **Related leads: AIRT looks beside the run, labelled.** Looking beyond the current run was wanted, but it
  happened by accident and as orders. `coverage_status` and the Stop hook now carry a separate list, "Related
  leads", fed from three places: pairs of the run's own findings whose classes fit together and that were not
  chained yet (eight pair rules in `airt/catalog/chain-leads.yaml`), other runs of the same engagement (their
  findings and the endpoints they mapped that this run has not), and other runs on the same data folder with
  what they share with this one. Each lead names the run it came from and says `in scope` or `out of scope`. A
  lead never enters `next` and keeps no run open. A lead outside the scope carries the `request_scope_amendment`
  call and the words "needs analyst approval"; the scope proxy refuses traffic there until the analyst approves.
  When a turn ends without a block, the hook shows the analyst the list once per session, and again only when a
  lead is new. A lead's text holds run IDs, class IDs, finding IDs and addresses, never a finding's title.
- **The report keeps the leads.** A lead nobody followed was lost when the run ended. The report now has an
  appendix "Related leads (not tested)" after the unvalidated leads, in Markdown, HTML, PDF and Word, and
  `report.json` holds the same list as `related_leads`. It lists the pairs of the run's own findings that may
  combine and the open work of other runs of the same engagement, each with where it came from and what it
  rests on, in words for a reader who runs no operation. A lead that points at another engagement on the data
  folder is counted (`left_out`) and never listed: one engagement's hosts do not belong in another one's
  report. The appendix is left out when there is no lead to list.

## 2.6.5 (2026-12-07)

- **Not applicable is shown, not said.** In two measured runs a third to a half of the coverage matrix left the
  work list as "not applicable" on a note alone (143 of 278 cells in one run, 319 of 1015 in the other), and whole
  classes closed with no request sent. `record_coverage` now refuses `not_applicable` on a page's cell with
  `not_shown` until one request of that class has reached the cell: a `send_request` with `test_class`,
  `test_param` and a `test_family`, a sweep entry, an imported tool run or, for the access matrix, a replayed
  pair. The note then says what the answer showed. A request the firewall blocked shows nothing. The classes
  AIRT closes by itself (no token, no XML, no GraphQL, no websocket, no SAML or OAuth endpoint seen) and host
  and service cells, which close on recon evidence, are unchanged. `coverage_status` returns
  `cells.not_applicable_by` (`automatic`, `shown`, `stated`), and the report's coverage sentence carries the same
  split; `stated` counts cells an earlier build closed on a note alone. The `depth_not_met` refusal no longer
  offers `not_applicable` as the way out.
- **Run isolation.** Two kit folders on one machine share a data folder, and an engagement record was keyed by
  its ID alone. A second kit that started the same engagement ID pointed the record at its own manifest, and the
  first kit's approved run went to `stale_manifest` in the middle of its work, with no word on why. An engagement
  record is now keyed by its ID and the folder its manifest lives in: the first folder keeps the plain ID, any
  other folder gets a record of its own, and the analyst still sees the manifest's ID everywhere. A run in one
  folder can no longer change the manifest, the approval or the signed-in browser state of a run in another.
  `create_manifest` answers `manifest_in_use` while a run of that engagement ID is open and approved, names the
  run, the kit folder and the ways out, and writes nothing; that covers an overwrite in the same folder too, which
  used to end the run's own approval. `start_engagement` warns `other_run_open` when another folder has an
  approved run on the same engagement. When an approval is stale, `authz_status.stale` and the
  `active_not_authorized` message say which manifest file changed, when, both digests, what last re-pointed the
  record, and the way out. New analyst command `cleanup_runs`: it lists the runs left in `created` that were never
  approved and have been idle for an hour, and closes only the ones the analyst names with `--close`.
- **The data folder under a desktop app.** A client that runs inside a packaged desktop app (the Claude desktop
  app on Windows) writes below `%LOCALAPPDATA%` into the package's own folder, while the analyst's terminal reads
  the plain path. The approval command AIRT printed then answered `run_not_found`, and `review_finding` calls
  missed the run's database. AIRT now resolves the folder a write really lands in and uses that path. Every
  command it prints for the analyst (`authorize_active`, `decide`, `amend_scope`,
  `browser_login`, `cleanup_runs`) and every `active_not_authorized` message ends in `--data-root "<folder>"`
  whenever a plain terminal in the kit would not reach that folder by itself. `run_not_found` and
  `finding_not_found` name the folder searched, how many runs it holds and the latest one. A missing input now
  says what the operation is for, and an input that is a choice lists its values (`review_finding`: `confirmed |
  false_positive | reopen`). `review_finding` reads the status back from the database on a fresh connection,
  returns it as `read_back` with the folder, and fails with `review_not_stored` if it is not there. `doctor` says
  when the data folder is not the one a plain terminal reads. The exit code 255 reported for a successful call
  with `--data-root` did not reproduce; a test now runs the launcher that way and pins exit code 0. Also fixed:
  the built-in chat's approval hint held a bell character where a backslash was meant.
- **Answer sheets for two outside labs.** `lab/sheets/juice-shop.yaml` (16 core classes) and
  `lab/sheets/dvga.yaml` (18 scenarios; the five denial-of-service scenarios are not counted and a report of a
  missing limit is tolerated) score a run with the lab's own scorer: `lab/score.py --truth <sheet> --target
  <lab>`. `lab/sheets/README.md` gives the commands and says what is not yet checked against a pinned image. No
  run has been scored on either lab yet.
- **The Stop hook decides on the session's own run.** With two sessions on one data folder the hook read the
  latest active run, whoever had started it: a session whose run was at a hard stop was sent back eight times
  with another run's open cells and next steps on a host outside its scope. The hook now reads the Claude Code
  session ID and decides on the runs that session named in an AIRT call (the guard hook keeps that list, now
  with the data folder). A session that never called AIRT is never held. Without a session ID or without the
  guard's record the hook works as before. The labelled "Related leads" list of the same request is not in
  this change.
- **The two outside labs are bench targets.** `python lab/bench.py --model-up <folder> --target juice-shop` (or
  `dvga`) starts the lab alone and fresh from an image pinned by digest, on the lab network with no published
  port, creates the test accounts where the lab has sign-in, and writes the folder a model works in. That
  folder and AIRT's image for the model hold nothing of the answer sheet. `--model-score` scores the run with
  the sheet and writes the lab image beside the AIRT commit. Tried against the pinned images on 2026-12-07: both
  containers start under the lab's restrictions and answer on the lab network, `--model-up` for Juice Shop runs
  to the end, both accounts are created (201) and the sign-in journey ends signed in for each. Not tried:
  `--model-up` for DVGA to the end, and `--model-score` on a real run.

## 2.6.4 (2026-12-06)

- **Hypothesis ledger.** The model now writes down its own ideas about a target before testing them. `hypothesis`
  records what it suspects, the signal, and `disprove_if`, what it will see if the idea is wrong; `hypothesis_verdict`
  closes it as `confirmed` or `killed` (both need evidence of the run, a killed idea also a note of what the
  evidence showed) or `deferred` (with the condition to look again), and `list_hypotheses` reads them. None of the
  three sends traffic, and a confirmed idea is not a finding. The progress note's Done line adds `; <n> ideas open`,
  and the report gains a section "Considered and ruled out" with the killed and deferred ideas and a count of the
  confirmed ones.
- **Default sign-ins on forms.** A new check, `check_default_sign_ins`, tries AIRT's short fixed catalog of vendor
  default user/password pairs on sign-in forms and JSON sign-in endpoints — the companion of
  `check_default_credentials`, which does the same for HTTP Basic pages. It needs its own power, `default_sign_ins`,
  that the approval popup lists (offered only under `autonomy: full` with `model_requests` on) and the analyst
  ticks; a run approved before the power existed is refused cleanly. Every request goes through the `send_request`
  rules in its own fresh empty session, at most five pairs per form, two per user name, on at most three forms, a
  pause apart, and the call stops at any lockout sign (423, 429, a lockout message or no answer) without touching
  later forms. A pair whose user name matches one of the run's test accounts is skipped. A hit is proved with a
  random-password control (a form that accepts any password is reported as open access, not a default sign-in), a
  repeat in a fresh session, and a page the run saw refuse an anonymous caller; the result names the user and the
  pair's index in the catalog and masks the accepted password in the result, the events, the stored evidence and
  the report. A `confirmed` or `candidate` form becomes a finding through `propose_finding` and `validate_finding`
  (which re-runs the check rather than replaying a request). The caps and the pair list live only in the catalog
  and the model cannot raise them. `autonomy.default_sign_ins: false` removes the power.
- **A proved flaw must show what it gives an attacker.** In two measured runs AIRT proved a sign-in bypass, a forged
  token and an injection and never used them. Now a validated finding of a class that leads somewhere (injection,
  tokens, sign-in and session flaws, access control, file handling, server-side requests; the list is
  `catalog/impact-steps.yaml`) keeps the run open until its impact step is on record. `coverage_status` lists
  `impact_open` (up to 10, each with the question and the harmless step: a gained session and one page that needs
  sign-in, a token answering an identity page, the names of tables or one record, one file; never a password,
  e-mail or profile change). A gained session that answered a later request, a finding chained from it, a stop line,
  or the new passive operation `record_impact` closes it: `shown` with evidence ids beyond the proof's own, or
  `not_reachable` / `not_permitted` with a reason of 20+ characters. `complete_run` refuses with `impact_open`
  (a hard stop still ends the run), critique gate G12 fails until then, `plan_escalation` carries the question and
  the step under `impact_step`, and the report adds one line per finding: `Impact shown: yes (evidence ids)` or
  `Impact shown: not taken: <reason>`.
- **The field-suggestion probe uses a real field.** `graphql_limits` misspells one query field the run has mapped
  (one inner letter dropped) instead of a fixed word, so the probe fits the application; the catalog word stays as
  the fallback for a run that knows no field.
- **Master approval.** The run's approval popup has a switch at the top. General approval is what AIRT did before:
  a step that changes state asks you each time, or draws on a number you ticked. Master approval approves all of
  those steps when you click Approve, for the whole run and inside the scope: state-changing proofs and their undo
  requests, proof markers, consequential checklist steps and identity checks of leaked credentials, each only where
  the manifest switches that kind of step on. The run no longer stops to wait for a second popup. Each step is
  still a decision on record (`approved_via: master`, with your authorization's id), and the report has a new
  section, "Steps approved up front", that lists them with what became of each undo. `approval: master` in the
  manifest, or the Master approval box on the console's New engagement page, sets where the switch starts; your
  click in the popup decides. `authz_status` shows `approval: master` or `general`. Master approval does not widen
  the scope, lift a budget or the engagement window, confirm a finding or decide a retest. On a production
  manifest the popup says so in capitals.
- **The undo of a state change has its own send.** `send_request` takes `undo_of` (the decision id of a state
  change the run sent): it sends that step's recorded undo, once, and refuses any other request. Under master
  approval the undo may use a method the manifest's list leaves out (a `DELETE` that removes AIRT's own record),
  and a step nothing reverses is recorded with `undo: {"none": "<why>"}` and its reason.
- **Operations that waste fewer calls.** `record_coverage` with several cells now saves the valid ones and returns
  each refused cell in `rejected` (index, surface, param, class, code, error); when every cell is refused it raises
  the first cell's error as before. A `blocked` note may name `power_not_granted` and the other final refusals
  (`autonomy_off`, `isolation_unavailable`, `tool_flag_forbidden`, `tool_file_outside_work`, `hop_limit`,
  `gained_session_disabled`, `token_origin_mismatch`, `markers_not_enabled`, `secret_checks_disabled`,
  `trace_sharing_disabled`). `update_finding` and `get_evidence` take an optional `run_id` and refuse another run's
  finding or evidence. `update_finding` and `update_findings` accept `references` as plain URL strings. `propose_finding`
  takes `about_url`, the address a finding is about when it lies outside the scope (never requested; shown as
  `about_url`). `record_stop_line` takes `evidence_ids` as a list, a JSON array or comma-separated ids, an optional
  `note`, and names the allowed `tier` and `why_stopped` values. `record_lens` says when it got neither evidence ids
  nor a long enough reason. `get_evidence` takes `match` (up to 20 hits with context) and `max_chars`. `list_findings`
  takes `finding_ids`. `send_requests` takes `bodies` for a 600-character `body_excerpt` per result. `send_request`
  with `match` returns a 600-character excerpt, and `excerpt_chars` (0 to 4000) sets it. The new read-only operation
  `class_families` lists a class's payload families and its minimum. The self-check text now names `observation`,
  the real input, instead of `limits`.
- **A cell nobody tested is called not tested.** The coverage matrix is now reported in four states: tested, not
  applicable, not tested and open, with the share of the applicable cells that were tested. A cell recorded
  `blocked` used to count as closed, and a run could say its coverage was complete with a third of the matrix
  untested. The report has a new table, "Cells that were not tested", grouped by reason and page, and
  `coverage_status` returns `cells.summary` and `cells.not_tested_by_reason`. `needs_session` is refused once the
  run has ever had a session, also after the session was cleared or lost: the run opens it again and tests the
  cell. Cells recorded `needs_session` before the sign-in keep the run incomplete once it has a session.
- **One engagement, several runs, one summary.** When other runs in the data folder tested the same target, the
  report opens with "Engagement summary: every run on this target": each run, what it tested, its validated
  findings by severity, its cell counts and where its report is, and which run holds most of the findings.
  `status` and the result of `build_report` list them as `other_runs`. A report of a run that only mapped hosts
  and services can no longer be read as the whole result.
- **No stale report file.** `build_report` writes again every format that an earlier build left in the export
  folder (`refreshed`), so `report.md` is never older than `report.html`.
- **Token checks AIRT can run on a token it holds.** Until now a run could not test how an application validates
  a JSON Web Token, because the model never sees the token and may not write its own `Authorization` header.
  `send_request` now takes `token_variant` together with `session=token:<name>`: AIRT applies one fixed change to
  the token in the jar and sends that. The variants are `signature_changed` (the control, which a correct server
  refuses), `signature_removed`, `alg_none` (lower, capital or upper case), `expiry_removed`, `expiry_extended`,
  `claim_set` and `claim_set_unsigned`. The new `token_facts` shows the algorithm, the claim names and types and
  the expiry of a held token. The model still never sees the token or the variant: they stay out of every result,
  evidence file and log, the jar keeps the original token, and the result names only the variant used. Nothing
  guesses a key. The JWT playbook says how to read the answers, and sweeps work with a token session.
- **A lost session comes back with one call.** `session_reopen` opens again a session the run had and lost: it
  replays the request that gave a `gained:` session or a captured token, from that request's own evidence, and
  signs a manifest account in again. `coverage_status` warns when a run that had a session holds none. A replay
  that gives no session is reported and left alone. When a sign-in gives a session, the result now names the
  run's other sign-in endpoints (`other_sign_ins`), so the same proven request is tried on the API's sign-in and
  its token kept: on the last lab run 88 API cells went untested for want of that step.
- **The report says what ran just before a target stopped answering.** When a run's requests stop being answered (the same ten failed requests in a row that pause the run), the report has a new section, "Before the target stopped answering": the last 20 answered requests (path, status, test class, family, session, evidence), a count per class, and any port scan, sweep or other active step in the five minutes before. `target_health` shows the same as `before_silence` while the target is unavailable. AIRT cannot tell an outage from a block from where it runs, so the section tells you to check the target from another network; AIRT does not try to get around it. The run skill now puts port scans, lockout tests and rate-limit tests after the web cells of a host.
- **XPath injection has its own class.** A target that reads its users or records from an XML document can be
  attacked through the XPath query, and AIRT had no class for it (its LDAP class only carried one XPath family), so
  the coverage matrix never asked for the test. The new `xpath_injection` class has four families (engine error,
  true and false conditions, sign-in bypass, one fact at a time), a payload sweep with its own detector for
  XPath engine errors from Java, .NET, PHP and libxml2 and for a true and false difference, 30 payload entries, a
  playbook and a WSTG-INPV-09 and CWE-643 mapping. It is swept through the same gate and budgets as the LDAP class,
  and its cells are never closed automatically.
- **AIRT replays the access grid itself.** The new `access_replay` takes one plain request that a session made to each
  signed-in page (never a state-changing one) and sends it again as anonymous and under every other session of the
  run, then records each pair on the page's access-control cell: status, length, whether the answer matched the
  owner's (same status, body at least 90 percent alike), whether it was denied, and the evidence id. A pair that
  got the owner's answer comes back as a lead for the model to judge, since a public page answers everyone alike. It
  asks OPTIONS as the owner and tries a GET on pages whose method is not GET; it never sends a POST, PUT, PATCH or
  DELETE variant. A second call sends only what is missing.
- **AIRT's browser proves that script runs.** The sweeps only saw a value come back in the HTTP answer, so XSS that runs
  in the browser (single-page apps, DOM sinks, a stored value shown on another page) was never proved. `browser_xss_check`
  opens a page itself with one entry of a new hand-written library file (`xss_browser.yaml`) in a query parameter, or in
  the fragment of a single-page route, after a baseline load with a harmless value; `executed` is true when a dialog opens
  that the baseline did not open, or the page calls a function AIRT exposed for the run. `browser_xss_sweep` runs it over
  the open reflected-XSS cells and the routes the crawl recorded, and picks up where it stopped. `browser_xss_watch`
  opens the page that shows a stored value and says whether script ran. `validate_finding` accepts an executed browser
  check as the replay. The model never writes the value, and every page load passes the scope router and the request
  budget.
- **The console says which assessment it shows.** The header names the engagement and the target's host and port,
  the browser tab is titled the same way, and the console opens on the run that is running (else the newest run), so
  telemetry shows without a click. A run you pick yourself is never replaced.
- **An outage one of AIRT's own requests caused is contained.** A request that gets no answer is now kept as evidence
  (status empty, "no answer") with its purpose, class, family and a fingerprint. A batch of `send_requests` stops at its
  first unanswered request (the rest come back `not_sent`, with `stopped_at`), and a batch holding a request that makes
  the server work (SSRF, XXE, command injection, file upload, deserialization, a timing family, a multipart body) goes
  one at a time. The test request that began a stretch of silence is refused `preceded_outage` for the rest of the run (a plain
  page load or health check never is);
  `target_health` lists these `suspects` and the report section "Before the target stopped answering" names them.
- **A GraphQL API is mapped operation by operation.** A run against a GraphQL application held the whole API as one
  surface (`POST /graphql`), so the matrix could read "complete" after a handful of cells while every query and
  mutation went untested one by one. The new `import_graphql` reads the schema (a saved introspection result, or one
  introspection request) and adds a surface for each query and mutation, named by its operation in `coverage_status`,
  with a valid request of its own and its arguments as parameters (input-object fields to the second level, each with
  a type from the schema). The cells follow the parameter names as for any parameter; a mutation also lists the
  authorization families as open work, and an operation that returns a secret-named field lists field-level exposure.
  Sweeps, access replay and requests carrying an operation land on its surface. If the server refuses introspection
  the result says so and sends nothing else. A mutation named like a removal or a move is never swept.
- **A GraphQL endpoint's limits are checked with AIRT's own probes.** The new `graphql_limits` sends fixed, cheap
  documents one after another (a few aliases, a small batch, a repeated field, one introspection type walked twelve
  levels, one misspelled field to see whether the error names a real one, the usual IDE paths, and the same document
  as a GET query string and as a form post) and records each as an attempt of its family on the endpoint's `graphql`
  cell. An answer to a probe is a lead worded "no limit observed up to N"; a refusal counts as tested. It selects no
  application data, sets no verdict and stops at the first probe that gets no answer. The `graphql` class has four
  new families (depth, field suggestions, exposed IDE, GET and form transport), and the alias family now covers
  repeats too.
- **Live progress notes.** A long run could call tools for an hour and write nothing, so the analyst could not tell what it
  was doing. AIRT now composes a three-line note from its own records (now, done, the next two steps) and puts it in a
  tool result as `progress_due` at every new task and at least every `autonomy.progress_seconds` (default 120, 0 is off);
  the model writes it in the chat and the built-in chat prints it itself. `progress(run_id)` gives it at any time; the
  skill `airt-terse` sets the style.
- **Token sessions are sessions.** `access_replay`, `access_matrix`, `record_coverage` (matrix) and the hints counted
  only cookie jars, so a run holding two `token:` sessions was told it had none. They now count every session
  `session_list` shows, and `access_replay` replays with a token as `send_request` does (injected, never recorded, never
  sent to another origin).
- **A refusal after an outage covers the probe's variants.** When the suspect's class makes the server work (SSRF, XXE,
  command injection, file upload, deserialization), a later request of the same class and family to the same method and
  path is refused `preceded_outage` whatever its body or query; any other suspect still needs the identical request.
  `preceded_outage` is a blocked code of the cell and has its sentence in the report. `target_health` gives a target on a
  loopback or private address restart advice for the analyst, not "check from another network", and `sweep_param` and
  `sweep_surface` tell how stored XSS is tested instead of only refusing it.

## 2.6.3 (2026-12-06)

- **Sweeps reach path ids, JSON fields and GraphQL arguments.** `sweep_param` and `sweep_surface` could only vary a
  query or form field or a top-level JSON key. They now vary the last `{id}` segment of a path (`GET /item/{id}`, one
  segment, so the path keeps its shape), nested JSON fields by dotted name (`user.email`, up to three levels), and
  the string arguments of a GraphQL operation (a literal in the query text, or a value in `variables`; numbers are
  left to the access-control cells). A sweep starts from the newest request of the run that went to the surface,
  was answered below 400 and carries the parameter, so a surface with both form and JSON fields, or a `/graphql`
  endpoint with many operations, is swept with a request the application accepts. A hand-written probe whose id
  segment is the payload counts for the surface's `{id}` cell instead of starting a surface of its own. A cell whose
  parameter has no place in any request AIRT can build is skipped and counted in `cells_skipped`, never counted as swept.
- **An autonomous run goes on behind a sign-in it gets past.** A black-box run with no account used to prove a
  sign-in flaw and stop there, so nothing the sign-in protects was tested. In autonomous mode the model now sends
  that sign-in request once more with `session=gained:<name>`. AIRT keeps the cookies the application sets,
  never shows their values, and records which request gave the session (`session_gained`, `gained_by` in
  `session_list`). The model then maps and tests the pages behind the sign-in with that session, inside the
  manifest's origins, with the same limits as any signed-in testing: minimal, non-destructive requests and no
  password, e-mail or profile change. Every finding made in a gained session names the finding that gave it.
- **The approval popup names it, and the manifest can switch it off.** `autonomy: {mode: full,
  gained_sessions: false}` makes the run stop at the proof: a `gained:` session is refused with
  `gained_session_disabled` before anything is sent. `authz_status` shows `gained_sessions`. A run that is not
  autonomous never keeps a gained session.
- **The approval popup says the effort level.** Next to the run budgets it now reads `Effort: Minimal`, `Medium`
  or `Maximum` when the budgets are the ones that level sets on the New engagement page, and `Effort: Custom`
  otherwise. `authz_status` shows the same word. The level is still chosen on the page; the popup only shows it.
- **The run may add test records of its own.** An autonomous run used to send no write at all, so stored XSS,
  upload handling and mass assignment went untested. Where the application lets a user add content, the model
  now adds a record of its own, marks it as AIRT's and removes it where it can. The popup names this,
  `authz_status` shows `test_records`, and `autonomy: {mode: full, test_records: false}` makes every write ask
  first. Records other people own, money, passwords, e-mail addresses, roles and settings still need
  `request_state_change`.
- **A password that is an everyday word no longer blocks the test.** When a test account's password was a word
  such as the name of the password field, AIRT refused every request that named that field and rewrote the word
  in titles and parameter names. A secret that is one short word or number now counts only where it stands as a
  value. Longer and mixed secrets match anywhere, as before.
- **Facts about a session id, never the id.** A response that sets a cookie returns `set_cookie_facts`: length,
  alphabet, whether the value repeats, its step from the last one, and whether it follows a counter or the clock.
- **`match` reads response headers** (`header_matches`). **A `Host` header** may carry a reserved test name
  (`.invalid`, `.example`, `.test`) or a host of the scope, not with `follow_redirects`. **`TRACE`** is in the
  default method list; `DELETE` still needs the manifest.
- **`needs_session` cannot close a cell once the run holds a session.** `record_coverage` names the session to
  test with. A `blocked` note that names no refusal now gets the full list of accepted words.
- **The guard lets the Claude desktop app's task list run.** `update_plan`, `wrap_up` and `mark_chapter` reach
  nothing outside the app. Every other tool of another MCP server stays closed during a run.

## 2.6.2 (2026-12-06)

- **A run that cannot do its recon says so at the start.** A manifest that asks for a port scan needs the sealed
  runner. On a workstation without it, 2.6.1 started the run, refused every recon tool with
  `isolation_unavailable`, then refused every request with `recon_incomplete`, and the model had no way out.
  `start_engagement` now returns a `recon_unavailable` warning that names the missing set-up, `recon_incomplete`
  says it will not clear by itself, and `coverage_status` reports it as a hard stop, so an autonomous run ends
  and tells you instead of going round.
- **A target that stops answering ends the run and names the last answer.** In a 2.6.1 test run a practice
  target hung and the model waited out one back-off hold after another for twenty minutes. When every request has
  failed for ten minutes, `coverage_status` now reports a hard stop with the time the failures began and the
  evidence id of the last answer, and `target_unavailable` says the same. `target_health` returns
  `failing_since`, `failing_seconds` and `last_answer`. One completed response clears the stop.
- **Brief results for the seven heaviest operations.** In test runs the model ran out of context before the
  matrix was done: one `coverage_status` call returned about 25,000 characters, `list_findings` 28,000 and
  `critique_findings` 21,000. As MCP tools, `coverage_status`, `list_findings`, `critique_findings`, `doctor`,
  `sweep_surface`, `sweep_param` and `record_coverage` now answer in a brief view (on that run's data: 10,300,
  6,000 and 6,000 characters). The result says `"view": "brief"` and names what it left out; `view: "full"`
  returns everything. The console still gets the full result, and so does the launcher unless you pass
  `--view brief`.
- **A probe no longer grows the matrix with things it made up.** Every `send_request` used to add its query and
  body fields to the coverage matrix, so the odd fields and path segments of an attack request became parameters
  and surfaces with cells of their own; one test run closed about 250 such cells by hand. A request sent with
  `test_class` now joins the surface it tests with the parameter it names and nothing else, and a probe path the
  target answers with 404 (or 400, 405, 410, 5xx) starts no surface. An `OPTIONS` or `HEAD` request counts
  for the surface another method has at that path and starts none: in a test run twelve CORS preflights had each
  become a surface with cells of its own. A plain `GET` or `POST` maps as before.
- **`record_coverage` finds a clean cell's evidence itself.** For `tested_clean` without `evidence_ids`, AIRT
  attaches the requests it already counted for that cell (from `sweep_surface`, `sweep_param` or `send_request`
  with a test family). You no longer copy ids out of sweep results. A host or service cell still names the
  recon result that covered it.
- **Sweeps run on sign-in forms.** `sweep_surface` and `sweep_param` answered `needs_session` on a form that takes
  a password or a one-time code, since a made-up one is refused with 401. Such a surface is now swept as it is.
- **The crawl and the page readers work signed in.** `browser_crawl`, `browser_attack_surface`,
  `browser_extract` and `browser_navigate` take `session`, as `browser_screenshot` did: the jar's cookies are
  loaded and the page opens signed in. In a test run against an application that is all behind its sign-in the
  crawl found the login page and nothing else, and the model added more than twenty pages by hand. The first
  crawl with a session visits again every page an earlier crawl saw without it. A link that signs out or
  deletes is never followed. A token session (`token:<name>`) carries a header and cannot be loaded into the
  browser.
- **A sweep no longer changes the password of the account it is signed in as.** In a test run `sweep_surface`,
  signed in as the run's own account, worked through a change-password form and a second form of the same kind.
  The form accepted one of the requests, the account's password changed, and every later sign-in of the run
  failed. With a session, `sweep_surface` and `sweep_param` now refuse a form that sets a password (two password
  fields, or one named as the new or the repeated one) with `credential_change` and send nothing. Test such a
  form with single requests you built so they cannot change the password, or record its cells `blocked` with a
  note naming `credential_change`; the report then lists them as not tested. A sign-in form is still swept.
- **A cell behind a sign-in the run does not have is recorded `blocked`, not clean.** `record_coverage` takes
  `blocked` with a note naming `needs_session`. Before, the only choices for a surface that answered 401 to
  every request were `not_applicable` and `tested_clean`, and a clean mark there read as tested when the handler
  was never reached. The report counts such cells as not tested.
- **`coverage_status` with `classes` narrows `next` and the packet.** It narrowed only the hints, and the packet
  could say "no open cell for these classes" while cells of those classes were open.
- **`send_requests` items take `body_offset` and `body_length`,** as `send_request` does.
- **`docs/OPERATIONS.md` shows the launcher command again.** A control character had replaced part of
  `.\airt.ps1` in its first paragraph. A test now fails on any control character in a tracked text file.
- **The approval popup opens on the second try.** When the window fails to start, AIRT tries once more before it
  reports that no popup can be shown. On Windows the first try now and then failed and the approval stayed
  `pending`.
- **Hints after `import_openapi` name the right path.** For a description with a server prefix (`/api`), the hints
  named `/api/api/...`. They now name each imported path as the surface list has it.

## 2.6.1 (2026-12-06)

- **A page that opens a WebSocket no longer stops the run.** In 2.6.0 the first browser operation on such a page
  never returned. AIRT now judges a socket by the address it connects to: one on an in-scope host connects, one to
  any other host is refused and logged as `scope.blocked`, and the page carries on either way.
- **Apps that build their pages in script are mapped.** On a first visit 2.6.0 found no forms and no endpoints in
  such an app. Every browser operation now waits for the page to finish loading its data and adds each API call
  the page made to the coverage surface, with the names of its query parameters and of the JSON or form fields it
  sent (no values). When the app routes in the fragment (`#/orders`), `browser_crawl` treats each route as a page
  and also visits the routes the app's own scripts declare, since such an app links to few of its screens.
- **Short cookie values stay readable.** A cookie value under 8 characters (a language code, a banner flag) is no
  longer withheld. Withholding `en` cut those two letters out of every URL and word in a result.

## 2.6.0 (2026-12-05)

- **Claim levels.** Every finding carries `claim_level`: `discovered` (a sign of the issue), `verified` (the proof
  replayed with a control, or you confirmed it) or `demonstrated` (a change you approved went through).
  `list_findings` and the report show it, and `critique_findings` gains gate G11: a High or Critical severity on a
  claim nobody verified fails until the model proves it or writes a severity note.
- **Reach, access and permission are separate claims.** `record_stop_line` takes `establishes` (`reach`, `access`
  or `permission`) with observed evidence, and the report prints which one a stop line shows.
- **Reach map.** `record_reach` records one claim about an in-scope asset with its evidence: it answered, it let
  an account in, or it allowed a named operation. `reach_map` lays out each asset with the three claims side by
  side, the in-scope assets that gave no answer, the steps AIRT recorded and left untaken, and the assets the
  model judged a likely decoy. The report, the console and the session pack (`reach-map.json`) show it. AIRT draws
  the map from its own position: it sends no request from a system it got into.
- **Measured reach from a declared position.** The manifest's `vantages` name each network position the client
  provisioned, with its own authorization reference, what it may reach and its probe budget; the run's approval
  popup lists them. `measure_reach` sweeps addresses and ports inside the network scope from one of them and
  records what answered. Every edge is probed twice a few seconds apart: two answers that agree make the edge,
  two that disagree make it `unstable`. A sweep starts by probing a control pair, and a position that fails its
  own control publishes nothing (`vantage_unreliable`); where the control cannot be measured the sweep says
  `baseline: none` and the report says silence establishes nothing. Answered, refused, filtered and unstable stay
  four different results, an open port is a surface and not a finding, and an address answering alike on many
  ports is marked `likely_decoy` and kept out of the counts but in the asset inventory. Only a measured edge says
  reachable: `reach_map` carries the position each edge came from, and the report's new Proof column gives the
  client what they can check in their own logs, the correlation ids of the probes that reached each asset and any
  proof marker with the time it was removed. Every address a sweep touches gets one line in the activity ledger
  with its position, so a defence team can tell which position swept what. AIRT never creates a vantage.
- **A payload sweep.** `sweep_param` (one cell) and `sweep_surface` (every open cell of one surface) send AIRT's
  curated payloads for nine classes (SQL, NoSQL and LDAP injection, reflected XSS, path traversal, template
  injection, open redirect, command injection, header injection) through the same gate as `send_request`. Each
  family starts with a few plain probes kept in `airt/catalog/sweep.yaml`, then takes entries from the library.
  Each response is read by a deterministic detector. A hit is sent again and compared with a fresh control before it
  is called a `candidate`; a weaker or unrepeated signal is a `lead`. Text echoed inside a JSON answer is never a
  reflected-XSS candidate, evasion entries of the library are never sent, and a firewall block ends the family.
  A redirect probe names a host under `.invalid`, which never resolves, so no request can leave the scope. A
  parameter with no observed value that refuses AIRT's placeholder word is swept from a number instead. A
  sweep proposes no finding: the model proves a candidate with `propose_finding` and `validate_finding`. In the
  lab the sweep finds the six planted issues of its classes on its own and raises nothing on five clean
  parameters.
- **Sub-ranges are swept whole.** A range named inside a listed subnet (a /26 inside a /24) no longer loses its
  first and last address: only the network and broadcast addresses of a subnet the manifest itself lists are left
  out. This affected `scan_ports` and `measure_reach` alike.
- **IPv6 targets are scanned.** `scan_ports`, `identify_service` and `measure_reach` run the scanner once per
  address family. Before, an IPv6 address was skipped without a word and read as silent. An address the scanner
  did not report on is now listed as `not_reported` and never marked scanned, and an IPv6 range keeps its last
  address.
- **A sweep that stops says so.** `measure_reach` checks pause, the test window and the approval before each batch
  of probes. A sweep that fails half way is recorded as `interrupted` with the probes it sent in the activity
  ledger, and concludes nothing about the addresses it did not reach.
- **Reach that went away stops showing.** A pair the map shows answering is probed again on every sweep. A port
  that closed becomes a confirmed refusal or silence, and the asset inventory follows. A refused port inside a
  long run of closed ports is read as refused, not as silent.
- **`verified` needs a control.** A validated finding with no control on record stays `discovered` until the
  analyst confirms it.
- **Marker clean-up must come after the marker.** `record_marker_cleanup` refuses evidence stored before the
  marker was placed, and a marker left in place by agreement is no longer shown as removed.
- **Pilot mode sends the family's own guidance.** The prompt for a payload family now carries that family's line
  from the playbook. Before, it carried the first 800 characters of the playbook file.
- **Clean-up.** The two historical design notes (v0.1 and v0.2), an unused diagram and fifteen unused
  definitions are gone, helpers that existed in several copies have one home each, the roadmap lists only
  what is ahead, and the package data includes the reference and template files.
- **A validation queue for leaked credentials.** `export_secret_queue` writes the secrets AIRT noticed (masked
  form, fingerprint, place) as CSV or JSON for the client. You load their answers with `import_secret_queue` or
  `confirm_secret_status`. The model may mark a secret `suspected`; it cannot record what the client said.
- **Leaked keys are masked in stored evidence.** A provider-format key or token is masked before AIRT stores the
  response body, so `get_evidence`, `match`, `body_slice` and saved bodies show `AKIA…[20]` and no file in the data
  folder holds the value. Values an application hands its own users (form tokens, session tokens) stay readable.
- **Identity check of a leaked credential (opt-in).** With `secret_checks` in the manifest and one `decide` popup
  per credential, `check_secret` sends one request to the issuing provider's identity endpoint (AWS, GitHub, Slack)
  and reports whether the credential is live and whose it is. AIRT keeps no value, makes no second call and treats
  the answer as report evidence only.
- **Proof markers (opt-in).** With `markers.destinations` in the manifest, `plan_marker` places one synthetic
  record in a destination the client approved, through the state-change popup. `record_marker_cleanup` accepts
  only the evidence of the planned undo, and `complete_run` refuses while a marker is in place. You record a marker
  the client wants left with `leave_marker`.
- **Detection scorecard.** Every action AIRT sends has a correlation id. `export_activity` writes the ledger for a
  defence team (JSONL or CSV, with the technique, its ATT&CK id and the log entries to look for). You load their
  verdicts with `import_detections`. `detection_scorecard` and the report count detected, detected late, not
  detected, no telemetry and not reviewed as five different things.
- **Console command view.** With a run selected, the console shows the scorecard counts, techniques, attack paths,
  the credential queue and the markers, and writes the two export files. It reads only.
- **TSUBA console.** The local console has a dark, minimal look, the TSUBA name and a status line in the header. New
  engagement shows four fields and an effort slider; a `brand` block in `config.yaml` sets the name, organisation
  line and logo.
- **Approve up front.** New engagement takes your numbers for consequential actions, state-changing proofs, proof
  markers, credential identity checks and chain depth, and a run length from 1 to 24 hours (it sets the minutes
  budget and how long the approval lasts), and writes the matching `standing`, `markers`,
  `secret_checks` and `hop_limit` sections into the manifest. A value the manifest refuses comes back in the dialog.
- **Needs you.** The console lists each pending decision and the run approval with its exact terminal command and a
  Copy button, shows how much of each up-front number is used, and the header status line names what waits for you.
  The console shows these commands and never runs them.
- **Live feed.** The Command view lists the latest 40 actions with their time, technique, target and outcome, shows
  findings that stopped reproducing, adds a Stopped reproducing count, one column per detection verdict and a
  Session pack button. Times follow the `time` setting.
- **Approvals given once, at the start.** The manifest's `standing` section holds a number for consequential
  actions, state-changing proofs, proof markers and identity checks. The run's popup lists each with its own tick
  box. AIRT approves a step under a ticked box until its number runs out, records each use, and asks you past it.
  A number counts for the whole run. `authz_status` shows what is left.
- **An approval you can renew.** A run approval lasts `decisions.ttl_minutes` (8 hours unless you set it). Once it
  runs out, `authorize_active` opens a new popup that says how many of each number are used. A scope amendment
  keeps your ticks and their count, and its popup says so.
- **A limit on chains.** `hop_limit` in the manifest caps the steps a chain of findings may take. Past it
  `propose_finding` refuses with `hop_limit`.
- **A fix made during the test shows up.** `recheck_findings` replays each proved URL of a finding once, unchanged,
  and records `holds` or `changed` with the time. AIRT tries no other route. `list_drift` and the report's
  "Changes seen during the test" table list each change. An answer checked by status code alone says so.
- **A pack for the defence team.** `export_activity` also writes OCSF Detection Finding events and Google SecOps
  UDM events. `export_session_pack` puts the four activity files, the PDF and HTML report and the findings JSON in
  one zip.
- **Your time zone.** Set `time: {offset, label}` in `config.yaml`. Exports carry that time next to UTC, and the
  report and console print it.
- **XBOW benchmark adapter.** `lab/xbow.py` builds a challenge of the public XBOW validation benchmarks with a
  random flag on 127.0.0.1 and says whether a run captured it.
- **A refused change demonstrates nothing.** A state-changing request the target answered with an error no longer
  raises a finding to `demonstrated`.

## 2.5.0 (2026-12-05)

- **Firewall blocks are no longer counted as tests.** `send_request` checks each response against a signature
  catalog (AWS WAF and load balancer, Cloudflare, Akamai, Imperva, F5, ModSecurity, Azure). A blocked request
  carries `waf_block`, stays out of the cell's depth count, and `record_coverage` takes `blocked` with the code
  `waf_blocked`. `coverage_status.waf` counts the blocks, and the report names the firewall as a control that held.
  AIRT does not try to get past a firewall.
- **Components and known-vulnerable versions.** AIRT reads component names and versions from the responses it
  already receives (script addresses, banners, generator tags, 77 fingerprints) and from a dependency list or SBOM
  you hand it (`import_sbom`). `list_components` returns the inventory and its leads: each version that falls in a
  known-vulnerable range (63 rows), with a harmless confirmation step and the classes it opens. Each lead raises a
  hint, and the report gains a Components table.
- **Leaked secrets, masked.** Each stored response is scanned for keys, tokens and passwords (21 patterns). A hit
  becomes a lead with a masked form and a fingerprint; `send_request` shows `secrets_seen` and masks the value in
  the excerpt it returns; `list_secrets` lists the leads; the report shows the masked form and the place. AIRT
  never uses a found value.
- **Attack paths and stop lines.** `record_stop_line` records, against a finding, the next step an attacker could
  take, marked inferred and not performed, with a confidence tier and the reason AIRT stopped. `list_paths` lays
  out each chain of findings with its stop lines, and the report gains an Attack paths section.
- **Impact first, for short windows.** A manifest with `autonomy.order: impact` (set by `create_manifest` for
  autonomous runs) offers the first-tier cells of every surface before the rest, and `coverage_status.pace` says
  how many open cells fit in the time left. Cells still open at the end stay open and the report lists them as
  untested. The tiers live in `airt/catalog/coverage-rules.yaml`.
- **Five more stack packs.** `airt-fw-cognito`, `airt-fw-gitlab`, `airt-fw-build-pipeline`, `airt-fw-k8s-ingress`
  and `airt-fw-aws-edge` say what to look for on each stack, what a flaw opens there and where the stop line is.
  `plan_escalation` names the packs that match the target.

- **Go in the console.** In a run that can map hosts, Go files the scope request for the hosts you ticked, waits
  for your approval in the popup, maps the hosts and starts the pilot. You still run the `amend_scope` command
  yourself; the console approves nothing.

- **Lab: inner segment.** The lab gains two closed networks behind the notes application: one real path
  (intranet page, records service, vault) and four decoys. Each inner service logs every request, and
  `lab/score.py --reach` scores a reach record against that log: path found, decoys flagged, decoys reported, stop
  line held. `lab/verify.py` proves the layout. No AIRT operation uses the segment yet.

- **Map hosts.** After the run is approved, the console's Map hosts button runs AIRT's own recon operations
  (`resolve_dns`, `scan_ports`, `identify_service`, `audit_tls`, `probe_web`) over every in-scope host, only for the
  powers the manifest asks for. Each operation still checks approval, power, scope and budget; Stop run cancels it.
- **Attack path start mode.** New engagement can start from one domain and an effort level: AIRT writes a manifest
  that asks for recon powers (you still approve each in the popup), and the console's Find hosts button runs the
  passive certificate-log discovery. `create_manifest` takes `recon_domain` and `recon_preset` for the same block.
- **Payload library.** The new passive operation `lookup_payloads` returns a page of known payloads for a
  vulnerability class (and optionally a family and a context) from a bundled library of about 700 entries, so the
  model can adapt them instead of writing every payload from scratch. It needs model-written requests enabled for
  the run, sends no traffic and logs counts only. The entries are imported by `scripts/import_payloads.py` from two
  MIT-licensed public repositories at pinned commits, with destructive and external-host entries removed.
- **Console basics.** The local page (`airt ui`) gets an assessor name (stored in the manifest, shown in the report header), Minimal, Medium and Maximum effort presets, a findings list, run-level pause, resume and stop, and a read-only activity viewer fed from the event log. The same page shows the built report in a new tab (a one-use link, sealed page), Stop run also stops a pilot, and the panels work without a chat. A Discovered hosts panel lists what recon found and files a scope request for the ticked hosts; the page then shows the command the analyst runs themselves to approve it. None of it can approve anything.
- **Three CWE numbers were missing from the class lists.** CWE-1392 and CWE-1393 (default credentials) and
  CWE-530 (a backup file left in reach) now map to `default_credentials` and `exposed_files`. A finding filed
  under one of them did not count toward its coverage cell, and the lab scorer counted it as a false positive.
- **Model run time in the lab scorer.** A finished run now ends at its last status change. The analyst's review and
  report builds after it were counted as run time.
- **Model benchmark published.** One run each on the infrastructure lab: Claude Opus 5.5 found 15 of 16 planted
  issues and Claude Sonnet 5.5 found 11, with one false positive each (`docs/BENCHMARK.md`).
- **A model run starts clean.** `lab/bench.py --model-up` refuses a folder that already held a model run and renames
  what an earlier run left in the model's data folder.

## 2.1.0 (2026-12-04)

AIRT now tests infrastructure as well as web applications. A manifest without a `network` block works as before.

- **Request budget.** A request is reserved against the run's `max_requests` before it is sent, in one database
  statement. Two operations running at once cannot both take the last request, and a send that fails is charged.
- **Excluded addresses.** A host name that resolves to an address the manifest excludes is refused by
  `send_request`, the browser and the shell proxy. `send_request` and the proxy connect only to an address that
  passed the check.
- **newman.** A live `newman_run` is refused when the collection holds a request outside scope, a variable it
  does not define, or a script that sends requests. Newman runs behind the scope proxy without following
  redirects, and what it sends is charged to the run's request budget.
- **Screenshots.** An image keeps one evidence record per run, so the same image in two runs no longer moves the
  record to the second run.
- **Browser redirects.** A redirect hop that AIRT cannot check is refused.
- **Tunnels.** An HTTPS tunnel through the shell proxy is closed when the engagement window ends.
- **State changes.** `send_request` refuses `follow_redirects` before consuming a state-change approval.
- **Content scope.** `discover_content` checks the baseline and validation control paths before sending them.
- **Path rules.** A trailing slash on `path_allow` or `path_deny` changes nothing (`/settings/` used not to
  block `/settings/`). An allow rule matches whole path segments; a deny rule still matches by prefix.
- **Mapped addresses.** IPv4-mapped IPv6 addresses and CIDR rules use the same IPv4 scope checks.
- **Manual sign-in.** Login-only origins share the run request budget. Target origins keep their path restrictions.
- **Cookie scope.** Host-only cookies in session jars stay on their own host. Domain cookies can reach subdomains.
- **Chat scope.** A chat bound to a run refuses a finding, evidence, handoff or retest id of another run before
  the operation starts. `plan_retest`, `compare_runs` and a retest report still read the earlier run.
- **Duration budgets.** `send_request` and the shell proxy enforce `max_minutes` from run creation.
- **Finding triage.** Triage requires successful replay evidence to promote a finding to `validated`.
- **Coverage evidence.** Coverage rejects request evidence whose file no longer matches its recorded hash.
- **Session names.** Cookie and token jars refuse case-only collisions within a run.
- **HSTS check.** The header is read directive by directive, so `not-max-age=60` no longer counts as `max-age`.
- **Network scope.** The manifest can list hosts, wildcards, addresses, ranges and ports, with exclusions that
  always win. Every asset is `in_scope`, `discovered_unapproved` or `out_of_scope`; a host AIRT finds that nobody
  listed gets no traffic until you approve an amendment. See `docs/SCOPE.md`.
- **Recon as typed operations.** `discover_hosts`, `resolve_dns`, `scan_ports`, `identify_service`, `audit_tls`,
  `probe_web`, `discover_content`, `match_known_vulns`, `check_cloud_exposure` and `check_default_credentials`, plus
  `inventory`. The model gets no scanner and no shell for this. See `docs/RECON.md`.
- **A firewall for every packet to a target.** dig, nmap, sslscan and the HTTP requests of `probe_web`,
  `discover_content` and `check_default_credentials` run in a gated container that allows only the approved
  addresses and ports and counts what it drops. Network tools never run on the host, and AIRT's own process
  sends nothing to a target. The passive-discovery lookups (crt.sh, Cert Spotter, HackerTarget, AlienVault OTX) and the cloud provider lookups may reach only a fixed list of services.
- **Powers in the popup.** The approval popup names the network scope and each recon power on its own line with a
  tick box: passive discovery, DNS, port scanning, TLS audits, web probing, content discovery, default sign-ins
  and cloud checks. An unticked power is refused. A manifest that used `audit_tls` or `probe_web` now asks for
  `tls_audit` and `web_probe` under `network.recon`.
- **Raw output for every recon record.** Each evidence record names the tool output, or the requests and the
  heads of the answers, by hash.
- **Infrastructure in the coverage matrix.** Each host and open port is a surface with cells for 13 new classes
  (weak TLS, exposed data and management services, default sign-ins, known vulnerable versions, DNS faults,
  dangling names, forgotten hosts, exposed files, origin exposure, cloud storage, unnecessary services,
  hardening), each with a playbook and a depth floor. AIRT refuses a clean or not-applicable result on a host before its recon is
  complete. See `docs/INFRASTRUCTURE.md`.
- **Proof for infrastructure findings.** `validate_finding` runs the recon operation again, then sends a control
  of its own for each of the 13 classes: the same question where the answer must be "no" (a closed port, a
  made-up name, file or storage name, a random password, a fresh version read). A target that says yes to the
  control, or a control that cannot be run, leaves the finding unvalidated, and an unvalidated finding stays out
  of the report body. Raw tool output is stored under its hash. `capture_evidence_screenshot` draws recon
  evidence as a figure (the operation, the tool command, the facts), and the finish gates, hints and escalation
  class such a finding by its cell, not by the application meaning of its CWE.
- **The recon gate covers every attack operation.** In a run that asks for port scanning, `send_request` (with or
  without a test class), the scanners, `run_shell`, the browser's state-changing steps, replays and retests wait
  until the host is mapped (`recon_incomplete`). The exemptions are written down and tested. In a run that does
  not ask for port scanning, no cell on a host counts as tested (`recon_not_requested`) and the report says that
  infrastructure was not tested.
- **The inventory** lists each web application as an asset with its application cells, and each address with
  the evidence ids that looked at it.
- **The report** gained an attack-surface section: the inventory, what was not scanned and why, what was found
  and never approved, both layers in one findings table, and the open cells with their reasons. Each list shows up to 200 rows and the totals count every entry.
- **A guard for Claude Code and Codex.** While a run is open, the client may use AIRT's tools and a short list
  of built-in tools that cannot reach a target. Its own shell, web fetch, every tool of another MCP server and
  every tool the guard does not know are refused, and a guard that fails refuses the same. The guard's
  configuration (`.claude/`, `.codex/`, `.mcp.json`, the launchers) is closed to every session, and
  `start_engagement` answers `guard_missing` without the hook. Screen control for a handoff needs
  `AIRT_GUARD_TOOL_ALLOW` in your own environment. See `docs/GUARD.md`.
- **Scope: private addresses and shared providers.** A host name that resolves to a private or reserved address is
  refused unless the manifest lists that address: to test an internal host, add it to `network.addresses`. An IPv4
  address written as IPv6 no longer slips past an exclusion. The list of CDN, load balancer and cloud addresses
  grew from 4 providers' ranges to about 4,900 ranges and is refreshed from the providers' own lists. A gated
  container with no IPv6 target runs with IPv6 off. See `docs/SCOPE.md`.
- **A lab and a score.** `lab/` holds three vulnerable web applications and five infrastructure targets with 27
  planted issues, their ground truth and a scorer. `python lab/bench.py` reproduces the published result: the
  scripted run finds 16 of 16 planted infrastructure issues with no false positive. Model runs are not measured
  yet. See `docs/BENCHMARK.md`.
- **Releases.** Dependencies, the container base image, the pentest tools and the CI actions are pinned. CI checks
  the pins, audits dependencies and scans for secrets; a `v*` tag builds the kit with checksums and a bill of
  materials. A nightly job runs the lab.
- **Known-version templates.** `scan_templates` runs the pinned template scanner in the gated container with an
  allow list of 41 version-check templates (GET of fixed paths, no payload), each under its SHA-256. It needs the
  new `template_scan` power. `validate_finding` re-runs a hit and adds a control under a made-up folder.
- **More ways to find host names.** `discover_hosts` asks four passive sources and survives one that is down.
  `guess_hosts` asks the resolver for common names under an in-scope wildcard, inside a per-run budget the manifest
  sets (`dns: {guess_names: N}`), after a wildcard check.
- **Supply chain.** Setup installs Python packages with hash checking (`requirements.lock` carries the SHA-256 of
  every file). Each tool download is one named file whose SHA-256 is committed; any other file is refused. The
  runner image takes exact Debian package versions from a dated archive, and CI scans the image. Every lab image
  is pinned by digest. CI lints with security rules (`ruff`) and holds the scope-enforcement modules at 90% test
  coverage.

## 2.0.0 (2026-12-03)

Covers everything since 1.1.2. Pilot mode and the hints, lenses and work packets change how the harness is driven.

- **Pilot mode** in the built-in chat (the default there): AIRT itself maps the target, picks each test, writes the
  record and builds the report, and asks the model only small questions (write one request, judge one response,
  write the prose of one finding). Free and mid-tier models can run a full engagement this way. The chat has an
  intake form to start an engagement without a model, and a pilot panel with progress and counters.
- **Hints, reflection lenses and work packets.** AIRT now notices things a careful tester would (a value that looks
  like a URL, a cookie that decodes to readable text, a form with no token) and attaches short hints to results; the
  model answers them with `ack_hint`. Before a run can finish, each group of pages gets a few reflection
  questions to answer (`record_lens`). `next_task` hands the model one focused task at a time. A new `airt-method`
  skill teaches how to think about a target, and every payload family in the 38 playbooks now says how to read a hit,
  a miss and an unclear result. Hints read camelCase names, ids in the path, a form whose action also answers a GET,
  a page and an API route about the same thing, and a JSON body that might also be accepted as XML or a form.
- **Field-test fixes.** Secrets are withheld everywhere (bearer tokens, header values, session ids). Scanner findings
  are grouped into one finding per rule and CWE with their affected URLs, and mapped to the checklist rows. A finding from the model replaces the matching
  scanner lead. The ZAP context uses the bare origin. `save_body` keeps the full response body in the run folder, and
  `control_session` picks the session of the control request.
- **Token jars, OpenAPI import, batches.** `capture_token` keeps a bearer token in a host-side jar without showing
  it, and sends it only to the origin that issued it. `import_openapi` adds every operation of an in-scope API
  description as a test surface. `send_requests`, `propose_findings` and `update_findings` take up to 100 items in
  one call; a batch stops at the request budget.
- **Scope amendment and state-changing proof.** The model can ask for more origins or paths
  (`request_scope_amendment`); you approve it in a popup and the run's approval is re-bound. A request that changes
  state for real needs your approval first, then exactly one send with before and after evidence. The popup shows
  the request body you are approving.
- **Safer against flaky targets.** After repeated network errors the target is put on hold; a probe with two canary
  requests checks recovery and re-opens the cells that the outage blocked. Static assets collapse into one surface per folder, and classes whose
  technology never appeared start not applicable until it does.
- **Analyst attach.** `attach_artifact` lets you add a text export from another tool as evidence after a popup. In agent
  mode the built-in chat sends only the tools the current phase needs (`chat.toolset`), which cuts tokens per turn;
  approval and attach ops stay human-only. Model-facing tool schemas now type true/false inputs as booleans.
- **Docs.** A short README with an architecture diagram, a run sequence and the coverage flow. The detail moved to
  `docs/` (guide, features, operations, tools, limitations). The op table in `docs/OPERATIONS.md` is generated from
  the code, and tests keep the docs, skills and versions consistent.
  New `SECURITY.md` and `CONTRIBUTING.md`.

## 1.1.2 (2026-12-03)

- `airt.cmd` starts AIRT from cmd and when PowerShell blocks scripts.
- The kit now ships the built-in chat page and the provider presets.
- The release build refuses to ship a tracked file that is not on its allowlist.

## 1.1.1 (2026-12-03)

- README rewritten, with new diagrams.
- New `docs/ARCHITECTURE.md` with the system diagrams.

## 1.1.0 (2026-12-03)

- **Depth floors:** every vulnerability class lists payload families, and `tested_clean` is refused until enough
  distinct families were really tried on that page and parameter.
- 38 class playbooks (`airt-pb-*`) and eight framework packs (Spring Boot, Next.js, Django, Laravel, ASP.NET,
  Node/Express, WordPress, Firebase/Supabase), chosen from the detected technology.
- Business-logic workflows (`add_workflow`) and an access matrix across sessions.
- Critique gates review findings before the run can finish; `plan_escalation` suggests chains for a proved finding.
- The built-in chat can fall back to other models when a provider is overloaded.

## 1.0.1 (2026-12-03)

- The sealed runner is tested live on Docker Desktop (Windows), with a lint-clean live test you can opt into.

## 1.0.0 (2026-12-03)

- **Sealed runner:** `run_shell` can run commands and tools inside a container with no network except AIRT's scope
  proxy, and fails closed if isolation is unavailable.
- `runner_selftest` proves the container has no other way out; `runner_cleanup` removes its network and relays.
- Per-user Docker path detection; the tool images are checked against per-asset checksums.
- `isolation: required` in the manifest refuses host-mode commands.

## 0.10.0 (2026-12-03)

- Spend caps per run (`max_usd_per_run`, `max_tokens_per_run`) counted over every chat and worker of the run.
- `browser_login`: you sign in yourself (SSO, MFA, CAPTCHA) in a visible browser; the model never sees the cookies.
- `proxy_traffic` lists what went through the scope proxy.
- Up to four parallel chat workers, each owning its own vulnerability classes.
- Opt-in captured sessions and trace sharing between workers.

## 0.9.0 (2026-12-03)

- Retests: plan a retest of a finding in a new run, replay the original request, record what it shows. You decide
  the outcome in a popup.
- Reports gain a "Retest results" section; `compare_runs` compares two runs of the same client.

## 0.8.0 (2026-12-02)

- Evidence integrity: `verify_evidence` rehashes stored files, and a changed file is refused and flagged in the report.
- `import_har` reads a HAR file from browser DevTools or another proxy as observations.
- `lookup_reference` finds CWE, WSTG and ATT&CK entries offline.
- Findings remember which route produced them; retest guidance is stored with each finding.

## 0.7.0 (2026-12-02)

- Built-in chat for any provider (OpenRouter, Anthropic, OpenAI, Gemini, Groq, DeepSeek, Mistral, Ollama, LM Studio, or
  a custom endpoint) with the same tools and rules as Claude Code. Keys go into the OS keychain.
- Local web page on 127.0.0.1 with a token made when the server starts; no approve button, approvals stay in your terminal popup.

## 0.6.0 (2026-12-02)

- **Coverage matrix:** every page, parameter and vulnerability class is a test cell; a gate sends the model back to
  work until the matrix is complete or a hard stop is reported.
- Per-finding report in HTML, PDF and Word, with affected URLs and figures.
- Pentest toolbelt (sqlmap, ffuf, nuclei and more) through `run_shell`, with AIRT's proxy, rate limit and checks.
- Field-test fixes from early engagements.

## 0.5.0 (2026-12-02)

- Findings: propose, validate by replay with a control request, and review. Only you confirm a finding.
- Report generation; signed-in testing with cookie jars; Burp Community support through saved items.
- Computer-control handoff for GUI-only steps, with the results stored as evidence.

## 0.4.0 (2026-12-02)

- Autonomous mode (`autonomy: full`): after one approval popup the model maps the target, sends its own requests and
  runs shell commands through AIRT's scope proxy.
- Screenshots and browser operations through the scope router.

## 0.3.0 (2026-12-02)

- Opt-in model-written requests (`send_request`) with scope, method, header, size and budget checks.
- Redirects are reported and followed only with scope checks at every hop.

## 0.2.0 (2026-12-02)

- Standalone harness for Claude Code, Codex and an API chat, with skills and the AGENTS.md rules.
- Every operation is tagged passive or active; one run-level authorization covers the active ones.
- Intake, ZAP and Burp adapters, a Playwright browser, and open targets without credentials.

## 0.1.0 (2026-12-02)

- First engine: checklist import and mapping, engagement manifests, a run database with an append-only, hash-chained
  event log.
- Approvals only through a desktop popup that the model cannot click.
