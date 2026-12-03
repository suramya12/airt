# Contributing

Thanks for helping. AIRT is a small, strict harness: its code decides scope, approvals and verdicts, and the model
only operates it. Contributions must keep that.

## Set up and test

```sh
sh ./setup.sh            # Windows: powershell -ExecutionPolicy Bypass -File .\setup.ps1
.venv/bin/python -m pytest -q         # Windows: .venv\Scripts\python.exe
.venv/bin/python -m pyflakes airt tests scripts
```

Tests run offline: local test servers, fake providers, fake popups and the bundled demo app. A test must never need
the internet, a real target or a real API key. Docker and other live tests are opt-in (`AIRT_LIVE_DOCKER=1`).

## Rules

- **Protected tests never change:** `tests/test_authz.py`, `tests/test_decisions.py`, `tests/test_send_request.py`
  and `tests/test_autonomy.py`. If your change breaks one, the change is wrong.
- **Every op gets an exposure tag** (`passive` or `active`) and at least one offline test.
- **Analyst actions are `human_only`:** approvals, decisions, confirming a finding, signing in, attaching files.
  A model must not be able to call them.
- **Every request to a target goes through registered ops** (`airt.bridge.invoke` or `airt.ops.call`), so scope,
  budgets and the audit log apply.
- **No secrets in results, events, logs or evidence.** Register values with `redact` and test that they are withheld.
- **No new dependencies** without discussing it in an issue first.
- **Docs change with code:** update `README.md` (keep it short; detail goes in `docs/`), `AGENTS.md`, the matching skills (`.agents/skills`, mirrored byte for
  byte in `.claude/skills`) and `docs/STATUS.md`. Add a line to `CHANGELOG.md` for user-visible changes.
- **Run `python scripts/gen_docs.py`** after adding or changing an op; it rewrites the op table in `docs/OPERATIONS.md`, and
  `tests/test_p14_docs.py` fails when the table is stale. Add the op's "Traffic" and "Tested" text to
  `scripts/op_notes.yaml`.

## Pull requests

Keep a pull request to one change. Describe what changed for the analyst, how you tested it, and anything you did not
verify. Use the checklist in the pull request template.
