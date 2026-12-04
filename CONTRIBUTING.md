# Contributing

Thanks for helping. AIRT is a small, strict harness: its code decides scope, approvals and verdicts, and the model
only operates it. Contributions must keep that.

## Set up and test

```sh
sh ./setup.sh            # Windows: powershell -ExecutionPolicy Bypass -File .\setup.ps1
.venv/bin/python -m pip install -r requirements-dev.txt      # Windows: .venv\Scripts\python.exe
.venv/bin/python -m pytest -q -m unit
.venv/bin/python -m pytest -q -m live
.venv/bin/python -m ruff check
.venv/bin/python -m mypy
```

Tests run offline: local test servers, fake providers, fake popups and the bundled demo app. A test must never need
the internet, a real target or a real API key. Three kinds, by marker:

| Marker | What it needs | When CI runs it |
|---|---|---|
| `unit` (selected automatically unless a test is marked `live` or `lab`) | Python. Some unit tests also need Chromium, local ports or a display | Pushes to `main` and pull requests, on Linux and Windows, Python 3.11 to 3.13 |
| `live` | Local ports and Chromium: the demo app, the scope proxy, test servers | Pushes to `main` and pull requests |
| `lab` | Docker and the lab in `lab/` | The Lab workflow runs nightly, on matching pushes to `main` and on manual dispatch. CI also runs the gated-firewall `lab` test |

Docker tests of the sealed runner are opt-in (`AIRT_LIVE_DOCKER=1`).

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
- **Run `python scripts/gen_docs.py`** after adding or changing an op, a tool pin or the lockfile. It rewrites the op
  table in `docs/OPERATIONS.md` and the pinned-versions table in `docs/TOOLS.md`; tests fail when either is stale.
  Add the op's "Traffic" and "Tested" text to `scripts/op_notes.yaml`.
- **Pin what you add.** A Python package goes into `requirements.lock` with an exact version, together with
  everything it needs; then `python scripts/lock_hashes.py` writes the SHA-256 of its files, and every install
  from the lock uses `--require-hashes`. A tool release gets a tag, a file name and that file's SHA-256 in
  `airt/toolbelt.py` and `runner/fetch_tools.py`. A container image is named by digest, a Debian package of the
  runner image by exact version (`airt/catalog/recon.yaml`, with the day of the archive it comes from). A workflow
  action is named by commit. `python scripts/check_release.py` checks the release version, the workflow pins, the
  lockfile, the image and Debian pins and the template allow list. The tool installers verify the download
  checksums. A scanner template enters
  `airt/catalog/templates/` only through `python scripts/refresh_templates.py`, which keeps plain version checks
  and writes each file's SHA-256 to `index.yaml` (`docs/RECON.md`).
- **Lint with the security rules.** `ruff check` runs pyflakes' rules and the security rules (`[tool.ruff.lint]`
  in `pyproject.toml`). Fix a finding, or mark the line `# noqa: <rule>` once you have read it and it is safe.

## Versions and releases

AIRT uses MAJOR.MINOR.PATCH. Choose the part by what an existing user has to change:

| Bump | When |
|---|---|
| Major | A manifest that worked is now refused, an operation's arguments changed, or a report field was renamed or removed |
| Minor | New operations, classes, manifest keys or report fields; everything that worked still works |
| Patch | Fixes only |

The version lives in four places and `scripts/check_release.py` fails when they differ: `airt/__init__.py`,
`pyproject.toml`, the README badge and the first heading of `CHANGELOG.md`.

To release:

1. Set the version in the four places and write the `CHANGELOG.md` entry. It becomes the release notes.
2. Run the unit and live tests, then `python scripts/check_release.py`.
3. `python scripts/build_release.py` builds the kit zip, its SHA-256 file and the file manifest from the allowlist.
   That one command is the whole build.
4. Tag the commit `v<version>` and push the tag. The release workflow checks the tag against the version, builds
   the kit, builds the tool container, writes an SBOM for the Python packages and one for the container, and
   attaches all of it to the GitHub release.

## Pull requests

Keep a pull request to one change. Describe what changed for the analyst, how you tested it, and anything you did not
verify. Use the checklist in the pull request template.
