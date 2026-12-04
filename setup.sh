#!/bin/sh
# AIRT one-time setup (macOS/Linux). Needs Python 3.11+ and internet access for the first run
# (Python packages from PyPI and the Playwright Chromium build). Safe to re-run.
#   AIRT_NO_INTEGRATE=1  skip `airt integrate` (project files only; never edits global config)
#   AIRT_TOOLBELT=1      also install the pentest toolbelt (pip tools into the venv; ffuf, nuclei, katana, dalfox
#                        from their official GitHub releases into tools/, checksum verified). Opt-in.
#   AIRT_PORTABLE=1      keep browsers in .browsers, data in .data (data_root in config.yaml), no pip cache
#   --runner, AIRT_RUNNER=1   also build the sealed runner image (opt-in, needs Docker): docker build of
#                        runner/Dockerfile as airt-runner:1 (pulls the python:3.12-slim base image). Together with
#                        AIRT_TOOLBELT=1 the image also gets the Linux toolbelt binaries (checksum verified).
#                        Then set runner.mode: docker in config.yaml.
set -eu
for arg in "$@"; do
  case "$arg" in
    --runner) AIRT_RUNNER=1 ;;
    *) echo "unknown option: $arg" >&2; exit 2 ;;
  esac
done
kit="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
if [ "${AIRT_PORTABLE:-0}" = "1" ]; then
  export PLAYWRIGHT_BROWSERS_PATH="$kit/.browsers"
  export PIP_NO_CACHE_DIR=1
  if ! grep -qs '^[[:space:]]*data_root[[:space:]]*:' "$kit/config.yaml"; then
    printf 'data_root: "%s"\n' "$kit/.data" >> "$kit/config.yaml"
    echo "Portable: data_root set to $kit/.data in config.yaml"
  fi
fi
py="$kit/.venv/bin/python"
if [ ! -x "$py" ]; then
  base=""
  for c in python3 python; do
    if command -v "$c" >/dev/null 2>&1 && "$c" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)'; then
      base="$c"; break
    fi
  done
  [ -n "$base" ] || { echo "Python 3.11 or newer was not found. Install it, then re-run setup.sh." >&2; exit 1; }
  echo "Creating virtual environment in $kit/.venv"
  "$base" -m venv "$kit/.venv"
fi
echo "Installing pinned Python packages (requirements.lock, every file checked against its hash)"
"$py" -m pip install --disable-pip-version-check -q --require-hashes -r "$kit/requirements.lock"
if [ "${AIRT_NO_API:-0}" != "1" ]; then
  echo "Installing the Anthropic SDK for airt chat (set AIRT_NO_API=1 to skip)"
  "$py" -m pip install --disable-pip-version-check -q -r "$kit/requirements-api.txt" || echo "Anthropic SDK install failed; only airt chat is affected" >&2
fi
echo "Installing the Playwright Chromium browser (one-time download)"
"$py" -m playwright install chromium
# Linux may additionally need system libraries: sudo "$py" -m playwright install-deps chromium
if [ "${AIRT_TOOLBELT:-0}" = "1" ]; then
  echo "Installing the pentest toolbelt (opt-in; every download URL is printed)"
  "$py" -m airt.toolbelt install || echo "Toolbelt install had failures; see above. AIRT itself is unaffected." >&2
fi
if [ "${AIRT_RUNNER:-0}" = "1" ]; then
  echo "Building the sealed runner image (opt-in; needs Docker)"
  if [ "${AIRT_TOOLBELT:-0}" = "1" ]; then runner_args="--with-tools"; else runner_args=""; fi
  if (cd "$kit" && "$py" -m airt.runner build $runner_args); then
    echo "Runner image built. Set runner.mode: docker in config.yaml, then run: ./airt.sh doctor"
  else
    echo "Runner image build failed; see above. AIRT itself is unaffected (runner.mode stays host)." >&2
  fi
fi
chmod +x "$kit/airt.sh" 2>/dev/null || true
if [ "${AIRT_NO_INTEGRATE:-0}" = "1" ]; then
  echo "Skipping integrate (AIRT_NO_INTEGRATE=1). Run ./airt.sh integrate later."
else
  echo "Wiring into Claude Code and Codex (project files only)"
  "$kit/airt.sh" integrate
fi
echo "Running doctor"
"$kit/airt.sh" doctor
