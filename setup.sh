#!/bin/sh
# AIRT one-time setup (macOS/Linux). Needs Python 3.11+ and internet access for the first run
# (Python packages from PyPI and the Playwright Chromium build). Safe to re-run.
set -eu
kit="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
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
echo "Installing pinned Python packages (requirements.lock)"
"$py" -m pip install --disable-pip-version-check -q -r "$kit/requirements.lock"
if [ "${AIRT_NO_API:-0}" != "1" ]; then
  echo "Installing the Anthropic SDK for airt chat (set AIRT_NO_API=1 to skip)"
  "$py" -m pip install --disable-pip-version-check -q -r "$kit/requirements-api.txt" || echo "Anthropic SDK install failed; only airt chat is affected" >&2
fi
echo "Installing the Playwright Chromium browser (one-time download)"
"$py" -m playwright install chromium
# Linux may additionally need system libraries: sudo "$py" -m playwright install-deps chromium
chmod +x "$kit/airt.sh" 2>/dev/null || true
echo "Wiring into Claude Code and Codex"
"$kit/airt.sh" integrate
echo "Running doctor"
"$kit/airt.sh" doctor
