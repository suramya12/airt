#!/bin/sh
# AIRT launcher (macOS/Linux, and Git Bash on Windows). Paths are relative to the kit.
kit="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
py="$kit/.venv/bin/python"
if [ ! -x "$py" ] && [ -x "$kit/.venv/Scripts/python.exe" ]; then py="$kit/.venv/Scripts/python.exe"; fi
if [ ! -x "$py" ]; then
  # A hook must never block the user: say nothing and exit 0 when AIRT is not installed (no run can start then).
  if [ "$1" = "hook-stop" ] || [ "$1" = "hook-guard" ]; then exit 0; fi
  echo '{"error": "AIRT is not set up on this machine. Run ./setup.sh once.", "code": "not_installed"}'
  exit 2
fi
if [ -d "$kit/.browsers" ]; then export PLAYWRIGHT_BROWSERS_PATH="$kit/.browsers"; fi
PYTHONPATH="$kit" AIRT_KIT_ROOT="$kit" exec "$py" -m airt "$@"
