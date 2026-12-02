#!/bin/sh
# AIRT launcher (macOS/Linux). Paths are relative to the kit.
kit="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
py="$kit/.venv/bin/python"
if [ ! -x "$py" ]; then
  echo '{"error": "AIRT is not set up on this machine. Run ./setup.sh once.", "code": "not_installed"}'
  exit 2
fi
if [ -d "$kit/.browsers" ]; then export PLAYWRIGHT_BROWSERS_PATH="$kit/.browsers"; fi
PYTHONPATH="$kit" AIRT_KIT_ROOT="$kit" exec "$py" -m airt "$@"
