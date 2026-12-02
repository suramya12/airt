"""Interactive launcher shared by both platform wrappers and the console script."""
import os
import shlex
import shutil
import sys

from . import __version__
from .common import OpError, kit_root, load_config
from .providers import update_section


def start(args):
    from .ui import serve

    if args not in ([], ["--menu"], ["--builtin"]):
        raise OpError("Usage: airt start [--menu | --builtin]", "bad_input")
    choices = {"1": ("Claude Code", "claude", "https://code.claude.com/docs/en/setup"),
               "2": ("Codex", "codex", "npm install -g @openai/codex")}
    remembered = str(load_config().get("launcher", {}).get("default", ""))
    choice = "3" if args == ["--builtin"] else remembered
    available = {n: bool(shutil.which(item[1])) for n, item in choices.items()}
    folder = str(kit_root())
    cd = ("Set-Location -LiteralPath '" + folder.replace("'", "''") + "'" if os.name == "nt"
          else "cd -- " + shlex.quote(folder))
    separator = "; " if os.name == "nt" else " && "
    commands = {n: cd + separator + exe for n, (_, exe, _) in choices.items()}
    if args == ["--menu"] or choice not in ("1", "2", "3") or not available.get(choice, True):
        found = [f"{label} ({exe})" for n, (label, exe, _) in choices.items() if available[n]]
        print(f"AIRT {__version__}\nFound: {', '.join(found) or 'none found'}")
        for n, (label, _, hint) in choices.items():
            line = f"  {n}) {label}  -  {commands[n]}"
            if not available[n]:
                line += f" (not installed: {hint})"
                if sys.stdout.isatty():
                    line = "\033[2m" + line + "\033[0m"
            print(line)
        print("  3) Built-in chat  -  OpenRouter, Anthropic, OpenAI, Gemini, local")
        default = remembered if available.get(remembered) else "3"
        while True:
            try:
                choice = input(f"Choice [{default}]: ").strip() or default
            except (EOFError, KeyboardInterrupt):
                return 0
            if choice in {"1", "2", "3"}:
                break
            print("Choose 1, 2 or 3.")
    if choice in choices and not available[choice]:
        print(f"Install {choices[choice][0]}: {choices[choice][2]}\nThen run:\n{commands[choice]}")
        return 1
    update_section("launcher", {"default": choice})
    if choice in commands:
        print(commands[choice])
        return 0
    return serve()
