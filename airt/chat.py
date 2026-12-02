"""Terminal chat client: drive AIRT with Claude over the Anthropic API (no subscription CLI needed).

Run: `airt chat` after `pip install anthropic` (setup offers it) and `ANTHROPIC_API_KEY` (or an
`ant auth login` profile). The model sees only model-callable ops (airt.bridge); approvals stay
with you. Lines starting with `/airt <op> --key value` run an op directly with *your* authority
(for example `/airt authorize_active --run-id RUN-...`), which the model cannot do.
"""
from __future__ import annotations

import json
import os
import shlex
import sys

from . import bridge, ops, redact
from .common import OpError, kit_root

MODEL = os.environ.get("AIRT_MODEL", "claude-opus-5-5")
EFFORT = os.environ.get("AIRT_EFFORT", "high")
FALLBACK_BETA = "server-side-fallback-2026-07-01"


def system_prompt() -> str:
    agents = kit_root() / "AGENTS.md"
    rules = agents.read_text(encoding="utf-8") if agents.is_file() else ""
    return ("You operate AIRT through tools, not a shell. Each tool is one AIRT operation; its result is "
            "the JSON the CLI would print. Where AGENTS.md or a skill says `.\\airt.ps1 <op> --key value`, "
            "call the tool <op> with those inputs instead. Human-only operations (authorize_active, decide) "
            "are not tools: tell the analyst the exact `/airt ...` line to type.\n\n" + rules)


def _tools() -> list[dict]:
    return [{"name": s["name"], "description": s["description"], "input_schema": s["input_schema"]}
            for s in bridge.tool_specs()]


def _human_op(line: str) -> str:
    """`/airt <op> --k v ...` typed by the analyst: runs any op, including human-only ones."""
    from .cli import _parse_op_args
    try:
        parts = [x[1:-1] if len(x) > 1 and x[0] == x[-1] and x[0] in "\"'" else x
                 for x in shlex.split(line[len("/airt"):].strip(), posix=False)]
        if not parts:
            return "usage: /airt <op> --key value ..."
        return json.dumps(ops.call(parts[0], _parse_op_args(parts[1:], parts[0])), ensure_ascii=False, indent=1)
    except OpError as e:
        return json.dumps({"error": redact.scrub(str(e)), "code": e.code})


class Session:
    """One conversation. `client` is an anthropic.Anthropic (injectable for tests)."""

    def __init__(self, client, out=print):
        self.client, self.out, self.messages = client, out, []
        self.system = [{"type": "text", "text": system_prompt(), "cache_control": {"type": "ephemeral"}}]
        self.tools = _tools()

    def _create(self):
        return self.client.beta.messages.create(
            model=MODEL, max_tokens=16000, system=self.system, tools=self.tools, messages=self.messages,
            thinking={"type": "adaptive"}, output_config={"effort": EFFORT},
            betas=[FALLBACK_BETA], fallbacks="default")

    def send(self, text: str, max_steps: int = 40) -> None:
        self.messages.append({"role": "user", "content": text})
        for _ in range(max_steps):
            resp = self._create()
            self.messages.append({"role": "assistant", "content": resp.content})   # keep thinking blocks
            for b in resp.content:
                if b.type == "text" and b.text.strip():
                    self.out(b.text)
            if resp.stop_reason == "refusal":
                self.out("[model declined this request; rephrase or check the target is authorized]")
                return
            if resp.stop_reason == "pause_turn":
                continue
            if resp.stop_reason != "tool_use":
                if resp.stop_reason == "max_tokens":
                    self.out("[response cut off at max_tokens]")
                return
            results = []
            for b in resp.content:
                if b.type != "tool_use":
                    continue
                self.out(f"  -> {b.name} {bridge.dumps(redact_args(b.input))}")
                ok, payload = bridge.invoke(b.name, b.input if isinstance(b.input, dict) else {})
                results.append({"type": "tool_result", "tool_use_id": b.id,
                                "content": bridge.dumps(payload), "is_error": not ok})
            self.messages.append({"role": "user", "content": results})       # all results, one message
        self.out("[stopped after too many tool steps; say 'continue' to go on]")


def redact_args(args) -> dict:
    return {k: (redact.scrub(v) if isinstance(v, str) else v) for k, v in (args or {}).items()} \
        if isinstance(args, dict) else {}


def main() -> int:
    try:
        import anthropic
    except ImportError:
        print("The API client needs the Anthropic SDK: .venv python -m pip install anthropic", file=sys.stderr)
        return 2
    client = anthropic.Anthropic()
    s = Session(client)
    print(f"AIRT chat ({MODEL}). Type your request; '/airt <op> ...' runs an op yourself; 'exit' quits.")
    while True:
        try:
            line = input("\nyou> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return 0
        if not line:
            continue
        if line in ("exit", "quit"):
            return 0
        if line.startswith("/airt"):
            print(_human_op(line))
            continue
        try:
            s.send(line)
        except anthropic.AuthenticationError:
            print("Authentication failed: set ANTHROPIC_API_KEY or run `ant auth login`.", file=sys.stderr)
            return 2
        except anthropic.RateLimitError:
            print("[rate limited; wait and try again]")
        except anthropic.APIStatusError as e:
            print(f"[API error {e.status_code}: {redact.scrub(str(e.message))}]")
        except anthropic.APIConnectionError:
            print("[network error reaching the API]")


if __name__ == "__main__":
    raise SystemExit(main())
