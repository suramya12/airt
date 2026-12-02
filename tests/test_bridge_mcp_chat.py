"""Model-facing surfaces: tool specs hide human-only ops; the MCP server speaks JSON-RPC over stdio;
the API chat loop runs tools and returns results. No network, no API spend (fake client)."""
import json
import os
import subprocess
import sys
from types import SimpleNamespace

from airt import bridge, chat, ops

from .conftest import KIT


def test_specs_hide_human_only_and_tag_active():
    names = {s["name"] for s in bridge.tool_specs()}
    assert not names & {"decide", "authorize_active", "trust_status"}
    assert {"create_manifest", "start_engagement", "zap_active_scan"} <= names
    zap = next(s for s in bridge.tool_specs() if s["name"] == "zap_active_scan")
    assert "ACTIVE" in zap["description"] and zap["input_schema"]["required"] == ["run_id"]
    ok, payload = bridge.invoke("authorize_active", {"run_id": "x"})
    assert not ok and payload["code"] == "not_model_callable"


def _mcp(ws, messages):
    env = dict(os.environ, PYTHONPATH=str(KIT), AIRT_KIT_ROOT=str(KIT))
    p = subprocess.run([sys.executable, "-m", "airt", "mcp"], input="\n".join(json.dumps(m) for m in messages) + "\n",
                       capture_output=True, text=True, encoding="utf-8", env=env, cwd=str(KIT), timeout=60)
    return [json.loads(line) for line in p.stdout.splitlines() if line.strip()]


def test_mcp_stdio_roundtrip(workspace):
    ws = workspace()
    out = _mcp(ws, [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize",
         "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "list_scopes", "arguments": {}}},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "decide", "arguments": {}}},
        {"jsonrpc": "2.0", "id": 5, "method": "nope"},
    ])
    by_id = {m["id"]: m for m in out}
    assert set(by_id) == {1, 2, 3, 4, 5}                      # notification got no reply
    assert by_id[1]["result"]["protocolVersion"] == "2025-06-18"
    tools = {t["name"] for t in by_id[2]["result"]["tools"]}
    assert "list_scopes" in tools and "decide" not in tools
    scopes = json.loads(by_id[3]["result"]["content"][0]["text"])
    assert by_id[3]["result"]["isError"] is False and "demo-local" in {s["scope_id"] for s in scopes["scopes"]}
    assert by_id[4]["result"]["isError"] is True
    assert by_id[5]["error"]["code"] == -32601


class FakeClient:
    def __init__(self, script):
        self.script, self.calls = list(script), []
        self.beta = SimpleNamespace(messages=SimpleNamespace(create=self._create))

    def _create(self, **kw):
        self.calls.append(kw)
        return self.script.pop(0)


def _resp(stop, *blocks):
    return SimpleNamespace(stop_reason=stop, content=list(blocks))


def test_chat_loop_runs_tools(workspace):
    workspace()
    fake = FakeClient([
        _resp("tool_use", SimpleNamespace(type="text", text="Checking scopes."),
              SimpleNamespace(type="tool_use", id="t1", name="list_scopes", input={}),
              SimpleNamespace(type="tool_use", id="t2", name="zap_active_scan", input={"run_id": "RUN-nope"})),
        _resp("end_turn", SimpleNamespace(type="text", text="You have the demo-local scope.")),
    ])
    lines = []
    s = chat.Session(fake, out=lines.append)
    s.send("what scopes do I have?")
    assert lines[0] == "Checking scopes." and lines[-1] == "You have the demo-local scope."
    results = s.messages[2]["content"]
    assert s.messages[2]["role"] == "user" and len(results) == 2           # both results in one message
    assert results[0]["is_error"] is False and "demo-local" in results[0]["content"]
    assert results[1]["is_error"] is True                                   # active op blocked / bad run
    kw = fake.calls[0]
    assert kw["model"] == chat.MODEL and kw["thinking"] == {"type": "adaptive"}
    assert kw["fallbacks"] == "default" and chat.FALLBACK_BETA in kw["betas"]
    assert "authorize_active" not in {t["name"] for t in kw["tools"]}


def test_chat_human_op_runs_with_analyst_authority(workspace):
    workspace()
    out = json.loads(chat._human_op("/airt list_scopes"))
    assert out["count"] >= 1
    assert "unknown_op" in chat._human_op("/airt nosuchop")
    assert ops.OPS["authorize_active"].human_only


def test_claude_code_wiring_in_sync():
    src = sorted((KIT / ".agents" / "skills").glob("*/SKILL.md"))
    assert src
    for sk in src:
        mirror = KIT / ".claude" / "skills" / sk.parent.name / "SKILL.md"
        assert mirror.read_bytes() == sk.read_bytes(), f"run `airt integrate` to resync {sk.parent.name}"
    assert "@AGENTS.md" in (KIT / "CLAUDE.md").read_text(encoding="utf-8")
    spec = __import__("airt.integrate", fromlist=["server_spec"]).server_spec(KIT)
    assert spec["args"] == ["-m", "airt", "mcp"] and spec["env"]["AIRT_KIT_ROOT"] == str(KIT)
