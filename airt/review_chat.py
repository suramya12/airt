"""Run-bound conversations over stored evidence. The provider never chooses a run or a file."""
import json
import os
import re
import uuid
from contextlib import closing, contextmanager

from . import bridge, ops, redact, review_skills
from .common import OpError, data_root, load_config, now_iso
from .providers.client import Provider, number
from .store import Store

RUN_ID = re.compile(r"RUN-[A-Za-z0-9-]{1,80}\Z")
CHAT_ID = re.compile(r"[a-f0-9]{32}\Z")


def runs():
    with closing(Store(data_root())) as store:
        return [r[0] for r in store.conn.execute("SELECT run_id FROM runs ORDER BY rowid DESC")]


def evidence_record(run_id, evidence_id):
    if isinstance(evidence_id, str) and re.fullmatch(r"EV-[a-f0-9]{12}", evidence_id):
        with closing(Store(data_root())) as store:
            row = store.conn.execute("SELECT kind,path,sha256 FROM evidence WHERE run_id=? AND id=?",
                                     (run_id, evidence_id)).fetchone()
            if row:
                return dict(row)
    raise OpError("Evidence unavailable in this run.", "not_found")


def tool_specs():
    """Same model-visible op set as the MCP/stdio path (Claude Code, Codex). human_only ops are never listed."""
    return bridge.tool_specs()


def review_op(run_id, name, args):
    """Run one model-callable op for a chat. A chat bound to a run cannot reach another run's data;
    every guardrail (scope, run approval popup, budgets, redaction, audit log) is enforced by the op itself."""
    if name not in ops.model_callable_ops():
        raise OpError("Operation is not available to the model.", "not_model_callable")
    accepts_run = "run_id" in ops.OPS[name].required or "run_id" in ops.OPS[name].optional
    if name == "get_evidence" and run_id:
        evidence_record(run_id, args.get("evidence_id"))
    elif run_id and accepts_run:
        if args.get("run_id", run_id) != run_id:
            raise OpError("Select the run in a new chat.", "wrong_run")
        args = {**args, "run_id": run_id}
    ok, payload = bridge.invoke(name, args)
    if ok and name == "get_evidence":
        payload.pop("path", None)
        payload.pop("screenshot_paths", None)
    return ok, redact.scrub(payload)


def chat_dir():
    path = data_root().resolve() / "chats"
    if path.resolve() != path:
        raise OpError("Invalid chat directory.", "bad_config")
    path.mkdir(mode=0o700, exist_ok=True)
    return path.resolve()


def chat_path(chat_id):
    if not isinstance(chat_id, str) or not CHAT_ID.fullmatch(chat_id):
        raise OpError("Unknown chat.", "not_found")
    path = chat_dir() / (chat_id + ".jsonl")
    if path.resolve() != path or not path.is_file():
        raise OpError("Unknown chat.", "not_found")
    return path


def new_chat(run_id=""):
    if run_id and (not isinstance(run_id, str) or not RUN_ID.fullmatch(run_id) or run_id not in runs()):
        raise OpError("Select an existing run.", "bad_input")
    chat_id = uuid.uuid4().hex
    with (chat_dir() / (chat_id + ".jsonl")).open("x", encoding="utf-8") as f:
        f.write(json.dumps({"type": "session", "id": chat_id, "run_id": run_id, "created": now_iso()}) + "\n")
    return chat_id


def list_chats():
    rows = []
    for path in chat_dir().glob("*.jsonl"):
        if CHAT_ID.fullmatch(path.stem) and path.resolve() == path:
            with path.open(encoding="utf-8") as f:
                rows.append(json.loads(f.readline()))
    return sorted(rows, key=lambda r: r["created"], reverse=True)


def transcript(chat_id):
    with chat_path(chat_id).open(encoding="utf-8") as f:
        return [json.loads(line) for line in f]


def _append(chat_id, record):
    with chat_path(chat_id).open("a", encoding="utf-8") as f:
        f.write(json.dumps(redact.scrub(record), ensure_ascii=False, allow_nan=False) + "\n")


@contextmanager
def _turn_lock(chat_id):
    # A second UI process can resume the same transcript. Serialize usage and history
    # across processes, and let the OS release the lock if a terminal closes mid-turn.
    path = chat_path(chat_id).with_suffix(".lock")
    if path.resolve() != path:
        raise OpError("Invalid session lock.", "bad_input")
    with path.open("a+b") as f:
        f.seek(0)
        try:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise OpError("A reply is already in progress for this chat.", "chat_busy") from None
        yield


def spend_stop(records, config):
    usage = [r["usage"] for r in records if "usage" in r]
    pending = {r["begin"] for r in records if "begin" in r} - {r["end"] for r in records if "end" in r}
    if pending:
        usage.append({})
    for field, setting, unit in (("total_tokens", "max_tokens_per_session", "tokens"),
                                 ("cost", "max_usd", "USD")):
        if config.get(setting) is None:
            continue
        cap = number(config[setting])
        if cap is None:
            raise OpError(f"Invalid chat.{setting} in config.yaml.", "bad_config")
        amounts = [number(u.get(field)) for u in usage]
        if None in amounts:
            return f"Stopped. Provider did not report {unit} needed for chat.{setting}."
        if sum(amounts) >= cap:
            return f"Stopped at the session limit of {cap:g} {unit}."
    return ""


def _tool_result(call, run_id):
    try:
        args = json.loads(call["arguments"])
        if not isinstance(args, dict):
            raise ValueError
    except (TypeError, ValueError):
        args, ok, result = {}, False, {"error": "Tool arguments must be a JSON object.", "code": "bad_arguments"}
    else:
        try:
            ok, result = review_op(run_id, call["name"], redact.scrub(args))
        except OpError as exc:
            ok, result = False, {"error": str(exc), "code": exc.code}
    message = {"role": "tool", "id": call["id"], "content": bridge.dumps(result), "error": not ok}
    card = {"type": "tool", "name": call["name"], "args": args, "result": result}
    if run_id and call["name"] == "authorize_active":
        card["manual"] = f".\\airt.ps1 authorize_active --run-id {run_id}"
    return message, card


def send(chat_id, text, emit, streaming=True):
    with _turn_lock(chat_id):
        _turn(chat_id, text, emit, streaming)


def _turn(chat_id, text, emit, streaming):
    config = load_config().get("chat") or {}
    if not config.get("model"):
        raise OpError("Choose a provider and model in Settings.", "setup_required")
    provider = Provider(config)
    records = transcript(chat_id)
    run_id = records[0]["run_id"]
    from .chat import gate, system_prompt
    system = (system_prompt().replace("`/airt authorize_active --run-id <RUN>`",
                                      "`.\\airt.ps1 authorize_active --run-id <RUN>` in their own terminal")
              + f"\n\nThis is the AIRT built-in chat. The selected run is {run_id or 'none'}. "
              "Skills are not files you can open: call read_skill with a name below before following it.\n"
              + review_skills.catalog())
    manual = f".\\airt.ps1 authorize_active --run-id {run_id}" if run_id else ""
    if manual:
        system += f"\nThe command the analyst runs themselves to approve this run is {manual}."
    specs = tool_specs()
    history = [m for r in records for m in r.get("messages", [])]
    connected = True

    def publish(event):
        nonlocal connected
        if connected and emit(event) is False:
            connected = False

    def record(entry):
        clean = redact.scrub(entry)
        _append(chat_id, clean)
        records.append(clean)
        for event in clean.get("events", []):
            publish(event)
        history.extend(clean.get("messages", []))

    if not isinstance(text, str) or not text.strip() or len(text) > 32000:
        raise OpError("Enter a message of 1 to 32000 characters.", "bad_input")
    record({"messages": [{"role": "user", "content": text}], "events": [{"type": "user", "text": text}]})
    continues, steps = 0, 0
    max_steps = int(config.get("max_steps_per_turn", 40))
    while True:
        steps += 1
        if steps > max_steps:
            record({"events": [{"type": "system", "text": f"Paused after {max_steps} tool steps. Say continue."}]})
            return
        if not connected:
            return
        stop = spend_stop(records, config)
        if stop:
            record({"events": [{"type": "system", "text": stop}]})
            return
        pending = ""

        def on_text(chunk):
            nonlocal pending
            safe, pending = redact.stream_part(pending + chunk)
            if safe:
                publish({"type": "delta", "text": safe})

        turn_id = uuid.uuid4().hex
        record({"begin": turn_id})
        try:
            message, usage = provider.reply(system, history, specs, on_text if streaming else None)
        except OpError as exc:
            # A broken response can still have incurred usage. A configured cap must fail closed.
            known = {"total_tokens": 0, "cost": 0} if exc.code == "missing_key" else {}
            _append(chat_id, {"end": turn_id, "usage": known, "events": [
                {"type": "system", "text": "Provider request failed."}]})
            raise
        if pending:
            publish({"type": "delta", "text": redact.scrub(pending)})
        messages, events = [message], []
        if message["content"]:
            events.append({"type": "assistant", "text": message["content"]})
            if manual and manual in message["content"]:
                events.append({"type": "manual", "manual": manual})
        for call in message["calls"]:
            result, card = _tool_result(call, run_id)
            messages.append(result)
            events.append(card)
        record({"end": turn_id, "messages": messages, "events": events, "usage": {
            "total_tokens": number(usage.get("total_tokens")), "cost": number(usage.get("cost"))}})
        if message["calls"]:
            continue
        # The model ended its turn. The coverage gate (same as Claude Code's Stop hook and `airt chat`)
        # sends it back while the active autonomous run is incomplete, within the gate's release valves.
        d = gate()
        if not d or not d.get("block"):
            return
        if continues >= d["max_auto_continue"]:
            record({"events": [{"type": "system", "text": f"Coverage gate: auto-continue limit reached "
                                f"({continues}); coverage is still incomplete. Say continue to go on."}]})
            return
        continues, steps = continues + 1, 0
        record({"messages": [{"role": "user", "content": d["reason"]}],
                "events": [{"type": "system", "text": "Coverage gate: " + d["reason"]}]})


def terminal(config):
    print(f"AIRT built-in chat ({config['model']}). '/airt <op> ...' runs an op yourself "
          "(e.g. /airt authorize_active --run-id <RUN>); 'exit' quits.")
    try:
        run_id = input("Run ID (Enter for general chat): ").strip()
    except (EOFError, KeyboardInterrupt):
        return 0
    chat_id = new_chat(run_id)

    def output(event):
        if event["type"] in {"assistant", "system"}:
            print(event["text"])
        elif event["type"] == "tool":
            print(f"[{event['name']}] {bridge.dumps(event['result'])[:600]}")

    while True:
        try:
            text = input("\nyou> ").strip()
            if text in {"exit", "quit"}:
                return 0
            if text.startswith("/airt"):           # the analyst's own command, never the model's
                from .chat import _human_op
                print(_human_op(text))
            elif text:
                send(chat_id, text, output, streaming=False)
        except (EOFError, KeyboardInterrupt):
            return 0
        except OpError as exc:
            print(redact.scrub(str(exc)))
