"""Translate the shared conversation format to and from Anthropic Messages."""
import json


def payload(model, system, history, specs, streaming):
    messages = []
    for item in history:
        role = item["role"]
        blocks = []
        if role == "tool":
            role = "user"
            blocks.append({"type": "tool_result", "tool_use_id": item["id"], "content": item["content"],
                           "is_error": item.get("error", False)})
        elif item["content"]:
            blocks.append({"type": "text", "text": item["content"]})
        for call in item.get("calls", []):
            try:
                args = json.loads(call["arguments"])
            except ValueError:
                args = {}
            blocks.append({"type": "tool_use", "id": call["id"], "name": call["name"],
                           "input": args if isinstance(args, dict) else {}})
        if messages and messages[-1]["role"] == role:
            messages[-1]["content"].extend(blocks)
        else:
            messages.append({"role": role, "content": blocks})
    body = {"model": model, "max_tokens": 4096, "system": system, "messages": messages, "stream": streaming}
    if specs:
        body["tools"] = specs
    return body


def decode(events, streaming, emit):
    text, calls, usage, complete = [], {}, {}, False
    for e in events:
        kind = e.get("type")
        if kind == "error":
            raise ValueError("provider stream error")
        if not streaming:
            if kind != "message":
                raise ValueError("expected a message")
            for block in e["content"]:
                if block["type"] == "text":
                    emit(block["text"])
                    text.append(block["text"])
                elif block["type"] == "tool_use":
                    calls[block["id"]] = {"id": block["id"], "name": block["name"],
                                          "arguments": json.dumps(block["input"])}
            usage, complete = e["usage"], True
        elif kind == "message_start":
            usage.update(e["message"].get("usage") or {})
        elif kind == "content_block_start" and e["content_block"]["type"] == "tool_use":
            block = e["content_block"]
            calls[e["index"]] = {"id": block["id"], "name": block["name"], "arguments": ""}
        elif kind == "content_block_delta":
            delta = e["delta"]
            if delta["type"] == "text_delta":
                text.append(delta["text"])
                emit(delta["text"])
            elif delta["type"] == "input_json_delta":
                calls[e["index"]]["arguments"] += delta["partial_json"]
        elif kind == "message_delta":
            usage.update(e.get("usage") or {})
        elif kind == "message_stop":
            complete = True
    if not complete:
        raise ValueError("incomplete provider response")
    for c in calls.values():
        c["arguments"] = c["arguments"] or "{}"
    if "input_tokens" in usage and "output_tokens" in usage:
        usage["total_tokens"] = sum(usage.get(k, 0) or 0 for k in (
            "input_tokens", "output_tokens", "cache_read_input_tokens", "cache_creation_input_tokens"))
    return {"role": "assistant", "content": "".join(text), "calls": list(calls.values())}, usage
