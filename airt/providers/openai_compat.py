"""Chat Completions wire format and SSE reader. Messages in chat history are provider-neutral."""
import json


def payload(model, system, history, specs, streaming):
    messages = [{"role": "system", "content": system}]
    for item in history:
        message = {"role": item["role"], "content": item["content"]}
        if item["role"] == "tool":
            message["tool_call_id"] = item["id"]
        if item.get("calls"):
            message["tool_calls"] = []
            for call in item["calls"]:
                native = {"id": call["id"], "type": "function", "function": {
                    "name": call["name"], "arguments": call["arguments"]}}
                if "extra_content" in call:
                    native["extra_content"] = call["extra_content"]
                message["tool_calls"].append(native)
            for key in ("reasoning_content", "reasoning_details"):
                if key in item:
                    message[key] = item[key]
        messages.append(message)
    body = {"model": model, "messages": messages}
    if specs:
        body["tools"] = [{"type": "function", "function": {"name": s["name"], "description": s["description"],
                          "parameters": s["input_schema"]}} for s in specs]
    if streaming:
        body.update(stream=True, stream_options={"include_usage": True})
    return body


def decode(events, streaming, emit):
    text, calls, usage, stop = [], {}, {}, ""
    extra = {}
    for event in events:
        if event.get("error"):
            raise ValueError("provider stream error")
        usage = event.get("usage") or (event.get("x_groq") or {}).get("usage") or usage
        for choice in event.get("choices", []):
            part = choice.get("delta" if streaming else "message") or {}
            if part.get("reasoning_content"):
                extra["reasoning_content"] = extra.get("reasoning_content", "") + part["reasoning_content"]
            if part.get("reasoning_details"):
                extra.setdefault("reasoning_details", []).extend(part["reasoning_details"])
            chunk = part.get("content") or ""
            if chunk:
                text.append(chunk)
                emit(chunk)
            for index, c in enumerate(part.get("tool_calls") or []):
                call = calls.setdefault(c.get("index", index), {"id": "", "name": "", "arguments": ""})
                fn = c.get("function") or {}
                if c.get("extra_content"):
                    call["extra_content"] = c["extra_content"]
                call["id"] += c.get("id") or ""
                call["name"] += fn.get("name") or ""
                call["arguments"] += fn.get("arguments") or ""
            stop = choice.get("finish_reason") or stop
    if not stop:
        raise ValueError("incomplete provider response")
    message = {"role": "assistant", "content": "".join(text), "calls": list(calls.values())}
    if calls:
        message.update(extra)
    return message, usage


def sse(response):
    lines = []
    for line in response:
        line = line.decode("utf-8").rstrip("\r\n")
        if line.startswith("data:"):
            lines.append(line[5:].lstrip(" "))
        if not line and lines:
            data = "\n".join(lines)
            if data == "[DONE]":
                return
            yield json.loads(data)
            lines.clear()
