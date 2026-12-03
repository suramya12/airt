"""Per-run secret registry. In-memory only, never persisted."""
from __future__ import annotations

import re
from urllib.parse import quote

REDACTED = "[REDACTED]"
_secrets: set[str] = set()
_OUTPUT_SECRETS = (
    re.compile(r"(?im)\b(?:authorization|proxy-authorization|cookie|set-cookie)[\"']?\s*:[ \t]*([^\r\n]+)"),
    re.compile(r"(?i)\bBearer[ \t]+([A-Za-z0-9._~+/=-]+)"),
    re.compile(r"(?i)\b(?:JSESSIONID|PHPSESSID|(?:session[_-]?)?sid|sessionid)=[\"']?([^\s;,&\"']+)"),
    re.compile(r"(?i)\b(?:token|authorization)[\"']?[ \t]*[:=]?[ \t]*[\"']?"
               r"(eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+|[A-Za-z0-9_+/=-]{24,})"),
)


def output(text: str, values=()) -> tuple[str, int]:
    """Withhold textual credentials and exact known secrets, counting overlapping matches once."""
    spans = [m.span(1) for rx in _OUTPUT_SECRETS for m in rx.finditer(text)
             if m.group(1).strip() not in ("[withheld]", REDACTED)]
    for value in set(values) | _secrets.copy():
        if value:
            for spelling in {value, quote(value, safe="")}:
                spans.extend(m.span() for m in re.finditer(re.escape(spelling), text))
    merged = []
    for start, end in sorted(spans):
        if merged and start < merged[-1][1]:
            merged[-1] = (merged[-1][0], max(end, merged[-1][1]))
        else:
            merged.append((start, end))
    pieces, end = [], 0
    for start, stop in merged:
        pieces.extend((text[end:start], "[withheld]"))
        end = stop
    return "".join([*pieces, text[end:]]), len(merged)


def register(*values) -> None:
    for v in values:
        if not isinstance(v, str) or not v:
            continue
        _secrets.add(v)
        q = quote(v, safe="")
        if q != v:
            _secrets.add(q)


def clear() -> None:
    _secrets.clear()


def contains(text) -> bool:
    return isinstance(text, str) and any(s in text for s in tuple(_secrets))    # a snapshot: workers register too


def _scrub_str(s: str) -> str:
    for secret in sorted(_secrets, key=len, reverse=True):
        if secret in s:
            s = s.replace(secret, REDACTED)
    return s


def stream_part(text: str) -> tuple[str, str]:
    """Hold a partial secret until the following chunk can disambiguate it."""
    clean = _scrub_str(text)
    keep = 0
    for secret in _secrets.copy():
        for length in range(min(len(secret) - 1, len(clean)), keep, -1):
            if clean.endswith(secret[:length]):
                keep = length
                break
    return (clean[:-keep], clean[-keep:]) if keep else (clean, "")


def scrub(obj):
    if isinstance(obj, str):
        return _scrub_str(obj)
    if isinstance(obj, dict):
        return {(_scrub_str(k) if isinstance(k, str) else k): scrub(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [scrub(v) for v in obj]
    return obj
