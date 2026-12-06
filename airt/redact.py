"""Per-run secret registry. In-memory only, never persisted."""
from __future__ import annotations

import re
from functools import lru_cache
from urllib.parse import quote

REDACTED = "[REDACTED]"
PLAIN_MAX = 16
_VALUE_KEYS = ("pass", "pwd", "secret", "credential", "token", "pin")
_VALUE_NAMES = {"value", "text", "typed"}
_secrets: set[str] = set()
_OUTPUT_SECRETS = (
    re.compile(r"(?im)\b(?:authorization|proxy-authorization|cookie|set-cookie)[\"']?\s*:[ \t]*([^\r\n]+)"),
    re.compile(r"(?i)\bBearer[ \t]+([A-Za-z0-9._~+/=-]+)"),
    re.compile(r"(?i)\b(?:JSESSIONID|PHPSESSID|(?:session[_-]?)?sid|sessionid)=[\"']?([^\s;,&\"']+)"),
    re.compile(r"(?i)\b(?:token|authorization)[\"']?[ \t]*[:=]?[ \t]*[\"']?"
               r"(eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+|[A-Za-z0-9_+/=-]{24,})"),
)


def plain(value: str) -> bool:
    """One short word or number. It also occurs as ordinary text (a field called `password`), so it is treated
    as a secret only where it stands as a value."""
    return len(value) < PLAIN_MAX and (value.isalpha() or value.isdigit())


@lru_cache(maxsize=256)
def _as_value(word: str) -> re.Pattern:
    w = re.escape(word)
    number = rf"|:\s*{w}(?=\s*[,}}\]]|\s*\Z)" if word.isdigit() else ""
    return re.compile(rf"""={w}(?=[&#;\s"'<]|\Z)|:\s*"{w}(?="){number}""")


def _spans(secret: str, text: str) -> list[tuple[int, int]]:
    if plain(secret):
        return [(m.end() - len(secret), m.end()) for m in _as_value(secret).finditer(text)]
    return [m.span() for m in re.finditer(re.escape(secret), text)]


def output(text: str, values=()) -> tuple[str, int]:
    """Withhold textual credentials and exact known secrets, counting overlapping matches once."""
    spans = [m.span(1) for rx in _OUTPUT_SECRETS for m in rx.finditer(text)
             if m.group(1).strip() not in ("[withheld]", REDACTED)]
    for value in set(values) | _secrets.copy():
        if value:
            for spelling in {value, quote(value, safe="")}:
                spans.extend(_spans(spelling, text))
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


def registered(values) -> set[str]:
    """Which of these values are registered now."""
    return {v for v in values if isinstance(v, str) and v in _secrets}


def release(values) -> None:
    """Take values (and their URL-encoded spellings) off the registry again: for a value registered for one request."""
    for v in values:
        if isinstance(v, str) and v:
            _secrets.discard(v)
            _secrets.discard(quote(v, safe=""))


def contains(text, ignore=()) -> bool:
    """Does the text carry a registered secret? A plain word counts only as a value: after `=`, as a JSON value,
    or as a whole line (a header value, a multipart field). `ignore` names values the caller sends on purpose."""
    skip = {s for v in ignore if isinstance(v, str) and v for s in (v, quote(v, safe=""))}
    if not isinstance(text, str):
        return False
    for s in tuple(_secrets):                                                   # a snapshot: workers register too
        if s in skip or s not in text:
            continue
        if not plain(s) or _as_value(s).search(text) or s in (line.strip() for line in text.splitlines()):
            return True
    return False


def _scrub_str(s: str) -> str:
    for secret in sorted(_secrets, key=len, reverse=True):
        if secret not in s:
            continue
        if plain(secret):
            s = _as_value(secret).sub(lambda m, n=len(secret): m.group(0)[:-n] + REDACTED, s)
        else:
            s = s.replace(secret, REDACTED)
    return s


def _plain_value(key, value) -> bool:
    """A dict leaf that is exactly a plain secret, under a key that holds a value and not a name."""
    if not (isinstance(value, str) and value in _secrets and plain(value)):
        return False
    k = str(key).lower()
    return k in _VALUE_NAMES or any(part in k for part in _VALUE_KEYS)


def stream_part(text: str) -> tuple[str, str]:
    """Hold a partial secret until the following chunk can disambiguate it."""
    clean = _scrub_str(text)
    keep = 0
    for secret in _secrets.copy():
        for length in range(min(len(secret) - 1, len(clean)), keep, -1):
            if clean.endswith(secret[:length]):
                keep = length
                if plain(secret):                           # keep what marks it as a value with it
                    while keep < min(length + 4, len(clean)) and clean[-keep - 1] in '=:" ':
                        keep += 1
                break
    return (clean[:-keep], clean[-keep:]) if keep else (clean, "")


def scrub(obj):
    if isinstance(obj, str):
        return _scrub_str(obj)
    if isinstance(obj, dict):
        return {(_scrub_str(k) if isinstance(k, str) else k): REDACTED if _plain_value(k, v) else scrub(v)
                for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [scrub(v) for v in obj]
    return obj
