"""Per-run secret registry. In-memory only, never persisted."""
from __future__ import annotations

from urllib.parse import quote

REDACTED = "[REDACTED]"
_secrets: set[str] = set()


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
