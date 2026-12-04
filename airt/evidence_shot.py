"""capture_evidence_screenshot: render a stored request/response as a Burp-Repeater-like PNG for a report figure.

The page is built by AIRT from HTML-escaped text; the target's response is NEVER rendered as HTML. It is drawn
in a Chromium page with JavaScript disabled and every network request aborted, so nothing can be fetched or
run while the picture is made. Evidence bodies are already scrubbed of registered secrets (cookie values are
withheld); they are scrubbed again here.
"""
from __future__ import annotations

import html
import json

from . import evidence as evidence_store
from . import infra_validate, redact
from .common import OpError, data_root
from .ops import op
from .store import Store

BODY_LIMIT = 2600           # characters of a response body shown without a highlight
WINDOW = 320                # characters of context either side of a highlighted hit
MAX_HITS = 6
ADAPTER = "airt-evidence-shot"


def _esc(text) -> str:
    return html.escape(redact.scrub(str(text)), quote=True)


def _body_html(text: str, rx) -> str:
    """Escaped body text: whole when short, else windows around the hits (marked) or the start."""
    spans = [m.span() for m in rx.finditer(text)][:MAX_HITS] if rx else []
    spans = [(s, e) for s, e in spans if e > s]

    def marked(lo: int, hi: int) -> str:
        out, pos = [], lo
        for s, e in spans:
            if e <= lo or s >= hi:
                continue
            s, e = max(s, lo), min(e, hi)
            out += [_esc(text[pos:s]), "<mark>", _esc(text[s:e]), "</mark>"]
            pos = e
        return "".join(out) + _esc(text[pos:hi])

    if len(text) <= BODY_LIMIT:
        return marked(0, len(text))
    if not spans:
        return marked(0, BODY_LIMIT) + f'<span class="cut">\n... {len(text) - BODY_LIMIT} more characters</span>'
    wins: list[list[int]] = []
    for s, e in spans:
        lo, hi = max(0, s - WINDOW), min(len(text), e + WINDOW)
        if wins and lo <= wins[-1][1]:
            wins[-1][1] = hi
        else:
            wins.append([lo, hi])
    parts = []
    for lo, hi in wins:
        parts.append(('<span class="cut">... </span>' if lo > 0 else "") + marked(lo, hi)
                     + ('<span class="cut"> ...</span>' if hi < len(text) else ""))
    return '\n<span class="cut">[...]</span>\n'.join(parts)


def _headers_html(headers) -> str:
    lines = []
    for h in headers or []:
        k, v = (h if isinstance(h, (list, tuple)) and len(h) == 2 else (str(h), ""))
        lines.append(f'<span class="k">{_esc(k)}</span>: {_esc(v)}')
    return "\n".join(lines)


CANVAS = 880                # CSS pixels: a report page shows the figure at about 75 %, so 13 px text prints near 10 px
SCALE = 2                   # device scale factor: the PNG is 2x the canvas, so the text stays sharp when zoomed


def _request_text(req: dict) -> str:
    """The full request as it went out: request line, Host, the headers AIRT sent, a blank line, the body."""
    from urllib.parse import urlsplit
    url = str(req.get("url") or "")
    try:
        p = urlsplit(url)
    except ValueError:
        p = None
    target = ((p.path or "/") + (f"?{p.query}" if p.query else "")) if p and p.netloc else url
    head = [f'<span class="ln">{_esc(req.get("method") or "GET")} {_esc(target)} HTTP/1.1</span>']
    if p and p.netloc:
        head.append(f'<span class="k">Host</span>: {_esc(p.netloc)}')
    session = req.get("session")
    jar_header = "authorization" if str(session).startswith("token:") else "cookie"
    headers = [(k, "[withheld]" if k.casefold() in ("authorization", "proxy-authorization", "cookie") else v)
               for k, v in (req.get("headers") or {}).items() if not (session and k.casefold() == jar_header)]
    hdrs = _headers_html(sorted(headers))
    if hdrs:
        head.append(hdrs)
    if session:
        if str(session).startswith("token:"):
            head.append(f'<span class="k">Authorization</span>: [token jar {_esc(session)}, withheld]')
        else:
            head.append(f'<span class="k">Cookie</span>: [jar {_esc(session)}, values withheld]')
    body = str(req.get("body") or "")
    return "\n".join(head) + ("\n\n" + _body_html(body, None) if body else "")


def build_page(doc: dict, rx) -> str:
    obs = doc.get("observation") or {}
    if doc.get("adapter") in infra_validate.RECHECKABLE:
        # a recon operation: what was run, and the facts its result establishes (the lines a finding cites)
        target = next((str(obs[k]) for k in ("target", "name", "base", "url", "domain") if obs.get(k)), "")
        tool = doc.get("tool") or {}
        title = f"{doc['adapter']}: {target}"[:220]
        left = f'<span class="ln">{_esc(doc["adapter"])} {_esc(target)}</span>'
        if tool.get("command"):
            command = tool["command"]
            shown = " ".join(str(c) for c in command) if isinstance(command, (list, tuple)) else str(command)
            left += ("\n" + _esc(" ".join(x for x in (str(tool.get("name") or ""), str(tool.get("version") or "")) if x))
                     + "\n" + _esc(shown))
        right = _body_html("\n".join(infra_validate.facts(obs)) or "(the operation recorded no fact line)", rx)
        names = ("Operation", "Facts")
    elif doc.get("adapter") == "run_shell":
        title = "run_shell: " + str(obs.get("command") or "")[:200]
        left = f'<span class="ln">{_esc(obs.get("command") or "")}</span>'
        right = f'<span class="ln">exit code {_esc(obs.get("exit_code"))}</span>\n\n' + _body_html(str(obs.get("output") or ""), rx)
        names = ("Command", "Output")
    else:
        req, resp = obs.get("request") or {}, obs.get("response") or {}
        status = resp.get("status")
        title = f"{req.get('method') or 'GET'} {req.get('url') or ''}  ->  HTTP {status}"
        left = _request_text(req)
        right = (f'<span class="ln">HTTP {_esc(status)}</span>\n' + _headers_html(resp.get("headers")) + "\n\n"
                 + _body_html(str(resp.get("body_full") or resp.get("body_excerpt") or ""), rx))
        names = ("Request", "Response")
    return ("<!doctype html><html><head><meta charset='utf-8'><style>"
            f"html,body{{margin:0;width:{CANVAS}px;background:#fff;color:#1a1a1a;"
            "font:13px/1.5 Consolas,'Courier New',monospace}"
            ".bar{background:#1F4E79;color:#fff;padding:8px 14px;font-weight:bold;overflow-wrap:anywhere}"
            ".pane{padding:8px 14px 10px;border-bottom:2px solid #2E75B6}.pane:last-child{border-bottom:0}"
            ".cap{color:#1F4E79;font-weight:bold;border-bottom:1px solid #2E75B6;margin-bottom:6px}"
            "pre{margin:0;white-space:pre-wrap;overflow-wrap:anywhere;word-break:break-word;font:inherit}"
            ".ln{font-weight:bold}.k{color:#1F4E79}.cut{color:#777}mark{background:#ffe066;outline:1px solid #e0a800}"
            "</style></head><body><div class='bar'>" + _esc(title) + "</div>"
            f"<div class='pane'><div class='cap'>{names[0]}</div><pre>" + left + "</pre></div>"
            f"<div class='pane'><div class='cap'>{names[1]}</div><pre>" + right + "</pre></div></body></html>")


def render_png(page_html: str, width: int = CANVAS) -> tuple[bytes, int]:
    """PNG bytes of the page (at SCALE x) and the number of network requests it tried to make (always aborted)."""
    from playwright.sync_api import sync_playwright
    attempts = []
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        try:
            ctx = browser.new_context(java_script_enabled=False, viewport={"width": width, "height": 120},
                                      device_scale_factor=SCALE, accept_downloads=False, service_workers="block")
            ctx.route("**/*", lambda route, request: (attempts.append(request.url), route.abort())[1])
            page = ctx.new_page()
            page.set_content(page_html, wait_until="load")
            png = page.screenshot(type="png", full_page=True)
        finally:
            browser.close()
    return png, len(attempts)


@op(("evidence_id",), ("highlight", "caption", "finding_id", "run_id"),
    "Make a report figure from a send_request (or validate_finding replay, or run_shell) evidence, or from the "
    "evidence of a recon operation (the operation, the tool command and the fact lines it established): a "
    "Repeater-style PNG with the full request (request line, headers, body) above the response. highlight is a regex; "
    "long bodies are cut to a window around its hits, which are marked. The response is drawn as text, "
    "never rendered, and nothing is fetched. With finding_id the figure is added to that finding's "
    "screenshots (with caption). If supplied, run_id must match the evidence's run. "
    "Returns the PNG's evidence id and path.")
def capture_evidence_screenshot(evidence_id, highlight=None, caption=None, finding_id=None, run_id=None):
    from . import probe, review
    store = Store(data_root())
    try:
        row = store.conn.execute("SELECT * FROM evidence WHERE id=?", (str(evidence_id).strip(),)).fetchone()
        if not row:
            raise OpError(f"unknown evidence id '{evidence_id}'", "evidence_not_found")
        if run_id is not None and run_id != row["run_id"]:
            raise OpError(f"evidence {row['id']} belongs to another run", "evidence_wrong_run")
        run_id = row["run_id"]
        if row["kind"] != "json":
            raise OpError(f"evidence {row['id']} is not a request/response record", "bad_input")
        try:
            raw, state = evidence_store.checked_bytes(store.data_root, row)
            if state != "ok":
                raise OpError(f"evidence {row['id']} is {state}",
                              "evidence_tampered" if state == "mismatch" else "evidence_not_found")
            doc = json.loads(raw.decode("utf-8"))
        except (OSError, ValueError):
            raise OpError(f"evidence {row['id']} could not be read", "bad_input")
        if doc.get("adapter") not in ("send_request", "run_shell", *infra_validate.RECHECKABLE):
            raise OpError("capture_evidence_screenshot draws send_request, validate_finding, run_shell and recon "
                          "operation evidence; use browser_screenshot for pages", "bad_input")
        rx = probe._pattern(highlight)
        f = None
        if finding_id not in (None, ""):
            f = review._finding(store, finding_id)
            if f["run_id"] != run_id:
                raise OpError(f"finding {finding_id} belongs to another run", "finding_wrong_run")
        text = review._text(caption, "caption", 300)
        png, attempts = render_png(build_page(doc, rx))
        rec = evidence_store.store_png(store.data_root, png, adapter=ADAPTER, run_id=run_id, row_id=doc.get("row") or "")
        with store.tx():
            store.insert("evidence", {k: rec[k] for k in ("id", "sha256", "path", "kind", "adapter", "run_id",
                                                          "row_id", "ts_utc")}, replace=True)
            store.emit(run_id, "evidence.screenshot", {"source": row["id"], "evidence": rec["id"],
                                                       "network_attempts": attempts, "finding_id": finding_id or None})
            if f is not None:
                review.attach_screenshot(store, f["id"], rec["id"], text)
        return {"run_id": run_id, "evidence_id": rec["id"], "source_evidence": row["id"],
                "png_path": str(store.data_root / rec["path"]), "caption": text,
                "attached_to": f["id"] if f is not None else None,
                "note": "drawn from stored, scrubbed evidence as text; open the PNG to check it before citing it"}
    finally:
        store.close()


__all__ = ["capture_evidence_screenshot", "build_page", "render_png"]
