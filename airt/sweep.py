"""sweep_param: AIRT's own first pass over one coverage cell (a surface, a parameter, a class). It sends a few plain
probes (catalog/sweep.yaml) and entries of the payload library through send_request, runs the deterministic detectors
and confirms what they see. No model writes anything. A candidate is a strong detector signal that reproduced on a
repeat and is absent from a fresh control; a weaker or unreproduced signal is a lead. It proposes no finding and
closes no cell."""
from __future__ import annotations

import json
import re
import secrets
from contextlib import closing
from functools import lru_cache
from pathlib import Path
from typing import Any, NoReturn
from urllib.parse import parse_qsl, quote, unquote, urlencode, urlsplit

import yaml

from . import bridge, coverage, graphql_args, payloads, pilot, pilot_detect
from .common import OpError, data_root
from .ops import op
from .store import Store

RULES_FILE = Path(__file__).resolve().parent / "catalog" / "sweep.yaml"
MAX_REQUESTS = 40
MAX_PER_FAMILY = 5
MAX_TEMPLATES = 3
RUN_LEVEL = set(pilot.STOP_CODES) | {"not_authorized"}      # a refusal that ends the run's work, not one request's
SKIPPED_CONTEXTS = ("waf", "bypass")                         # AIRT ships no evasion: such entries are never swept
ECHO_SIGNALS = ("sql_error", "nosql_error", "traversal")     # a signature the payload itself carries proves nothing
MODES = ("append", "replace")


def _bad(msg: str) -> NoReturn:
    raise OpError(f"sweep.yaml: {msg}", "bad_catalog")


@lru_cache(maxsize=1)
def _doc() -> dict:
    try:
        doc = yaml.safe_load(RULES_FILE.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as err:
        raise OpError(f"sweep.yaml cannot be read: {err}", "bad_catalog") from None
    classes = (doc or {}).get("classes")
    if not isinstance(classes, dict) or not all(isinstance(r, dict) and r.get("mode") in MODES
                                                for r in classes.values()):
        _bad("classes must map each class to a rule with mode append or replace")
    if not isinstance(doc.get("split"), str) or not doc["split"]:
        _bad("split must be a non-empty text")
    for name, rule in classes.items():
        pairs = rule.get("pairs") or []
        if not isinstance(pairs, list) or not all(isinstance(p, dict) and isinstance(p.get("holds"), str)
                                                  and isinstance(p.get("fails"), str) for p in pairs):
            _bad(f"{name}: pairs must be a list of holds/fails texts")
        host = rule.get("callback_host")
        if host is not None and not (isinstance(host, str) and host.endswith(".invalid")):
            _bad(f"{name}: callback_host must end in .invalid, a name that never resolves")
        templates = rule.get("templates") or {}
        if not isinstance(templates, dict) or not all(
                isinstance(v, list) and 0 < len(v) <= MAX_TEMPLATES and all(isinstance(t, str) and t for t in v)
                for v in templates.values()):
            _bad(f"{name}: templates must map a family to 1 to {MAX_TEMPLATES} texts")
    return doc


def _rules() -> dict:
    return _doc()["classes"]


STORED_XSS = "xss_stored"
STORED_NEXT = ("add a test record through the application's own write operation (AGENTS.md, rule \"Test records\": a "
               "post, a comment, a profile field, an upload, with AIRT and the run id in a text field), find the page "
               "that shows it, and call browser_xss_watch on that page; read the playbook airt-pb-xss")


def sweepable_classes() -> list[str]:
    """Classes with library entries, a placement rule and a detector in pilot_detect.detect."""
    have = set(payloads.classes_with_payloads())
    return sorted(c for c in _rules() if c in have)


def _int(name: str, value, low: int, high: int) -> int:
    try:
        if isinstance(value, bool):
            raise ValueError
        n = int(value)
    except (TypeError, ValueError):
        raise OpError(f"{name} must be an integer", "bad_input") from None
    if not low <= n <= high:
        raise OpError(f"{name} must be {low} to {high}", "bad_input")
    return n


def _entries(vuln_class: str, family: str, limit: int, callback: str = "") -> list[dict]:
    """The first `limit` library entries of a family in catalog order, without evasion entries. An entry that names
    a callback host is swept only with `callback` (the class's never-resolving name) in that host's place."""
    out = []
    for e in payloads.catalog()["by_class"].get(vuln_class, []):
        if e["family"] != family or any(w in e["context"].lower() for w in SKIPPED_CONTEXTS):
            continue
        if payloads.CALLBACK_PLACEHOLDER in e["value"]:
            if not callback:
                continue
            e = {**e, "value": e["value"].replace(payloads.CALLBACK_PLACEHOLDER, callback)}
        out.append(e)
        if len(out) == limit:
            break
    return out


# ------------------------------------------------------------------ building the probes
PATH_ID = "{id}"            # the name of the id segment of a path (GET /item/{id})
PATH_KEY = "_path_at"       # private key of a request dict: the index of the tested path segment; never sent


def _path_index(path_template: str) -> int | None:
    """Index (in path.split('/')) of the LAST segment of a path template that is {id}, else None."""
    at = [i for i, seg in enumerate(str(path_template or "").split("/")) if seg == PATH_ID]
    return at[-1] if at else None


def _is_json(req: dict) -> bool:
    return any(str(k).lower() == "content-type" and "json" in str(v).lower() for k, v in (req.get("headers") or {}).items())


def _where(req: dict, param: str):
    """(location, current value) of the parameter in a request, or None. A parameter is a query or form field, a JSON
    field (user.email for a nested one), the path id {id}, or a GraphQL argument (see graphql_args)."""
    if param == PATH_ID:
        segs = urlsplit(req["url"]).path.split("/")
        at = req.get(PATH_KEY)
        return ("path", unquote(segs[at])) if isinstance(at, int) and 0 <= at < len(segs) and segs[at] else None
    for k, v in parse_qsl(urlsplit(req["url"]).query, keep_blank_values=True):
        if k == param:
            return "query", v
    body = req.get("body") or ""
    if _is_json(req):
        try:
            data = json.loads(body)
        except ValueError:
            data = None
        if graphql_args.parse(data) is not None:
            text = graphql_args.current(data, param)
            return None if text is None else ("graphql", text)
        path = coverage.json_path(data, param)
        if path:
            for key in path:
                data = data[key]
            return "json", str(data)
    else:
        for k, v in parse_qsl(body, keep_blank_values=True):
            if k == param:
                return "form", v
    return None


def _put(req: dict, param: str, value: str) -> dict:
    """The request with `value` in the tested parameter, wherever the baseline carries it."""
    where = _where(req, param)
    if where is None:
        raise OpError(f"the baseline request has no parameter {param}", "not_found")
    if where[0] == "path":
        parts = urlsplit(req["url"])
        segs = parts.path.split("/")
        segs[req[PATH_KEY]] = quote(value, safe="")              # one segment, so the path keeps its shape
        return {**req, "url": parts._replace(path="/".join(segs)).geturl()}
    if where[0] == "query":
        parts = urlsplit(req["url"])
        pairs = [(k, value if k == param else v) for k, v in parse_qsl(parts.query, keep_blank_values=True)]
        return {**req, "url": parts._replace(query=urlencode(pairs)).geturl()}
    if where[0] == "graphql":
        return {**req, "body": graphql_args.replace(req["body"], param, value)}
    if where[0] == "json":
        data = json.loads(req["body"])
        coverage.json_set(data, param, value)
        return {**req, "body": json.dumps(data)}
    pairs = [(k, value if k == param else v) for k, v in parse_qsl(req["body"], keep_blank_values=True)]
    return {**req, "body": urlencode(pairs)}


def _value(rule: dict, current: str, marker: str, text: str, template: bool = False) -> str:
    """The parameter's new value. A template already holds the marker where it needs it."""
    if rule["mode"] == "append":
        return current + text
    return (marker if rule.get("marker") and not template else "") + text


def _with_current(template: str, current: str) -> str | None:
    """A template with {CURRENT} (the parameter's own value, such as the allowed target of a redirect) and
    {CURRENT_HOST} (that value's host) filled in; None when it needs them and the value is not an absolute URL."""
    if "{CURRENT" not in template:
        return template
    cur = unquote(str(current or "")).strip()
    host = urlsplit(cur).hostname if re.match(r"(?i)^https?://", cur) else None
    if not host:
        return None
    return template.replace("{CURRENT_HOST}", host).replace("{CURRENT}", cur)


def _origin(url) -> str:
    """scheme://host[:port]/ of a request URL: the destination every redirect allowlist lets through."""
    sp = urlsplit(str(url or ""))
    return f"{sp.scheme}://{sp.netloc}/" if sp.scheme and sp.netloc else ""


def _fill(template: str, marker: str) -> str:
    split = marker[:4] + _doc()["split"] + marker[4:]
    return template.replace("{MARKER}", marker).replace("{SPLIT}", split)


SECRET_FIELD = re.compile(r"(?i)^(pass(word|wd|code|phrase)?|pwd|otp|pin)$")


def _sign_in(surface: dict) -> bool:
    """A surface that takes a password or a one-time code: refusing a made-up one is how it answers everybody."""
    names = [str(p.get("name") if isinstance(p, dict) else p) for p in json.loads(surface.get("params") or "[]")]
    return any(SECRET_FIELD.match(re.sub(r"[^A-Za-z]", "", n)) for n in names)


CREDENTIAL_NAME = re.compile(r"pass(?!port)|pwd")
CHANGE_WORD = re.compile(r"new|conf|repeat|again|verify|retype")


def _credential_change(surface: dict) -> bool:
    """A form that sets a password: two password fields, or one named as the new or the repeated one."""
    names = [re.sub(r"[^a-z]", "", str(p.get("name") if isinstance(p, dict) else p).lower())
             for p in json.loads(surface.get("params") or "[]")]
    secret = [n for n in names if CREDENTIAL_NAME.search(n)]
    return len(secret) >= 2 or any(CHANGE_WORD.search(n) for n in secret)


def _needs_session(summary: dict, surface: dict | None = None) -> bool:
    loc = next((v for k, v in (summary["headers"] or []) if str(k).lower() == "location"), "")
    refused = summary["status"] in (401, 403) or (300 <= summary["status"] < 400 and "login" in str(loc).lower())
    return refused and not (surface is not None and _sign_in(surface))


# ------------------------------------------------------------------ the sweep
class _Cut(Exception):
    """Ends the entry in progress; `evidence` is what it had sent by then."""
    evidence: list[str] = []


class _Stop(_Cut):
    """The sweep ends here: a run-level refusal or the request cap."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


class _Refused(Exception):
    """One request was refused for a reason that concerns that request only."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


class _Blocked(_Cut):
    """A firewall answered one of the family's requests."""


class _Halt(Exception):
    """A stop in the middle of a family: the family so far, kept for the result."""

    def __init__(self, row: dict, lead: dict | None, code: str, evidence: list[str]):
        super().__init__(code)
        self.row, self.lead, self.code, self.evidence = row, lead, code, evidence


class Sweeper:
    def __init__(self, run_id: str, test_class: str, param: str, session: str | None, origins: list[str],
                 cap: int = MAX_REQUESTS):
        self.run_id, self.cls, self.param, self.session, self.origins = run_id, test_class, param, session, origins
        self.sent, self.cap = 0, cap

    def send(self, req: dict, purpose: str, family: str | None = None, match: str = "", blocks: bool = True) -> dict:
        if self.sent >= self.cap:
            raise _Stop("request_cap")
        args = {"run_id": self.run_id, "method": req["method"], "url": req["url"], "purpose": purpose[:200],
                "test_class": self.cls, "test_param": self.param}
        for key, value in (("headers", req.get("headers")), ("body", req.get("body")), ("test_family", family),
                           ("match", match), ("session", self.session)):
            if value:
                args[key] = value
        ok, out = bridge.invoke("send_request", args)
        if not ok:
            code = str(out.get("code") or "error")
            if self.sent == 0:
                raise OpError(str(out.get("error") or code), code)
            if code in RUN_LEVEL:
                raise _Stop(code)
            raise _Refused(code)
        self.sent += 1
        if out.get("waf_block") and blocks:
            raise _Blocked()
        return out

    def check(self, family: str, baseline: dict, probe: dict, ctx: dict) -> dict:
        signal = pilot_detect.detect(self.cls, family, baseline, probe, ctx)
        expect = signal.get("expect") or {}
        if signal["strength"] == "strong" and signal["signal"] in ECHO_SIGNALS and expect.get("regex") and \
                re.search(expect["regex"], ctx.get("payload", ""), re.I):
            return pilot_detect.result(signal["signal"], pilot_detect.WEAK, "the payload itself carries this text")
        if signal["strength"] == "strong" and signal["signal"] == "reflection":
            ctype = (pilot_detect._headers(probe).get("content-type") or [""])[0]
            if ctype and not re.search("html|xml", ctype, re.I):           # echoed into JSON or plain text: no markup
                return pilot_detect.result("reflection", pilot_detect.WEAK,
                                           f"reflected verbatim in a response that is not HTML ({ctype})")
        return signal

    def entry(self, family: str, base: dict, bsum: dict, reqs: list[dict], label: str, marker: str) -> dict:
        """One library entry (or one true/false pair): probe, repeat, control. {kind, reason, signal, evidence}."""
        evidence: list[str] = []
        try:
            return self._entry(family, base, bsum, reqs, label, marker, evidence)
        except _Cut as cut:
            cut.evidence = evidence
            raise

    def _entry(self, family: str, base: dict, bsum: dict, reqs: list[dict], label: str, marker: str,
               evidence: list[str]) -> dict:
        purpose, match = f"sweep {self.cls}/{family}: {label}", re.escape(marker)

        def round_() -> list[dict]:
            outs = []
            for req in reqs:
                outs.append(self.send(req, purpose, family, match))
                evidence.append(outs[-1]["evidence_id"])
            return outs

        def look(outs: list[dict]) -> dict:
            return pilot._summary(outs[0], pilot._hits_text(outs[0]))

        def context(outs: list[dict]) -> dict:
            put = _where(reqs[0], self.param)
            ctx: dict[str, Any] = {"marker": marker, "payload": put[1] if put and put[1] else
                                   pilot._payload_of(reqs[0], self.param),
                                   "origins": self.origins, "header_name": "X-Airt-Probe", "header_value": marker}
            if len(outs) > 1:
                ctx["probe_false"] = pilot._summary(outs[1], pilot._hits_text(outs[1]))
            return ctx

        outs = round_()
        ctx = context(outs)
        signal = self.check(family, bsum, look(outs), ctx)
        reproduced = False
        if signal["strength"] == "weak" and (signal["signal"] == "timing" or signal["detail"].startswith("timing:")):
            again = self.send(reqs[0], purpose + " (timing repeat)", family, match)        # one repeat, as pilot mode
            evidence.append(again["evidence_id"])
            ctx["repeat"] = pilot._summary(again)
            signal = self.check(family, bsum, look(outs), ctx)
            reproduced = signal["strength"] == "strong"
        if signal["strength"] == "weak":
            return {"kind": "lead", "reason": signal["detail"], "signal": signal, "evidence": evidence}
        if signal["strength"] != "strong":
            return {"kind": "none", "reason": "", "signal": signal, "evidence": evidence}
        if not reproduced:                                       # (a) the same probe again
            second = round_()
            reproduced = self.check(family, bsum, look(second), context(second))["strength"] == "strong"
        if not reproduced:
            return {"kind": "lead", "reason": "did not reproduce", "signal": signal, "evidence": evidence}
        out = self.send(base, f"sweep {self.cls}/{family}: control")             # (b) the baseline again
        evidence.append(out["evidence_id"])
        csum = pilot._summary(out, pilot._hits_text(out))
        cctx = {**ctx, "probe_false": csum}
        cctx.pop("repeat", None)
        quiet = self.check(family, bsum, csum, cctx)["strength"] != "strong" and csum["status"] == bsum["status"]
        if not quiet:
            return {"kind": "lead", "reason": "control changed", "signal": signal, "evidence": evidence}
        return {"kind": "candidate", "reason": signal["detail"], "signal": signal, "evidence": evidence}

    def family(self, family: str, base: dict, bsum: dict, bid: str, rule: dict, count: int) -> dict:
        marker = "airt" + secrets.token_hex(4)
        row: dict[str, Any] = {"family": family, "verdict": "no_signal", "reason": "", "tried": [], "signal": None,
                               "evidence_ids": [bid], "expect": {}}
        where = _where(base, self.param)
        current = where[1] if where else ""
        jobs: list[tuple[str, list[dict]]] = []
        if pilot_detect.wants_pair(self.cls, family):
            if not rule.get("pairs"):
                return {**row, "verdict": "not_swept", "reason": "needs a hand-written pair"}
            for n, both in enumerate(rule["pairs"], 1):
                jobs.append((f"pair-{n}", [_put(base, self.param, current + both["holds"]),
                                           _put(base, self.param, current + both["fails"])]))
        else:
            for n, text in enumerate((rule.get("templates") or {}).get(family, []), 1):
                text = _with_current(text, current) or _with_current(text, _origin(base.get("url")))
                if text is None:
                    continue
                value = _value(rule, current, marker, _fill(text, marker), True)
                jobs.append((f"tpl-{n}", [_put(base, self.param, value)]))
            for e in _entries(self.cls, family, count, _fill(rule.get("callback_host") or "", marker)):
                jobs.append((e["id"], [_put(base, self.param, _value(rule, current, marker, e["value"]))]))
            if not jobs:
                return {**row, "verdict": "not_swept", "reason": "no library entry of this family may be swept"}
        lead, seen = None, []
        try:
            for label, reqs in jobs:
                row["tried"].append(label)
                try:
                    res = self.entry(family, base, bsum, reqs, label, marker)
                except _Stop as stop:
                    raise _Halt(row, lead, stop.code, stop.evidence) from None
                seen.append(res)
                if res["kind"] == "candidate":
                    return {**row, "verdict": "candidate", "reason": res["reason"], "signal": res["signal"],
                            "evidence_ids": [bid, *res["evidence"]], "expect": res["signal"].get("expect") or {}}
                if res["kind"] == "lead" and lead is None:
                    lead = res
        except _Blocked as blocked:
            return {**row, "verdict": "blocked", "reason": "a firewall answered; the family stops here",
                    "evidence_ids": [bid, *[i for r in seen for i in r["evidence"]], *blocked.evidence]}
        except _Refused as refused:
            return {**row, "verdict": "not_swept", "reason": f"send_request refused: {refused.code}"}
        if lead:
            return {**row, "verdict": "lead", "reason": lead["reason"], "signal": lead["signal"],
                    "evidence_ids": [bid, *lead["evidence"]], "expect": lead["signal"].get("expect") or {}}
        return {**row, "signal": seen[-1]["signal"] if seen else None,
                "evidence_ids": [bid, *[i for r in seen for i in r["evidence"]]]}


def _partial(halt: _Halt) -> dict:
    """The family that was cut short: its best lead if it had one, else what was sent."""
    row = {**halt.row, "verdict": "not_swept", "reason": f"stopped: {halt.code}",
           "evidence_ids": [halt.row["evidence_ids"][0], *halt.evidence]}
    if halt.lead:
        row.update(verdict="lead", reason=halt.lead["reason"], signal=halt.lead["signal"],
                   evidence_ids=[halt.row["evidence_ids"][0], *halt.lead["evidence"], *halt.evidence])
    return row




NEXT = ("propose_finding with the evidence ids of a candidate, then validate_finding; a lead needs a hand-written "
        "follow-up with send_request; a family with no_signal counts toward the cell's depth floor but does not close "
        "the cell (record_coverage does).")


def _families(cls: str, families) -> list[str]:
    """The families to sweep: those asked for (each checked against the class), else every family with library
    entries or templates."""
    if families in (None, "", []):
        have = {e["family"] for e in payloads.catalog()["by_class"].get(cls, [])} | set(
            _rules()[cls].get("templates") or {})
        return [f["id"] for f in coverage.class_families(cls) if f["id"] in have]
    wanted = [f.strip() for f in (families.split(",") if isinstance(families, str) else families) if str(f).strip()]
    for f in wanted:
        coverage.check_family(cls, f)
    return list(dict.fromkeys(wanted))


def _surface(run_id: str, surface_id) -> tuple[dict, list[str]]:
    with closing(Store(data_root())) as store:
        run, scope = coverage._run_scope(store, run_id)
        row = store.conn.execute("SELECT * FROM surface WHERE run_id=? AND id=?", (run_id, str(surface_id))).fetchone()
        origins = list(scope.origins)
    if row is None:
        raise OpError(f"no surface {surface_id} in run {run_id}", "not_found")
    return dict(row), origins


def _baseline(run_id: str, surface: dict, origins: list[str], name: str) -> dict:
    """The request a sweep of one parameter starts from: the newest good request of the run that went to the surface
    and carries the parameter, else the benign request built from the surface's parameters."""
    with closing(Store(data_root())) as store:
        base = pilot.observed_request(store, run_id, surface, name) or pilot.baseline_request(surface, name, origins[0])
    at = _path_index(surface.get("path_template") or "")
    return {**base, PATH_KEY: at} if name == PATH_ID and at is not None else base


def _no_parameter(surface: dict, name: str) -> OpError:
    """Why the baseline has nothing to sweep for this parameter."""
    known = next((p for p in json.loads(surface.get("params") or "[]") if p.get("name") == name), None) or {}
    if known.get("location") == "graphql" and known.get("type_hint") == "numeric":
        return OpError(f"{name} of surface {surface['id']} is a number in a GraphQL operation: a typed argument cannot "
                       "carry text, so it is not swept. Test it for access control with send_request", "not_found")
    if known.get("location") == "graphql":
        return OpError(f"no request carrying the GraphQL argument {name} was seen answered below 400 on surface "
                       f"{surface['id']}: send a request that carries it to that surface first (send_request), then "
                       "sweep it", "not_found")
    return OpError(f"surface {surface['id']} has no parameter {name} in its query, body or path", "not_found")


def _sweep_cell(run_id: str, surface: dict, origins: list[str], name: str, cls: str, chosen: list[str], count: int,
                session: str | None, cap: int) -> dict:
    """One cell (a parameter and a class of a surface): the baseline, then each family. The one place the logic is."""
    base = _baseline(run_id, surface, origins, name)
    if _where(base, name) is None:
        raise _no_parameter(surface, name)
    from . import graphql_import
    if graphql_import.destructive(surface):
        raise OpError(f"surface {surface['id']} is a mutation whose name says it removes or moves something: a sweep "
                      "would run it with a made-up value. Nothing was sent. Test its arguments with single "
                      "send_request calls on your own test records, or request_state_change for a real change",
                      "unsafe_operation")
    if session is not None and _credential_change(surface):
        raise OpError(f"surface {surface['id']} sets a password, and session '{session}' is signed in: a sweep would "
                      "change that account's password and lock the run out of it. Nothing was sent. Test the form "
                      "with single send_request calls that cannot change the password (they count for its cells), "
                      "or record its cells blocked with a note naming credential_change", "credential_change")
    sw = Sweeper(run_id, cls, name, session, origins, cap)
    first = sw.send(base, f"sweep {cls}: baseline", blocks=False)      # a refusal here is raised as it is
    bsum = pilot._summary(first)
    bid = str(first["evidence_id"])
    out: dict[str, Any] = {"run_id": run_id, "surface_id": str(surface["id"]), "param": name, "test_class": cls,
                           "session": session, "baseline": {"evidence_id": bid, "status": bsum["status"]},
                           "requests_sent": 1, "stopped": None, "families": [], "candidates": 0, "leads": 0}
    if session is None and _needs_session(bsum, surface):
        out.update(verdict="needs_session", next="The baseline was refused or sent to a login page: run session_list "
                   "or session_from_account, then call again with session set. Nothing was probed.")
        return out
    if first.get("waf_block"):
        out.update(verdict="blocked", stopped="waf_block", next="A firewall answered the baseline request: nothing "
                   "was probed and nothing is varied to get past it.")
        return out
    if bsum["status"] >= 400 and _where(base, name)[1] == pilot._benign({}):
        # No value was seen for this parameter and the made-up word is refused: a number may be what it takes.
        other = _put(base, name, pilot._benign({"type_hint": "numeric"}))
        again = sw.send(other, f"sweep {cls}: baseline (numeric value)", blocks=False)
        if pilot._summary(again)["status"] < 400 and not again.get("waf_block"):
            base, bsum, bid = other, pilot._summary(again), str(again["evidence_id"])
            out["baseline"] = {"evidence_id": bid, "status": bsum["status"]}
    out["verdict"] = "swept"
    rule = _rules()[cls]
    for fam in chosen:
        try:
            out["families"].append(sw.family(fam, base, bsum, bid, rule, count))
        except _Halt as halt:
            out["families"].append(_partial(halt))
            out["stopped"] = halt.code
            break
        except _Stop as stop:
            out["stopped"] = stop.code
            break
    out["requests_sent"] = sw.sent
    out["candidates"] = sum(1 for f in out["families"] if f["verdict"] == "candidate")
    out["leads"] = sum(1 for f in out["families"] if f["verdict"] == "lead")
    out["next"] = NEXT
    if out["leads"] and not out["candidates"]:
        # A lead is open work until the model proves it or shows why it is nothing: it raises a hint that keeps an
        # autonomous run open (coverage.work_reasons) until it is answered with evidence.
        try:
            from . import hints
            with closing(Store(data_root())) as store:
                hints.attach(out, hints.fire(store, run_id, "sweep_lead", [cls],
                                             hints.surface_key(surface.get("method") or "GET",
                                                               surface.get("path_template") or "/"), name))
        except Exception:  # noqa: BLE001, S110 - a hint is a nudge; the sweep's own answer stands without it
            pass
    return out


def _check_class(test_class) -> str:
    cls = str(test_class or "").strip()
    ok_classes = sweepable_classes()
    if cls == STORED_XSS:
        raise OpError(f"{cls} cannot be swept: a sweep sends a payload and reads the answer to the same request, and a "
                      "stored payload shows only where the application displays it later, on another page. It is "
                      f"tested with a record of your own; the classes that can be swept are {ok_classes}",
                      "not_sweepable", STORED_NEXT)
    if cls not in ok_classes:
        raise OpError(f"test_class {cls!r} cannot be swept; the classes with library entries and a detector are "
                      f"{ok_classes}", "not_sweepable")
    return cls


def _emit(run_id: str, kind: str, fields: dict) -> None:
    with closing(Store(data_root())) as store:
        store.emit(run_id, kind, fields)


@op(("run_id", "surface_id", "param", "test_class"), ("families", "per_family", "session"),
    "A deterministic first pass over one coverage cell: AIRT itself sends entries of the payload library for one class "
    "at one parameter of a surface, runs the deterministic detectors and repeats what they see. It sends real requests "
    "under the run's approval, budgets and scope, through send_request. A candidate is a strong signal that "
    "reproduced on a repeat and is absent from a fresh control request; a lead is a weaker or unreproduced signal that "
    "needs a hand-written follow-up. The parameter may be a query or form field, a JSON field (user.email for a "
    "nested one), the path id {id} (the last {id} segment of the path), or a GraphQL string argument; the sweep starts "
    "from the newest request of the run that went to the surface and carried it, else from a made-up one. A GraphQL "
    "argument needs such a request sent first. It proposes no finding and closes no cell: prove a candidate with "
    "propose_finding and validate_finding.", exposure="active")
def sweep_param(run_id, surface_id, param, test_class, families=None, per_family=2, session=None):
    cls, name = _check_class(test_class), str(param or "").strip()
    chosen = _families(cls, families)
    count = _int("per_family", 2 if per_family in (None, "") else per_family, 1, MAX_PER_FAMILY)
    session = str(session).strip() if session not in (None, "") else None
    surface, origins = _surface(run_id, surface_id)
    out = _sweep_cell(run_id, surface, origins, name, cls, chosen, count, session, MAX_REQUESTS)
    _emit(run_id, "sweep.param", {"surface_id": str(surface_id), "param": name, "test_class": cls,
                                  "families": len(out["families"]), "requests_sent": out["requests_sent"],
                                  "candidates": out["candidates"], "leads": out["leads"], "stopped": out["stopped"]})
    return out


@op(("run_id", "surface_id"), ("classes", "session", "max_requests"),
    "A deterministic first pass over one whole surface: for each parameter and each sweepable class that still has an "
    "open coverage cell there, AIRT runs sweep_param with one entry per family, in class order, until max_requests "
    "(20 to 400, default 120) is used up or the run stops it. classes narrows it. It sends real requests under the "
    "run's approval, budgets and scope, through send_request, and proposes nothing and closes no cell. A "
    "needs_session answer on the first cell means the surface wants a signed-in session: pass session (a form "
    "that takes a password is swept as it is). With a session, a form that sets a password is refused "
    "(credential_change) and nothing is sent: a sweep would change the signed-in account's password. "
    "record_coverage with tested_clean and no evidence_ids takes the sweep's requests for the cell. A cell whose "
    "parameter has no place in a request AIRT can build (a GraphQL argument nobody sent yet, a number in GraphQL) is "
    "skipped and counted in cells_skipped; it is never counted as swept.",
    exposure="active")
def sweep_surface(run_id, surface_id, classes=None, session=None, max_requests=120):
    ok_classes = sweepable_classes()
    wanted = ok_classes if classes in (None, "", []) else [
        _check_class(c) for c in (classes.split(",") if isinstance(classes, str) else classes) if str(c).strip()]
    budget = _int("max_requests", 120 if max_requests in (None, "") else max_requests, 20, 400)
    session = str(session).strip() if session not in (None, "") else None
    surface, origins = _surface(run_id, surface_id)
    with closing(Store(data_root())) as store:
        rows = store.conn.execute("SELECT param, vuln_class, status FROM coverage WHERE run_id=? AND surface_id=? "
                                  "ORDER BY rowid", (run_id, str(surface["id"]))).fetchall()
    reach: dict[str, bool] = {}                     # a cell whose parameter has no place in its baseline is skipped
    for r in rows:
        if r["status"] == "open" and r["vuln_class"] in wanted and r["param"] not in reach:
            reach[r["param"]] = _where(_baseline(run_id, surface, origins, r["param"]), r["param"]) is not None
    order = {c: i for i, c in enumerate(coverage.class_order())}
    todo = sorted(((r["param"], r["vuln_class"]) for r in rows if r["status"] == "open" and r["vuln_class"] in wanted
                   and reach[r["param"]]), key=lambda c: order.get(c[1], 99))
    out: dict[str, Any] = {"run_id": run_id, "surface_id": str(surface["id"]), "session": session, "verdict": "swept",
                           "requests_sent": 0, "stopped": None, "cells": [], "candidates": 0, "leads": 0,
                           "cells_skipped": len(rows) - len(todo), "cells_left": 0, "next": NEXT}
    for i, (name, cls) in enumerate(todo):
        remaining = budget - out["requests_sent"]
        if remaining <= 0:
            out["stopped"] = "request_cap"
            break
        try:
            one = _sweep_cell(run_id, surface, origins, name, cls, _families(cls, None), 1, session,
                              min(MAX_REQUESTS, remaining))
        except OpError as err:
            if i == 0:
                raise                                         # nothing was recorded: the refusal is the answer
            out["stopped"] = err.code
            break
        out["requests_sent"] += one["requests_sent"]
        if i == 0 and one["verdict"] == "needs_session":
            out.update(verdict="needs_session", cells_left=len(todo),
                       next="The surface wants a signed-in session: run session_list or session_from_account, then "
                            "call sweep_surface again with session set. Nothing was probed.")
            break
        out["cells"].append({"param": name, "test_class": cls, "candidates": one["candidates"], "leads": one["leads"],
                             "verdict": ("candidate" if one["candidates"] else "lead" if one["leads"] else "no_signal")
                             if one["verdict"] == "swept" else one["verdict"], "families": one["families"]})
        out["candidates"] += one["candidates"]
        out["leads"] += one["leads"]
        if one["stopped"] and not (one["stopped"] == "request_cap" and budget - out["requests_sent"] > 0):
            out["stopped"] = one["stopped"]
            break
    out["cells_left"] = max(0, len(todo) - len(out["cells"])) if out["verdict"] == "swept" else out["cells_left"]
    _emit(run_id, "sweep.surface", {"surface_id": out["surface_id"], "cells": len(out["cells"]),
                                    "cells_skipped": out["cells_skipped"], "requests_sent": out["requests_sent"],
                                    "candidates": out["candidates"], "leads": out["leads"],
                                    "stopped": out["stopped"], "verdict": out["verdict"]})
    return out
