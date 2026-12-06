"""check_default_sign_ins: AIRT tries a short fixed catalog of vendor default sign-ins on sign-in FORMS and
JSON sign-in endpoints, the way check_default_credentials does it for HTTP Basic pages. Built for safety first:
heavily capped, lockout-aware, every accepted password proved with a control and masked everywhere.

Every request goes through probe.perform (so scope, budget, pause, rate and evidence stay as they are), each in
its own fresh empty anonymous cookie jar so no existing session is touched. A sign-in surface is one that
sweep._sign_in accepts, with exactly one password field and at least one identity field, that
sweep._credential_change does not flag, and whose path holds no sign-up / reset / change word. The pair list, the
caps and the field-name fragments live only in airt/catalog/recon.yaml (default_credentials). No application names,
paths or response strings are in this code, and no caps can be raised by the model.
"""
from __future__ import annotations

import json
import re
import secrets
import time
from typing import Any
from urllib.parse import urlencode, urlsplit

from . import assets, coverage, evidence as evidence_store, netgate, probe, redact, sessions, sweep
from .common import OpError, data_root, now_iso, projects_dir
from .ops import op
from .store import Store

ADAPTER = "check_default_sign_ins"
CLASS = "default_credentials"
FAMILY = "vendor_defaults"
LOCKOUT_FAMILY = "lockout_respected"
# run-level refusals end the whole call; a lockout sign or a request with no answer does the same
RUN_LEVEL = {"budget_exhausted", "out_of_window", "run_not_active", "active_not_authorized",
             "model_requests_disabled", "target_unavailable", "out_of_scope"}
NO_ANSWER = {"network_error", "target_unavailable"}

_sleep = time.sleep                         # tests replace this to run without the real pause
_INPUT = re.compile(r"<input\b[^>]*>", re.I)
_ATTR = re.compile(r"""([\w:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))""")


def _clean(name: str) -> str:
    return re.sub(r"[^a-z]", "", str(name).lower())


def _hidden_fields(html: str) -> dict[str, str]:
    """name -> value of every <input type=hidden> on the page: anti-forgery tokens the form submits back."""
    out: dict[str, str] = {}
    for tag in _INPUT.findall(html or ""):
        attrs: dict[str, str] = {}
        for m in _ATTR.finditer(tag):
            val = next((g for g in m.groups()[1:] if g is not None), "")
            attrs[m.group(1).lower()] = val
        if attrs.get("type", "").lower() == "hidden" and attrs.get("name"):
            out[attrs["name"]] = attrs.get("value", "")
    return out


def _classify(params: list, cat: dict) -> tuple[list[dict], set[str]]:
    """(password-field params, identity-field names). A password name wins over an identity name."""
    identity = [str(x) for x in (cat.get("identity_fields") or [])]
    password = [str(x) for x in (cat.get("password_fields") or [])]
    pw: list[dict] = []
    ident: set[str] = set()
    for p in params:
        name = str(p.get("name") if isinstance(p, dict) else p)
        clean = _clean(name)
        hint = str(p.get("type_hint") or "") if isinstance(p, dict) else ""
        if hint == "password" or any(f in clean for f in password):
            pw.append(p if isinstance(p, dict) else {"name": name, "location": "body"})
        elif any(f in clean for f in identity):
            ident.add(name)
    return pw, ident


def _is_sign_in(surface: Any, cat: dict) -> tuple[bool, str]:
    """Is this surface a plain sign-in form? (accepted, reason it is not)."""
    shaped = {"params": surface["params"]}
    if not sweep._sign_in(shaped):
        return False, "no password or one-time-code field: not a sign-in form"
    if sweep._credential_change(shaped):
        return False, "a form that sets a password (a change or sign-up), not a sign-in"
    params = json.loads(surface["params"] or "[]")
    pw, ident = _classify(params, cat)
    if len(pw) != 1:
        return False, f"{len(pw)} password fields: a sign-in form has exactly one"
    if not ident:
        return False, "no identity field (user name, e-mail, account)"
    path = str(surface["path_template"] or "").lower()
    hit = next((w for w in (cat.get("skip_words") or []) if str(w).lower() in path), None)
    if hit:
        return False, f"the path reads like '{hit}' (a sign-up, reset or change), not a sign-in"
    return True, ""


def _sign_in_surfaces(store: Store, run_id: str, cat: dict, limit: int) -> list[Any]:
    rows = store.conn.execute("SELECT * FROM surface WHERE run_id=? AND method!='WORKFLOW' ORDER BY first_seen, id",
                              (run_id,)).fetchall()
    out = [r for r in rows if _is_sign_in(r, cat)[0]]
    return out[:limit]


def _account_users(store: Store, run, scope) -> set[str]:
    """Lower-cased user names of the run's credential-profile accounts, so a pair never locks a real test account.
    Resolved on the host; never printed. Best effort: no profile means no names to skip."""
    from . import credentials
    users: set[str] = set()
    profile = run["credential_profile"] if "credential_profile" in run.keys() else None
    if not profile or str(profile).strip().lower() == "none" or not scope.accounts:
        return users
    try:
        eng = store.get_engagement(run["engagement_id"])
        data = credentials.load_profile(profile, projects_dir() / eng["project"])
        for alias in scope.accounts:
            try:
                name = credentials.resolve(data, alias).get("username")
            except OpError:
                continue
            if name:
                users.add(str(name).strip().lower())
    except (OpError, OSError, ValueError, KeyError):
        pass
    return users


def _blank(url: str) -> str:
    p = urlsplit(str(url or ""))
    return f"{p.scheme}://{p.netloc}{p.path}"


# --------------------------------------------------------------------------- reading a response
def _evidence_body(store: Store, evidence_id: str) -> str:
    row = store.conn.execute("SELECT path FROM evidence WHERE id=?", (evidence_id,)).fetchone()
    if not row:
        return ""
    try:
        resp = (evidence_store.read_json(store.data_root, row["path"]).get("observation") or {}).get("response") or {}
    except (OSError, ValueError, TypeError):
        return ""
    return str(resp.get("body_full") or resp.get("body_excerpt") or "")


def _page_url(store: Store, surface: Any) -> str | None:
    ev = surface["page_evidence_id"]
    if not ev:
        return None
    row = store.conn.execute("SELECT path,kind FROM evidence WHERE id=?", (ev,)).fetchone()
    if not row or row["kind"] != "json":
        return None
    try:
        obs = evidence_store.read_json(store.data_root, row["path"]).get("observation") or {}
    except (OSError, ValueError):
        return None
    req = obs.get("request") or {}
    url = req.get("url") or obs.get("url") or obs.get("page_url")
    return str(url) if url else None


def _token_keys(out: dict, cat: dict) -> set[str]:
    """JSON keys in the answer whose name reads like a token field (session, auth, access, ...)."""
    frags = [str(x) for x in (cat.get("token_fields") or [])]
    try:
        doc = json.loads(out.get("body_excerpt") or "")
    except (ValueError, TypeError):
        return set()
    keys: set[str] = set()

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                if any(f in _clean(str(k)) for f in frags):
                    keys.add(str(k))
                walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v)

    walk(doc)
    return keys


def _shape(out: dict, cat: dict) -> dict:
    st = out.get("status")
    return {"status": st, "cls": (st // 100) if isinstance(st, int) else None,
            "redirect": (out.get("redirect") or {}).get("location"),
            "cookies": {str(c.get("name")) for c in (out.get("set_cookie_facts") or [])},
            "tokens": _token_keys(out, cat), "length": out.get("body_bytes")}


def _is_signal(base: dict, got: dict) -> bool:
    """A strong difference from the failing baseline: status class, redirect target, a new cookie name, or a new
    token-shaped JSON key. A body-length difference alone is not a signal (only a lead)."""
    return (got["cls"] != base["cls"] or got["redirect"] != base["redirect"]
            or bool(got["cookies"] - base["cookies"]) or bool(got["tokens"] - base["tokens"]))


def _lockout_hits(text: str, signals: list[str]) -> set[str]:
    return {s for s in signals if re.search(s, text or "")}


# --------------------------------------------------------------------------- one form
class _Env:
    """Carries the store, run, scope, catalog and the running sent-count across the forms of one call."""

    def __init__(self, store: Store, run_id: str, run, scope, cat: dict):
        self.store, self.run_id, self.run, self.scope, self.cat = store, run_id, run, scope, cat
        self.sent = 0
        self.signals = [str(s) for s in (cat.get("lockout_signals") or [])]
        self.gained_ok = bool(getattr(scope, "autonomous", False)
                              and (scope.autonomy or {}).get("gained_sessions", True))

    def send(self, method: str, url: str, headers, body, session, param: str, withhold, purpose: str) -> tuple:
        """Returns (out, detail). `withhold` lists values sent on purpose that are, or may be, registered secrets
        (the pair's password, and any anti-forgery token carried from the page that is also a cookie value): they
        pass the secret check and are masked in everything stored or returned."""
        meta = {"test_class": CLASS, "test_param": param, "test_family": FAMILY}
        wh = [v for v in (withhold or ()) if v]
        out, detail = probe.perform(self.store, self.run_id, method, url, headers=headers or None,
                                    body=body or None, purpose=purpose[:200], session=session, prime_url=False,
                                    test_meta=meta, withhold=wh or None)
        self.sent += 1
        return out, detail

    def jar(self, gained: bool = False) -> str:
        return f"{sessions.GAINED_PREFIX if gained else 'ds:'}default-sign-in-{secrets.token_hex(4)}"


def _build(surface: Any, params: list, pw_field: dict, idents: set[str], hidden: dict[str, str],
           user: str, password: str) -> tuple[str, str, dict[str, str], str | None]:
    method = str(surface["method"] or "POST").upper()
    url = str(surface["example_url"] or "")
    loc = str(pw_field.get("location") or "body")
    pw_name = str(pw_field.get("name"))
    values: dict[str, str] = {}
    for p in params:
        n = str(p.get("name") if isinstance(p, dict) else p)
        if n == pw_name:
            values[n] = password
        elif n in idents:
            values[n] = user
        else:
            values.setdefault(n, "")
    for k, v in hidden.items():
        values.setdefault(k, v)
    if loc == "json":
        return (method if method != "GET" else "POST"), url, {"Content-Type": "application/json"}, json.dumps(values)
    if loc == "query":
        return "GET", urlsplit(url)._replace(query=urlencode(values)).geturl(), {}, None
    return ((method if method != "GET" else "POST"), url,
            {"Content-Type": "application/x-www-form-urlencoded"}, urlencode(values))


def _made_up_identity(idents: set[str]) -> str:
    nonce = secrets.token_hex(4)
    if any(("mail" in _clean(n)) for n in idents):
        return f"airt-{nonce}@example.invalid"
    return f"airt-{nonce}"


def _protected(store: Store, run_id: str) -> tuple[str, int] | None:
    """A URL the run already saw refuse an anonymous caller (401, 403 or a redirect): a signed-in session must
    answer it differently. Reads recorded evidence; sends nothing."""
    for _, p in store.events(run_id, "probe.sent"):
        if p.get("session") or p.get("unanswered") or not p.get("url"):
            continue
        st = p.get("status")
        if isinstance(st, int) and (st in (401, 403) or 300 <= st < 400):
            return str(p["url"]), st
    return None


def _answers_differently(out: dict, denied_status: int) -> bool:
    st = out.get("status")
    if not isinstance(st, int):
        return False
    return st != denied_status and st not in (401, 403) and not (300 <= st < 400)


def _check_form(env: _Env, surface: Any, params: list, pw_field: dict, idents: set[str], hidden: dict[str, str],
                pairs: list[list], account_users: set[str], only_index: int | None = None) -> tuple[dict, str | None]:
    """Run the check on one form. Returns (form result, stop_all): stop_all set (a lockout sign, no answer or a
    run-level refusal) tells the caller to touch no further forms."""
    cat, store, run_id = env.cat, env.store, env.run_id
    url = _blank(surface["example_url"])
    param = str(pw_field.get("name"))
    form: dict[str, Any] = {"surface_id": surface["id"], "url": url, "verdict": "none",
                            "attempts": [], "accepted": None, "stopped": None}
    base_evidence: list[str] = []
    base_lockout: set[str] = set()

    def record(evidence_id: str, family: str = FAMILY) -> None:
        _record_attempt(store, run_id, surface["id"], family, evidence_id)

    # --- one empty jar for the page load, the baselines and the tries: so the anti-forgery cookie and the hidden
    #     token the page sets carry into every POST, and a signal is told apart from the same jar's own baseline.
    page = _page_url(store, surface)
    jar_main = env.jar()
    try:
        hidden = _load_page(env, jar_main, page, param)
    except OpError as e:
        return _stop(form, e, base_lockout)

    # --- two failing baselines (made-up identity, random password)
    bad_user = _made_up_identity(idents)
    shapes: list[dict] = []
    for i in range(2):
        method, u, hdr, body = _build(surface, params, pw_field, idents, hidden, bad_user, secrets.token_urlsafe(12))
        try:
            out, _ = env.send(method, u, hdr, body, jar_main, param, list(hidden.values()),
                              "default sign-in: failing baseline")
        except OpError as e:
            return _stop(form, e, base_lockout)
        base_evidence.append(out["evidence_id"])
        record(out["evidence_id"])
        hits = _lockout_hits(_evidence_body(store, out["evidence_id"]), env.signals)
        if i == 0:
            base_lockout = hits
        if out["status"] in (423, 429) or (hits - base_lockout):
            form.update(verdict="stopped", stopped=f"a lockout sign on a baseline (status {out['status']})")
            record(out["evidence_id"], LOCKOUT_FAMILY)
            return form, form["stopped"]
        shapes.append(_shape(out, cat))
    base = shapes[0]
    if (shapes[0]["cls"] != shapes[1]["cls"] or shapes[0]["redirect"] != shapes[1]["redirect"]
            or shapes[0]["cookies"] != shapes[1]["cookies"]):
        form.update(verdict="unstable_baseline",
                    stopped="two failing sign-ins differed, so a signal could not be told apart; nothing more sent")
        return form, None

    # --- the catalog pairs, in order, within the caps
    max_attempts = int(cat.get("form_max_attempts") or 5)
    per_user_max = int(cat.get("per_user_max") or 2)
    pause = float(cat.get("pause_seconds") or 1.5)
    tried = 0
    per_user: dict[str, int] = {}
    for idx, pair in enumerate(pairs):
        if only_index is not None and idx != only_index:
            continue
        user, password = str(pair[0]), str(pair[1])
        if user.strip().lower() in account_users:
            continue
        if tried >= max_attempts or per_user.get(user, 0) >= per_user_max:
            continue
        if tried:
            _sleep(pause)
        method, u, hdr, body = _build(surface, params, pw_field, idents, hidden, user, password)
        try:
            out, _ = env.send(method, u, hdr, body, jar_main, param, [password, *hidden.values()],
                              f"default sign-in: pair {idx}")
        except OpError as e:
            return _stop(form, e, base_lockout)
        tried += 1
        per_user[user] = per_user.get(user, 0) + 1
        record(out["evidence_id"])
        body_text = _evidence_body(store, out["evidence_id"])
        if out["status"] in (423, 429) or (_lockout_hits(body_text, env.signals) - base_lockout):
            form["attempts"].append({"n": tried, "user": user, "status": out["status"], "signal": False})
            form.update(verdict="stopped", stopped=f"a lockout sign after pair {idx} (status {out['status']})")
            record(out["evidence_id"], LOCKOUT_FAMILY)
            return form, form["stopped"]
        signal = _is_signal(base, _shape(out, cat))
        form["attempts"].append({"n": tried, "user": user, "status": out["status"], "signal": signal})
        if not signal:
            continue
        done = _confirm(env, surface, params, pw_field, idents, page, base, base_lockout,
                        user, password, idx, base_evidence, out["evidence_id"])
        if done is None:                                    # the signal did not hold up: keep trying other pairs
            continue
        if isinstance(done, str):                           # a lockout during confirmation stops the whole call
            form.update(verdict="stopped", stopped=done)
            return form, done
        form.update(verdict=done["verdict"], accepted=done["accepted"], stopped=done.get("stopped"))
        return form, None
    return form, None


def _load_page(env: _Env, jar: str, page_url: str | None, param: str) -> dict[str, str]:
    """GET the form page once in this jar, so its cookies and hidden fields (anti-forgery tokens) are carried into
    the POSTs that follow. Returns the hidden fields, or {} when the surface records no page."""
    if not page_url:
        return {}
    _g, detail = env.send("GET", page_url, None, None, jar, param, None, "default sign-in: load the form page")
    # read the hidden fields from the raw body, not the stored (scrubbed) one: an anti-forgery token that is also
    # a cookie value is a registered secret and is masked in storage, but must be submitted back verbatim.
    return _hidden_fields(detail.get("text") or "")


def _stop(form: dict, e: OpError, base_lockout: set) -> tuple[dict, str | None]:
    if e.code in NO_ANSWER:
        form.update(verdict="stopped", stopped="the target stopped answering")
        return form, form["stopped"]
    if e.code in RUN_LEVEL:
        form.update(verdict="stopped", stopped=f"{e.code}: {str(e)[:160]}")
        return form, form["stopped"]
    raise e


def _confirm(env: _Env, surface, params, pw_field, idents, page, base, base_lockout, user, password, idx,
             base_evidence, win_evidence) -> dict | str | None:
    """Three more requests, each in its own fresh empty session. Returns the accepted detail (confirmed /
    candidate), or `accepts_any_password`, or a string (a lockout: stop the whole call), or None (the signal did
    not reproduce: go on to other pairs)."""
    cat, store, run_id = env.cat, env.store, env.run_id

    # (1) same user name, a random password: the failing shape must come back
    ctl_jar = env.jar()
    try:
        hidden = _load_page(env, ctl_jar, page, str(pw_field.get("name")))
        method, u, hdr, body = _build(surface, params, pw_field, idents, hidden, user, secrets.token_urlsafe(12))
        ctl, _ = env.send(method, u, hdr, body, ctl_jar, str(pw_field.get("name")), list(hidden.values()),
                          f"default sign-in: control for pair {idx} (random password)")
    except OpError as e:
        _drop(store, run_id, ctl_jar)
        if e.code in NO_ANSWER or e.code in RUN_LEVEL:
            return "the target stopped answering during confirmation" if e.code in NO_ANSWER else f"{e.code}"
        raise
    _record_attempt(store, run_id, surface["id"], FAMILY, ctl["evidence_id"])
    _drop(store, run_id, ctl_jar)
    if ctl["status"] in (423, 429) or (_lockout_hits(_evidence_body(store, ctl["evidence_id"]), env.signals)
                                       - base_lockout):
        _record_attempt(store, run_id, surface["id"], LOCKOUT_FAMILY, ctl["evidence_id"])
        return f"a lockout sign during confirmation (status {ctl['status']})"
    if _is_signal(base, _shape(ctl, cat)):
        return {"verdict": "accepts_any_password", "accepted": None,
                "stopped": "the form accepts any password for this user name, so this is open access, not a "
                           "default sign-in"}

    # (2) the same pair again, in a fresh empty session: the signal must return
    sig_jar = env.jar(gained=env.gained_ok)
    try:
        hidden = _load_page(env, sig_jar, page, str(pw_field.get("name")))
        method, u, hdr, body = _build(surface, params, pw_field, idents, hidden, user, password)
        rep, _ = env.send(method, u, hdr, body, sig_jar, str(pw_field.get("name")), [password, *hidden.values()],
                          f"default sign-in: confirm pair {idx}")
    except OpError as e:
        _drop(store, run_id, sig_jar)
        if e.code in NO_ANSWER or e.code in RUN_LEVEL:
            return "the target stopped answering during confirmation" if e.code in NO_ANSWER else f"{e.code}"
        raise
    _record_attempt(store, run_id, surface["id"], FAMILY, rep["evidence_id"])
    if not _is_signal(base, _shape(rep, cat)):
        _drop(store, run_id, sig_jar)
        return None

    # (3) a page the run saw refuse an anonymous caller must now answer differently
    verdict = "candidate"
    prot = _protected(store, run_id)
    if prot:
        prot_url, denied = prot
        try:
            pr, _ = env.send("GET", prot_url, None, None, sig_jar, str(pw_field.get("name")), None,
                             f"default sign-in: a protected page as the gained session (pair {idx})")
            if _answers_differently(pr, denied):
                verdict = "confirmed"
        except OpError as e:
            if e.code in NO_ANSWER or e.code in RUN_LEVEL:
                _drop(store, run_id, sig_jar)
                return ("the target stopped answering during confirmation" if e.code in NO_ANSWER else f"{e.code}")

    redact.register(password)                                       # masked in every stored evidence and report now
    keep = env.gained_ok
    session_name = sig_jar if keep else None
    if not keep:
        _drop(store, run_id, sig_jar)
    summary = _store_summary(env, surface, verdict, user, idx,
                             [win_evidence, *base_evidence], rep["evidence_id"], ctl["evidence_id"],
                             session_name)
    accepted = {"user": user, "pair_index": idx, "password_masked": redact.REDACTED,
                "evidence_ids": [summary, win_evidence, rep["evidence_id"], *base_evidence],
                "control_evidence_id": ctl["evidence_id"], "session": session_name}
    return {"verdict": verdict, "accepted": accepted}


# --------------------------------------------------------------------------- coverage and evidence
def _record_attempt(store: Store, run_id: str, surface_id: str, family: str, evidence_id: str) -> None:
    """Attach the request to the surface's default_credentials cell and record the family tried, the way a sweep
    records an attempt. Never sets a verdict on the cell."""
    with store.tx():
        store.conn.execute("INSERT OR IGNORE INTO coverage(run_id,surface_id,param,vuln_class,status,evidence_ids,"
                           "updated_at) VALUES (?,?,'*',?,'open','[]',?)", (run_id, surface_id, CLASS, now_iso()))
        row = store.conn.execute("SELECT evidence_ids FROM coverage WHERE run_id=? AND surface_id=? AND param='*' "
                                 "AND vuln_class=?", (run_id, surface_id, CLASS)).fetchone()
        ids = json.loads(row["evidence_ids"] or "[]")
        if evidence_id not in ids:
            store.conn.execute("UPDATE coverage SET evidence_ids=?, updated_at=? WHERE run_id=? AND surface_id=? "
                               "AND param='*' AND vuln_class=?",
                               (json.dumps(ids + [evidence_id]), now_iso(), run_id, surface_id, CLASS))
        store.conn.execute(
            "INSERT OR IGNORE INTO coverage_attempts(run_id,surface_id,param,vuln_class,family,evidence_id,session,"
            "source,ts) VALUES (?,?,'*',?,?,?,NULL,'send_request',?)",
            (run_id, surface_id, CLASS, family, evidence_id, now_iso()))


def _store_summary(env: _Env, surface, verdict: str, user: str, pair_index: int, evidence_ids: list[str],
                   proof_evidence: str, control_evidence: str, session: str | None) -> str:
    observation = {"kind": ADAPTER, "operation": ADAPTER, "surface_id": surface["id"],
                   "url": _blank(surface["example_url"]), "method": str(surface["method"] or "POST").upper(),
                   "verdict": verdict, "user": user, "pair_index": pair_index,
                   "password_masked": redact.REDACTED, "proof_evidence_id": proof_evidence,
                   "control_evidence_id": control_evidence, "evidence_ids": evidence_ids, "session": session}
    rec = evidence_store.store_json(env.store.data_root, observation, adapter=ADAPTER, run_id=env.run_id, row_id="",
                                    environment=env.scope.environment, build=env.run["build"],
                                    account_alias="anonymous", extra={"author": "model"})
    with env.store.tx():
        env.store.insert("evidence", {k: rec[k] for k in ("id", "sha256", "path", "kind", "adapter", "run_id",
                                                          "row_id", "ts_utc")}, replace=True)
        env.store.emit(env.run_id, "recon.check_default_sign_ins",
                       {"surface_id": surface["id"], "url": observation["url"], "verdict": verdict,
                        "user": user, "pair_index": pair_index, "evidence": rec["id"]})
    return rec["id"]


def _drop(store: Store, run_id: str, name: str) -> None:
    try:
        f = sessions._file(store, run_id, name)
        if f.is_file():
            f.unlink()
        f.with_suffix(".primed").unlink(missing_ok=True)
    except OSError:
        pass


# --------------------------------------------------------------------------- the operation
def _prepare(surface: Any, cat: dict) -> tuple[list, dict, set[str]]:
    params = json.loads(surface["params"] or "[]")
    pw, idents = _classify(params, cat)
    return params, pw[0], idents


def _next_text(forms: list[dict], stopped_all: str | None) -> str:
    hot = [f for f in forms if f["verdict"] in ("confirmed", "candidate")]
    if hot:
        return ("a confirmed or candidate form is a finding: propose_finding with the accepted evidence_ids, then "
                "validate_finding on the summary evidence (it re-runs the check, it does not replay the request).")
    if stopped_all:
        return ("the call stopped (" + stopped_all + "): a lockout sign, no answer or a run-level refusal ends it; "
                "no further forms were touched.")
    return "no default sign-in was accepted; this proves nothing beyond the catalog pairs that were tried."


@op(("run_id",), ("surface_id",),
    "Try AIRT's short fixed catalog of vendor default sign-ins on the run's sign-in forms (or one surface_id). "
    "Needs the default_sign_ins power (the manifest offers it, the analyst ticks it). Every request goes through "
    "the send_request rules, each in its own fresh empty session; at most form_max_attempts pairs per form, "
    "per_user_max per user name, on at most max_forms forms, a pause apart, and it stops the whole call at any "
    "lockout sign. A signal is confirmed with a random-password control, a repeat in a fresh session and a page "
    "the run saw refuse anonymous access. The result names the user and the pair index; the accepted password is "
    "masked everywhere. It sets no verdict: a confirmed or candidate form goes through propose_finding then "
    "validate_finding.", exposure="active")
def check_default_sign_ins(run_id, surface_id=None):
    store = Store(data_root())
    try:
        run, scope = coverage._run_scope(store, run_id)
        netgate.require_power(store, run, scope, "default_sign_ins")
        cat = assets.recon_catalog().get("default_credentials") or {}
        pairs = [list(p) for p in (cat.get("form") or [])]
        account_users = _account_users(store, run, scope)
        env = _Env(store, run_id, run, scope, cat)
        if surface_id not in (None, "", []):
            srf = store.conn.execute("SELECT * FROM surface WHERE run_id=? AND id=?",
                                     (run_id, str(surface_id).strip())).fetchone()
            if not srf:
                raise OpError(f"no surface '{surface_id}' in this run (see coverage_status)", "not_found")
            ok, why = _is_sign_in(srf, cat)
            if not ok:
                return {"run_id": run_id, "forms": [{"surface_id": srf["id"], "url": _blank(srf["example_url"]),
                        "verdict": "not_a_sign_in", "attempts": [], "accepted": None, "stopped": why}],
                        "sent": 0, "next": "surface_id is not a plain sign-in form; nothing was sent."}
            surfaces = [srf]
        else:
            surfaces = _sign_in_surfaces(store, run_id, cat, int(cat.get("max_forms") or 3))
        forms: list[dict] = []
        stopped_all: str | None = None
        for srf in surfaces:
            params, pw_field, idents = _prepare(srf, cat)
            form, stop = _check_form(env, srf, params, pw_field, idents, {}, pairs, account_users)
            forms.append(form)
            if stop:
                stopped_all = stop
                break
        return {"run_id": run_id, "forms": forms, "sent": env.sent, "next": _next_text(forms, stopped_all)}
    finally:
        store.close()


# --------------------------------------------------------------------------- validate_finding support
def stored_check(store: Store, run_id: str, evidence_id: str) -> dict | None:
    """The observation of a check_default_sign_ins summary evidence, else None (any other evidence)."""
    row = store.conn.execute("SELECT path,kind,adapter,run_id FROM evidence WHERE id=?",
                             (str(evidence_id or "").strip(),)).fetchone()
    if not row or row["adapter"] != ADAPTER or row["kind"] != "json" or row["run_id"] != run_id:
        return None
    try:
        obs = evidence_store.read_json(store.data_root, row["path"]).get("observation") or {}
    except (OSError, ValueError):
        return None
    if obs.get("kind") != ADAPTER or not obs.get("surface_id"):
        return None
    return obs


def recheck(run_id: str, obs: dict) -> dict:
    """Re-run the check (steps e and f) for the one surface and pair index this evidence recorded, within the same
    limits; it never replays the stored request. Returns {passed, evidence_ids, verdict, why, attempts}."""
    store = Store(data_root())
    try:
        run, scope = coverage._run_scope(store, run_id)
        netgate.require_power(store, run, scope, "default_sign_ins")
        cat = assets.recon_catalog().get("default_credentials") or {}
        pairs = [list(p) for p in (cat.get("form") or [])]
        idx = int(obs.get("pair_index") or 0)
        srf = store.conn.execute("SELECT * FROM surface WHERE run_id=? AND id=?",
                                 (run_id, str(obs.get("surface_id")).strip())).fetchone()
        if not srf or idx >= len(pairs):
            return {"passed": False, "evidence_ids": [], "verdict": "not_a_sign_in", "attempts": [],
                    "why": "the surface or the pair is gone"}
        env = _Env(store, run_id, run, scope, cat)
        params, pw_field, idents = _prepare(srf, cat)
        form, _ = _check_form(env, srf, params, pw_field, idents, {}, pairs,
                              _account_users(store, run, scope), only_index=idx)
        passed = form["verdict"] in ("confirmed", "candidate")
        ev = list((form.get("accepted") or {}).get("evidence_ids") or [])
        return {"passed": passed, "evidence_ids": ev, "verdict": form["verdict"], "attempts": form["attempts"],
                "why": "" if passed else f"the check re-ran and did not accept the pair (verdict {form['verdict']})"}
    finally:
        store.close()
