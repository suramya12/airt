"""Identity-only check of a leaked credential: one credential, one approval, one request.

`list_secrets` shows the keys and tokens a target leaked, masked. Whether one of them is live is a separate question
with a separate permission. When the manifest turns it on (`secret_checks`), `request_secret_check` records a
decision for ONE credential; the analyst answers it in the approval popup; `check_secret` then reads the page again
(an ordinary in-scope GET), takes the value from that fresh response, sends one request to the provider's identity
endpoint (airt/catalog/secret-checks.yaml) and forgets the value. The answer says whether the provider recognises
the credential and as whom. It establishes nothing else: no data is read, nothing is changed, the credential is not
tried anywhere else, and an accepted answer is not permission to go further.

The value never reaches the model, the event log, the evidence store or the report: results carry the fingerprint,
the masked form and the identity the provider returned.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

import yaml

from . import decisions, leaks, redact
from .common import OpError, data_root, launcher
from .ops import op
from .scope import load_manifest
from .store import Store

KIND = "secret_check"
CHECK_ID = "secret_check"
EVENT_REQUESTED = "secret.check_requested"
EVENT_DONE = "secret.checked"
TTL_MINUTES = 60
TIMEOUT = 15
MAX_ANSWER = 65536
OUTCOMES = ("accepted", "rejected", "error")
NOTE = ("An accepted answer establishes only what the provider said: the credential is live and whose it is. It is "
        "not permission to use the credential. Report it; do not act on it.")


@lru_cache(maxsize=1)
def catalog() -> tuple[dict, ...]:
    path = Path(__file__).parent / "catalog" / "secret-checks.yaml"
    rows = (yaml.safe_load(path.read_text(encoding="utf-8")) or {}).get("rows") or []
    return tuple(r for r in rows if isinstance(r, dict) and r.get("id") in CALLS)


def provider_ids() -> list[str]:
    return [str(r["id"]) for r in catalog()]


def provider_for(rule: str) -> dict | None:
    return next((r for r in catalog() if rule in (r.get("rules") or [])), None)


# ------------------------------------------------------------------ the one request per provider
def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sigv4(method: str, host: str, path: str, headers: dict, body: bytes, key_id: str, secret: str, region: str,
          service: str, amz_date: str) -> str:
    """The AWS Signature Version 4 Authorization header for a request with no query string. `headers` are the
    headers to sign besides host and x-amz-date."""
    signed = {"host": host, "x-amz-date": amz_date, **{k.lower(): " ".join(str(v).split()) for k, v in headers.items()}}
    names = ";".join(sorted(signed))
    canonical = "\n".join([method, path, "", "".join(f"{k}:{signed[k]}\n" for k in sorted(signed)), names, _sha(body)])
    day = amz_date[:8]
    scope = f"{day}/{region}/{service}/aws4_request"
    to_sign = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope, _sha(canonical.encode("utf-8"))])
    key = ("AWS4" + secret).encode("utf-8")
    for part in (day, region, service, "aws4_request"):
        key = hmac.new(key, part.encode("utf-8"), hashlib.sha256).digest()
    signature = hmac.new(key, to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"AWS4-HMAC-SHA256 Credential={key_id}/{scope}, SignedHeaders={names}, Signature={signature}"


def _aws(value: str, second: str | None, now: datetime) -> dict:
    body = b"Action=GetCallerIdentity&Version=2011-06-15"
    amz = now.strftime("%Y%m%dT%H%M%SZ")
    ctype = "application/x-www-form-urlencoded; charset=utf-8"
    auth = sigv4("POST", "sts.amazonaws.com", "/", {"content-type": ctype}, body, value, second or "", "us-east-1",
                 "sts", amz)
    return {"method": "POST", "url": "https://sts.amazonaws.com/", "body": body,
            "headers": {"Content-Type": ctype, "X-Amz-Date": amz, "Authorization": auth}}


AWS_REJECTED = ("InvalidClientTokenId", "SignatureDoesNotMatch", "ExpiredToken", "InvalidAccessKeyId")


def _aws_answer(status: int, headers: dict, body: str) -> tuple[str, dict]:
    def tag(name):
        m = re.search(rf"<{name}>([^<]{{1,300}})</{name}>", body)
        return m.group(1) if m else None
    if status == 200 and tag("Account"):
        return "accepted", {"account": tag("Account"), "arn": tag("Arn"), "user_id": tag("UserId")}
    return ("rejected" if tag("Code") in AWS_REJECTED else "error"), {"provider_code": tag("Code")}


def _github(value: str, second: str | None, now: datetime) -> dict:
    return {"method": "GET", "url": "https://api.github.com/user", "body": None,
            "headers": {"Authorization": "Bearer " + value, "Accept": "application/vnd.github+json",
                        "User-Agent": "airt-identity-check"}}


def _github_answer(status: int, headers: dict, body: str) -> tuple[str, dict]:
    if status == 200:
        try:
            doc = json.loads(body)
        except ValueError:
            return "error", {}
        if not isinstance(doc, dict):
            return "error", {}
        return "accepted", {"login": doc.get("login"), "account_type": doc.get("type"),
                            "scopes": headers.get("x-oauth-scopes")}
    return ("rejected", {}) if status == 401 else ("error", {})     # 403 is a live token that may not read /user


def _slack(value: str, second: str | None, now: datetime) -> dict:
    return {"method": "POST", "url": "https://slack.com/api/auth.test", "body": b"",
            "headers": {"Authorization": "Bearer " + value, "Content-Type": "application/x-www-form-urlencoded"}}


SLACK_REJECTED = ("invalid_auth", "not_authed", "account_inactive", "token_revoked", "token_expired")


def _slack_answer(status: int, headers: dict, body: str) -> tuple[str, dict]:
    try:
        doc = json.loads(body)
    except ValueError:
        return "error", {}
    if not isinstance(doc, dict):
        return "error", {}
    if status == 200 and doc.get("ok") is True:
        return "accepted", {"workspace": doc.get("team"), "user": doc.get("user"), "workspace_id": doc.get("team_id")}
    if doc.get("error") in SLACK_REJECTED:
        return "rejected", {"provider_code": doc.get("error")}
    return "error", {"provider_code": doc.get("error")}


CALLS = {"aws": (_aws, _aws_answer), "github": (_github, _github_answer), "slack": (_slack, _slack_answer)}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def _transport(method: str, url: str, headers: dict, body: bytes | None) -> tuple[int, dict, str]:
    """One HTTPS request with certificate checks and no redirects: (status, lower-case headers, text). Tests replace
    this function; nothing else in AIRT calls a provider."""
    if urlsplit(url).scheme != "https":
        raise OpError("identity checks use https only", "bad_catalog")
    opener = urllib.request.build_opener(_NoRedirect)
    req = urllib.request.Request(url, data=body, method=method, headers=headers)  # noqa: S310 (https only, above)
    try:
        with opener.open(req, timeout=TIMEOUT) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read(MAX_ANSWER).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in (e.headers or {}).items()}, e.read(MAX_ANSWER).decode("utf-8", "replace")


def _call(provider: dict, value: str, second: str | None, now: datetime) -> tuple[str, int | None, dict]:
    build, read = CALLS[provider["id"]]
    spec = build(value, second, now)
    want = urlsplit(str(provider["endpoint"]))
    got = urlsplit(spec["url"])
    if got.scheme != "https" or want.scheme != "https" or got.netloc != want.netloc or got.path != want.path:
        raise OpError("the identity endpoint in the catalog and in the code disagree; nothing was sent", "bad_catalog")
    try:
        status, headers, text = _transport(spec["method"], spec["url"], spec["headers"], spec["body"])
    except Exception as e:                              # a network failure: say which kind, never the request
        return "error", None, {"error": type(e).__name__}
    outcome, identity = read(status, headers, text)
    clean = {k: redact.scrub(" ".join(str(v).split())[:200]) for k, v in identity.items() if v not in (None, "")}
    for secret in (value, second):                      # the provider does not echo it; make sure of that
        if secret:
            clean = {k: v.replace(secret, "[withheld]") for k, v in clean.items()}
    return outcome, status, clean


# ------------------------------------------------------------------ reading the value again
def _values(text: str, rule: str) -> list[str]:
    """Every distinct value in the text that the secret rule matches, in order of appearance."""
    row = next((r for r in leaks.catalog() if str(r.get("id")) == rule), None)
    if not row:
        return []
    out: list[str] = []
    try:
        for m in re.finditer(str(row["pattern"]), str(text or "")):
            value = m.group("value")
            if value and value not in out:
                out.append(value)
    except (re.error, IndexError, KeyError):
        return []
    return out


def fingerprint_of(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:12]


def _source(store: Store, lead: dict) -> dict | None:
    """The stored GET request that showed the secret: {evidence_id, url, headers, session}. AIRT repeats a read,
    never a request that could change something."""
    from .evidence import checked_bytes
    for ev in lead.get("evidence_ids") or []:
        row = store.conn.execute("SELECT * FROM evidence WHERE id=?", (ev,)).fetchone()
        if not row:
            continue
        raw, state = checked_bytes(store.data_root, row)
        if state != "ok" or raw is None:
            continue
        try:
            request = (json.loads(raw.decode("utf-8")).get("observation") or {}).get("request") or {}
        except ValueError:
            continue
        if str(request.get("method") or "").upper() == "GET" and request.get("url"):
            return {"evidence_id": ev, "url": str(request["url"]), "headers": request.get("headers") or {},
                    "session": request.get("session") or None}
    return None


def _lead(store: Store, run_id: str, fp: str) -> dict:
    fp = str(fp or "").strip().lower()
    lead = next((x for x in leaks.leads(store, run_id) if x.get("fingerprint") == fp), None)
    if not lead:
        raise OpError(f"no secret with fingerprint '{fp}' was seen in this run (see list_secrets)", "secret_not_found")
    return lead


def _settings(scope) -> dict:
    sc = getattr(scope, "secret_checks", None) or {}
    if not sc.get("enabled"):
        raise OpError("identity checks of leaked credentials are off for this engagement; the client must agree to "
                      "them and the analyst must set secret_checks in the manifest", "secret_checks_disabled")
    return sc


def _provider(scope, lead: dict) -> dict:
    sc = _settings(scope)
    provider = provider_for(str(lead.get("rule")))
    if not provider:
        raise OpError(f"AIRT has no identity check for a {lead.get('kind')}; it checks: "
                      + ", ".join(str(r["name"]) for r in catalog()), "secret_check_unsupported")
    if provider["id"] == "aws" and str(lead.get("masked") or "").startswith("ASIA"):
        raise OpError("this is a temporary AWS key, which works only with its session token; AIRT does not check "
                      "those. Record it for the client", "secret_check_unsupported")
    if provider["id"] not in sc.get("providers", []):
        raise OpError(f"the manifest does not allow identity checks with {provider['name']} "
                      f"(secret_checks.providers is {sc.get('providers', [])})", "secret_check_provider_not_allowed")
    return provider


def checks(store: Store, run_id: str) -> dict[str, dict]:
    """The finished check for each fingerprint: {outcome, provider, at, identity, proves, does_not_prove}."""
    out = {}
    for r in store.conn.execute("SELECT ts_utc, payload_json FROM events WHERE run_id=? AND type=? ORDER BY id",
                                (run_id, EVENT_DONE)):
        try:
            p = json.loads(r["payload_json"])
        except ValueError:
            continue
        out[str(p.get("fingerprint"))] = {"outcome": p.get("outcome"), "provider": p.get("provider"), "at": r["ts_utc"],
                                          "identity": p.get("identity") or {}, "proves": p.get("proves"),
                                          "does_not_prove": p.get("does_not_prove")}
    return out


# ------------------------------------------------------------------ operations
@op(("run_id", "fingerprint"), (),
    "Ask the analyst to approve ONE identity-only check of a leaked credential (a fingerprint from list_secrets). "
    "Works only when the manifest turns secret_checks on and lists the credential's provider. It records a pending "
    "decision and returns the exact `decide` command for the analyst; nothing is sent. After they approve, call "
    "check_secret with the same fingerprint: AIRT reads the page again, sends one request to the provider's identity "
    "endpoint and reports whether the provider recognises the credential and as whom. You never see the value. One "
    "approval covers one credential and one request. An accepted answer is evidence for the report, never "
    "permission to use the credential.")
def request_secret_check(run_id, fingerprint):
    store = Store(data_root())
    try:
        run = store.get_run(run_id)
        scope = load_manifest(store.get_engagement(run["engagement_id"])["manifest_path"])
        lead = _lead(store, run_id, fingerprint)
        provider = _provider(scope, lead)
        fp = lead["fingerprint"]
        if fp in checks(store, run_id):
            raise OpError(f"the credential {fp} was already checked in this run; one check per credential",
                          "secret_already_checked")
        source = _source(store, lead)
        if not source:
            raise OpError("AIRT saw this credential only in the answer to a request it will not repeat (not a GET), "
                          "so it cannot read the value again; record it for the client to check",
                          "secret_not_reproducible")
        now = datetime.now(timezone.utc)
        expires = now + timedelta(minutes=TTL_MINUTES)
        if scope.window:
            expires = min(expires, scope.window[1])
        host = urlsplit(str(provider["endpoint"])).netloc
        where = (lead.get("seen") or ["an in-scope page"])[0]
        pair = f" together with the {provider['needs']} value on the same page" if provider.get("needs") else ""
        action = (f"Check ONE leaked credential with its provider, identity only: {lead['kind']} {lead['masked']} "
                  f"(fingerprint {fp}){pair}, seen at {where}. AIRT reads that page again, then sends one request "
                  f"to {host}: {provider['call']}. The answer says whether {provider['name']} recognises the "
                  "credential and as whom. AIRT reads no data, changes nothing, makes no other request with the "
                  "credential and does not keep its value. Approve only if the client agreed to this check and the "
                  f"credential was issued by {provider['name']} itself. The approval is used up by one check.")
        from . import standing
        prior = standing.reuse(store, run, scope, KIND, fp, action, "identity_checks")
        if prior:                                       # approved already for this credential and not used yet
            return {"run_id": run_id, "decision_id": prior[0]["id"], "fingerprint": fp, "provider": provider["id"],
                    "host": host, "status": "approved", "standing": prior[1], "proves": provider["proves"],
                    "does_not_prove": provider["does_not_prove"],
                    "note": "This check is already approved and not made yet. One check_secret call with this "
                            "fingerprint is allowed."}
        d = {"id": "D-" + secrets.token_hex(5), "run_id": run_id, "row_id": fp, "kind": KIND,
             "status": "pending", "created_at": decisions.iso(now), "check_id": CHECK_ID, "action": action,
             "account_alias": run["account_alias"], "environment": scope.environment,
             "manifest_digest": run["manifest_digest"],
             "reason": "A leaked credential is a lead until someone knows whether it is live. This check answers "
                       "that for one credential, with the provider that issued it.",
             "effect_if_declined": "No request is made; the credential stays untested in the report.",
             "expires_at": decisions.iso(expires), "nonce": secrets.token_hex(16)}
        proposal = decisions.proposal_digest(d)
        with store.tx():
            store.insert("decisions", d)
            store.emit(run_id, "decision.proposed", {"decision_id": d["id"], "row_id": fp, "check_id": CHECK_ID,
                                                     "proposal_digest": proposal, "expires_at": d["expires_at"]})
            store.emit(run_id, EVENT_REQUESTED, {"decision_id": d["id"], "fingerprint": fp, "provider": provider["id"],
                                                 "host": host, "evidence_id": source["evidence_id"]})
        grant = standing.cover(store, run, scope, d["id"], "identity_checks")
        if grant:
            return {"run_id": run_id, "decision_id": d["id"], "fingerprint": fp, "provider": provider["id"],
                    "host": host, "status": "approved", "standing": grant, "proves": provider["proves"],
                    "does_not_prove": provider["does_not_prove"],
                    "note": standing.note(grant) + " One check_secret call with this fingerprint is allowed."}
        return {"run_id": run_id, "decision_id": d["id"], "fingerprint": fp, "provider": provider["id"], "host": host,
                "status": "pending", "waiting_for": "the analyst", "command": f"{launcher()} decide --decision-id {d['id']}",
                "proves": provider["proves"], "does_not_prove": provider["does_not_prove"],
                "note": "Ask the analyst to run this command in their own terminal and answer the popup. After that "
                        "one check_secret call with this fingerprint is allowed."}
    finally:
        store.close()


def _approved(store: Store, run, fp: str) -> dict:
    """The approved, unused decision for this credential (not yet marked used). Fail closed."""
    from .state_change import _verify
    now = datetime.now(timezone.utc)
    seen = []
    for row in store.conn.execute("SELECT * FROM decisions WHERE run_id=? AND row_id=? AND kind=? ORDER BY rowid DESC",
                                  (run["run_id"], fp, KIND)):
        d = dict(row)
        ok, reason = _verify(store, d, run, now)
        seen.append(reason)
        if ok:
            return d
    hint = f" (latest answer: {seen[0]})" if seen else ""
    raise OpError("no approved identity check for this credential" + hint + "; call request_secret_check and ask "
                  "the analyst to run the decide command", "secret_check_not_approved")


@op(("run_id", "fingerprint"), (),
    "Run the ONE identity-only check the analyst approved for a leaked credential (request_secret_check first). AIRT "
    "reads the page that showed the credential again (an in-scope GET, counted in the request budget), takes the "
    "value from that answer, sends one request to the provider's identity endpoint and forgets the value. Returns "
    "outcome accepted (the provider recognises it; identity says as whom), rejected (it does not) or error (no "
    "usable answer). The approval is used up by the request to the provider, whatever the outcome. The result is "
    "evidence that the credential is live, and nothing more: never use the credential, and never treat the answer "
    "as permission to go further.")
def check_secret(run_id, fingerprint):
    from . import probe
    store = Store(data_root())
    try:
        run = store.get_run(run_id)
        scope = load_manifest(store.get_engagement(run["engagement_id"])["manifest_path"])
        lead = _lead(store, run_id, fingerprint)
        provider = _provider(scope, lead)
        fp = lead["fingerprint"]
        if fp in checks(store, run_id):
            raise OpError(f"the credential {fp} was already checked in this run; one check per credential",
                          "secret_already_checked")
        decision = _approved(store, run, fp)
        source = _source(store, lead)
        if not source:
            raise OpError("AIRT cannot read this credential again (it was not seen in the answer to a GET)",
                          "secret_not_reproducible")
        out, detail = probe.perform(store, run_id, "GET", source["url"], headers=source["headers"],
                                    session=source["session"],
                                    purpose="read again for an approved identity check of a leaked credential")
        text = str(detail.get("text") or "")
        value = next((v for v in _values(text, str(lead["rule"])) if fingerprint_of(v) == fp), None)
        if value is None:
            raise OpError("the page no longer shows this credential, so there is nothing to check; the approval was "
                          "not used", "secret_not_reproduced")
        second = None
        if provider.get("needs"):
            others = _values(text, str(provider["needs"]))
            if len(others) != 1:
                raise OpError(f"the check needs exactly one {provider['needs']} value on the same page and found "
                              f"{len(others)}; AIRT does not try combinations. The approval was not used",
                              "secret_pair_ambiguous" if others else "secret_pair_missing")
            second = others[0]
        decisions.mark_used(store, decision["id"])                   # single use, before anything leaves
        outcome, status, identity = _call(provider, value, second, datetime.now(timezone.utc))
        value = second = None
        host = urlsplit(str(provider["endpoint"])).netloc
        payload = {"decision_id": decision["id"], "fingerprint": fp, "provider": provider["id"], "host": host,
                   "outcome": outcome, "http_status": status, "identity": identity,
                   "reread_evidence_id": out["evidence_id"], "proves": provider["proves"],
                   "does_not_prove": provider["does_not_prove"]}
        store.emit(run_id, EVENT_DONE, payload)
        return {"run_id": run_id, "kind": lead["kind"], "masked": lead["masked"], **payload, "note": NOTE}
    finally:
        store.close()


