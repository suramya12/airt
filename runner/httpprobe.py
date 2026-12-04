"""AIRT's small HTTP client for the recon operations. It runs inside the gated container (standard library only),
so every request it sends passes the container's firewall: only the addresses and ports the operation was
allowed can be reached.

    httpprobe.py JOBS.json

JOBS.json is a list of requests, sent in order:
    {"address": "203.0.113.10", "port": 443, "host": "app.example.test", "scheme": "https", "path": "/",
     "headers": {...}, "find": ["regex", ...], "contains": ["text", ...],
     "stop": {"status_in": [423, 429], "status_not_in": [401, 403], "on_find": true}}
`find` and `contains` are looked for in the body here, so the body itself never leaves the container. `stop` ends
the batch after this request when its answer matches (a lockout signal, a sign-in that worked): the requests after
it are not sent.

One line per request goes to standard output: `AIRT_HTTP_RESULT {json}`. A request nothing answered gives
{"index": n, "answered": false}. AIRT trusts no other output.
"""
import hashlib
import http.client
import json
import re
import socket
import ssl
import sys

VERSION = "1"
MAX_BODY = 262_144
TIMEOUT = 8
KEPT_HEADERS = ("strict-transport-security", "content-security-policy", "x-content-type-options", "x-frame-options",
                "referrer-policy", "permissions-policy", "via", "x-cache", "cf-ray")
SECRET_HEADERS = ("authorization", "cookie", "proxy-authorization")
TITLE = re.compile(r"(?is)<title[^>]*>(.*?)</title>")


def is_address(text):
    try:
        socket.inet_pton(socket.AF_INET6 if ":" in text else socket.AF_INET, text)
        return True
    except (OSError, ValueError):
        return False


def request_headers(job):
    name = job.get("host") or job["address"]
    shown = "[%s]" % name if ":" in name else name
    default = 443 if job["scheme"] == "https" else 80
    headers = {"Host": shown if int(job["port"]) == default else "%s:%s" % (shown, job["port"]),
               "User-Agent": "AIRT/recon", "Accept": "*/*", "Connection": "close"}
    headers.update(job.get("headers") or {})
    return headers


def transcript(job, headers, resp=None, body=b""):
    """The request and the head of the answer as text, for the evidence record. Credentials a request carried are
    named and not shown; the body is described by its size and hash, never copied."""
    lines = ["GET %s HTTP/1.1" % job.get("path", "/")]
    for k, v in headers.items():
        lines.append("%s: %s" % (k, "<withheld>" if k.lower() in SECRET_HEADERS else v))
    lines.append("")
    if resp is None:
        lines.append("(no answer)")
    else:
        lines.append("HTTP/%s %s %s" % ("1.1" if resp.version == 11 else "1.0", resp.status, resp.reason))
        for k, v in resp.getheaders():
            lines.append("%s: %s" % (k, "<withheld>" if k.lower() == "set-cookie" else v[:300]))
        lines.append("")
        lines.append("(body: %d bytes, sha256 %s)" % (len(body), hashlib.sha256(body).hexdigest()))
    return "\n".join(lines)


def probe(job, timeout=TIMEOUT):
    """One GET to an address and port with the given Host. None when nothing HTTP answers."""
    address, port, scheme = job["address"], int(job["port"]), job["scheme"]
    host = job.get("host")
    headers = request_headers(job)
    try:
        sock = socket.create_connection((address, port), timeout=timeout)
    except OSError:
        return None
    try:
        if scheme == "https":
            ctx = ssl.create_default_context()
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE      # fingerprinting; audit_tls judges TLS
            sock = ctx.wrap_socket(sock, server_hostname=host if host and not is_address(host) else None)
            conn = http.client.HTTPSConnection(address, port, timeout=timeout, context=ctx)
        else:
            conn = http.client.HTTPConnection(address, port, timeout=timeout)
        conn.sock = sock
        conn.putrequest("GET", job.get("path", "/"), skip_host=True, skip_accept_encoding=True)
        for k, v in headers.items():
            conn.putheader(k, v)
        conn.endheaders()
        resp = conn.getresponse()
        body = resp.read(MAX_BODY)
        text = body.decode("utf-8", "replace")
        title = TITLE.search(text)
        found = []
        for pattern in job.get("find") or []:
            m = re.search(pattern, text)
            found.append(m.group(0)[:40] if m else None)
        return {"scheme": scheme, "status": resp.status, "server": (resp.getheader("Server") or "").strip()[:120],
                "powered_by": (resp.getheader("X-Powered-By") or "")[:120],
                "location": (resp.getheader("Location") or "")[:300],
                "title": re.sub(r"\s+", " ", title.group(1)).strip()[:120] if title else "",
                "length": len(body), "body_sha256": hashlib.sha256(body).hexdigest(),
                "www_authenticate": (resp.getheader("WWW-Authenticate") or "")[:120],
                "headers": {k.lower(): v[:200] for k, v in resp.getheaders() if k.lower() in KEPT_HEADERS},
                "found": found, "contained": [needle in text for needle in job.get("contains") or []],
                "transcript": transcript(job, headers, resp, body)}
    except (OSError, ssl.SSLError, http.client.HTTPException, ValueError):
        return None
    finally:
        try:
            sock.close()
        except OSError:
            pass


def stops(job, result):
    """True when this answer ends the batch (see `stop` above)."""
    rule = job.get("stop") or {}
    if result is None:
        return bool(rule.get("on_no_answer"))
    if result["status"] in (rule.get("status_in") or []):
        return True
    if "status_not_in" in rule and result["status"] not in rule["status_not_in"]:
        return True
    return bool(rule.get("on_find") and any(result["found"]))


def run(jobs, send=probe, write=print):
    for index, job in enumerate(jobs):
        result = send(job)
        line = {"index": index, "answered": result is not None}
        if result is None:
            line["transcript"] = transcript(job, request_headers(job))
        else:
            line.update(result)
        write("AIRT_HTTP_RESULT " + json.dumps(line))
        if stops(job, result):
            break


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 1:
        print("usage: httpprobe.py JOBS.json", file=sys.stderr)
        return 2
    if argv[0] == "--version":
        print("httpprobe %s (Python %s)" % (VERSION, sys.version.split()[0]))
        return 0
    with open(argv[0], encoding="utf-8") as f:
        jobs = json.load(f)
    run(jobs)
    return 0


if __name__ == "__main__":
    sys.exit(main())
