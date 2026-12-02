"""AIRT sealed-runner self-test probe (runs inside the container; standard library only).

    probe.py tcp HOST PORT    try a direct TCP connection (no proxy); prints whether it connected
    probe.py http URL         GET URL through the proxy in HTTP_PROXY, no redirects; prints the status and the
                              X-AIRT-Blocked header (TLS is not verified: only the proxy's answer matters here)

The last line of output is always `AIRT_PROBE_RESULT {json}`; AIRT trusts no other output and treats a missing line
as a failed check.
"""
import json
import os
import socket
import ssl
import sys
import urllib.error
import urllib.request


def out(**kw):
    print("AIRT_PROBE_RESULT " + json.dumps(kw))


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def main():
    kind = sys.argv[1] if len(sys.argv) > 1 else ""
    if kind == "tcp" and len(sys.argv) == 4:
        try:
            socket.create_connection((sys.argv[2], int(sys.argv[3])), timeout=5).close()
            out(connected=True)
        except OSError as e:
            out(connected=False, error=type(e).__name__)
        return
    if kind == "http" and len(sys.argv) == 3:
        proxy = os.environ.get("HTTP_PROXY", "")
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy, "https": proxy}),
                                             urllib.request.HTTPSHandler(context=ctx), NoRedirect)
        try:
            r = opener.open(sys.argv[2], timeout=20)
            out(status=r.status, blocked=r.headers.get("X-AIRT-Blocked"))
        except urllib.error.HTTPError as e:
            out(status=e.code, blocked=e.headers.get("X-AIRT-Blocked"))
        except Exception as e:                                  # noqa: BLE001 - any failure is a failed check
            out(status=0, blocked=None, error=type(e).__name__)
        return
    out(error="usage: probe.py tcp HOST PORT | http URL")
    sys.exit(2)


if __name__ == "__main__":
    main()
