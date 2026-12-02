"""A single scanner API request. Never follow redirects or forward a scanner credential."""
import http.client
import json
import socket
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPException
from urllib.parse import urlsplit

from ..common import OpError


def get(addr, path, *, headers=None, timeout=0.5, limit=None):
    base = urlsplit(addr)
    if base.scheme not in ("http", "https") or not base.hostname or base.username is not None or base.query or base.fragment:
        raise OpError("invalid scanner API address", "bad_config")
    connection = http.client.HTTPSConnection if base.scheme == "https" else http.client.HTTPConnection
    conn = connection(base.hostname, base.port, timeout=timeout)
    try:
        conn.request("GET", base.path.rstrip("/") + path, headers=headers or {})
        response = conn.getresponse()
        return response.status, response.read(limit).decode("utf-8", errors="replace")
    finally:
        conn.close()


PORTS = (8080, 8081, 8090, 8888, 1337)      # where ZAP and Burp commonly listen
LOCAL = "127.0.0.1"


def identify(port: int, timeout: float = 0.5) -> dict | None:
    """Name the scanner tool listening on 127.0.0.1:<port>, or None if nothing answers there.
    Probes only; sends no scan and no credential."""
    try:
        socket.create_connection((LOCAL, port), timeout=timeout).close()
    except OSError:
        return None
    base = f"http://{LOCAL}:{port}"
    found = {"port": port, "tool": "unknown", "detail": f"something listens on :{port} (not ZAP or Burp)"}
    try:
        status, body = get(base, "/JSON/core/view/version/", timeout=timeout, limit=4096)
        try:
            data = json.loads(body)
        except ValueError:
            data = None
        if isinstance(data, dict) and data.get("version"):
            return {"port": port, "tool": "zap", "api_key_required": False,
                    "detail": f"ZAP {data['version']} found on :{port}, no API key needed"}
        if isinstance(data, dict) and (data.get("code") in ("bad_api_key", "illegal_parameter") or status in (401, 403)):
            return {"port": port, "tool": "zap", "api_key_required": True,
                    "detail": f"ZAP found on :{port}, API key required (set zap.apikey or AIRT_ZAP_APIKEY)"}
        if status == 400 or "api key" in body.lower():
            return {"port": port, "tool": "zap", "api_key_required": True, "possible": True,
                    "detail": f"possibly ZAP requiring an API key on :{port}: set zap.apikey or AIRT_ZAP_APIKEY"}
        status, body = get(base, "/", timeout=timeout, limit=8192)
        if "burp suite" in body.lower():
            return {"port": port, "tool": "burp_proxy",
                    "detail": f"Burp Suite proxy listener on :{port} (a proxy, not a scanner API)"}
        status, _ = get(base, "/v0.1/", timeout=timeout, limit=1024)
        if status in (200, 401, 403):
            return {"port": port, "tool": "burp_rest", "detail": f"Burp Pro REST API on :{port}"}
    except (OSError, HTTPException):
        pass
    return found


def probe_scanners(ports=None, timeout: float = 0.5) -> list[dict]:
    """identify() for every port, in parallel, so doctor stays fast."""
    ports = tuple(PORTS if ports is None else ports)
    with ThreadPoolExecutor(max_workers=len(ports) or 1) as pool:
        return [r for r in pool.map(lambda p: identify(p, timeout), ports) if r]
