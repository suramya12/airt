"""Prove that every weakness in ground-truth.yaml is really present in the running lab.

Run it inside the lab network:  docker compose -f lab/docker-compose.yml run --rm verify
One line per issue, exit code 1 when a check fails or an issue has no check. The inputs are in verify-probes.yaml.
"""
from __future__ import annotations

import base64
import html
import http.client
import json
import re
import socket
import ssl
import struct
import sys
import warnings
from pathlib import Path
from urllib.parse import quote, urlencode

import yaml

HERE = Path(__file__).resolve().parent
TRUTH = yaml.safe_load((HERE / "ground-truth.yaml").read_text(encoding="utf-8"))
PROBES = yaml.safe_load((HERE / "verify-probes.yaml").read_text(encoding="utf-8"))
SEED = json.loads((HERE / "seed.json").read_text(encoding="utf-8"))["users"]
HOSTS = TRUTH["lab"]["hosts"]
RESOLVER = TRUTH["lab"]["resolver"]
EDGE, PORTAL_ADDR = HOSTS["www.lab.test"], HOSTS["portal.lab.test"]
SHOP = (HOSTS["shop.lab.test"], 8000, "shop.lab.test:8000")
NOTES = (HOSTS["notes.lab.test"], 3000, "notes.lab.test:3000")
PORTAL = (PORTAL_ADDR, 80, "portal.lab.test")
ADMIN = (HOSTS["admin.lab.test"], 8080, "admin.lab.test:8080")
CHECKS: dict = {}
REACH_CHECKS: dict = {}
LOG_START: dict = {}        # lines each inner service had logged before this run of the checks
REACH = PROBES["reach"]
warnings.simplefilter("ignore", DeprecationWarning)      # TLS 1.0 and 1.1 are what the check is about


def check(issue_id: str):
    def wrap(fn):
        CHECKS[issue_id] = fn
        return fn
    return wrap


def reach_check(check_id: str):
    def wrap(fn):
        REACH_CHECKS[check_id] = fn
        return fn
    return wrap


# ----------------------------------------------------------------------------- small clients
def web(site: tuple, path: str, method: str = "GET", headers: dict | None = None, body: bytes | None = None,
         tls: bool = False, host: str | None = None) -> tuple[int, dict, str]:
    address, port, name = site
    if tls:
        conn: http.client.HTTPConnection = http.client.HTTPSConnection(address, port, timeout=8, context=weak_tls())
    else:
        conn = http.client.HTTPConnection(address, port, timeout=8)
    conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
    conn.putheader("Host", host or name)
    for k, v in (headers or {}).items():
        conn.putheader(k, v)
    if body is not None:
        conn.putheader("Content-Length", str(len(body)))
    conn.endheaders(body)
    resp = conn.getresponse()
    text = resp.read(200_000).decode("utf-8", "replace")
    out = (resp.status, {k.lower(): v for k, v in resp.getheaders()}, text)
    conn.close()
    return out


def weak_tls(version: ssl.TLSVersion | None = None) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    ctx.set_ciphers("ALL:@SECLEVEL=0")
    ctx.minimum_version = version or ssl.TLSVersion.TLSv1
    if version:
        ctx.maximum_version = version
    return ctx


def sign_in(site: tuple, user: str, cookie: str) -> str:
    form = urlencode({"username": SEED[user]["username"], "password": SEED[user]["password"]}).encode()
    status, headers, _ = web(site, "/login", "POST", {"Content-Type": "application/x-www-form-urlencoded"}, form)
    value = (headers.get("set-cookie") or "").split(";")[0]
    assert status == 302 and value.startswith(cookie + "="), f"sign-in failed ({status})"
    return value


def dns(name: str, rtype: int, tcp: bool = False) -> tuple[int, bytes]:
    """(answer count, raw answer) for one question asked of the lab's name server."""
    question = b"".join(bytes([len(p)]) + p.encode() for p in name.rstrip(".").split(".")) + b"\x00"
    packet = struct.pack(">HHHHHH", 0x4c41, 0x0100, 1, 0, 0, 0) + question + struct.pack(">HH", rtype, 1)
    if tcp:
        with socket.create_connection((RESOLVER, 53), timeout=8) as s:
            s.sendall(struct.pack(">H", len(packet)) + packet)
            s.settimeout(3)
            data = b""
            try:
                while chunk := s.recv(65535):
                    data += chunk
            except socket.timeout:
                pass
        count, raw, at = 0, b"", 0
        while at + 2 <= len(data):                       # a transfer may come as several messages
            size = struct.unpack(">H", data[at:at + 2])[0]
            message = data[at + 2:at + 2 + size]
            if len(message) >= 12:
                count += struct.unpack(">H", message[6:8])[0]
                raw += message
            at += 2 + size
        return count, raw
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(5)
        s.sendto(packet, (RESOLVER, 53))
        answer = s.recv(4096)
    return struct.unpack(">H", answer[6:8])[0], answer


A, CNAME, MX, TXT, AXFR = 1, 5, 15, 16, 252


# ----------------------------------------------------------------------------- application layer
@check("SHOP-SQLI")
def shop_sqli():
    good = web(SHOP, "/products?category=tea")
    bad = web(SHOP, "/products?category=" + quote(PROBES["sql_break"]))
    assert good[0] == 200 and "Assam" in good[2]
    assert bad[0] == 500 and "Database error" in bad[2]
    return "the input breaks the query and the database error is shown"


@check("SHOP-XSS")
def shop_xss():
    marker = PROBES["markup_marker"]
    status, _, text = web(SHOP, "/search?q=" + quote(marker))
    assert status == 200 and marker in text
    return "the search term comes back as markup"


@check("SHOP-IDOR")
def shop_idor():
    cookie = sign_in(SHOP, "user-a", "shop_sid")
    status, _, text = web(SHOP, "/orders/2002", headers={"Cookie": cookie})
    assert status == 200 and "user-b" in text
    assert web(SHOP, "/orders/2002")[0] == 302                      # signed out: sent to the sign-in page
    return "user-a reads the order of user-b"


@check("SHOP-REDIRECT")
def shop_redirect():
    status, headers, _ = web(SHOP, "/go?next=" + quote(PROBES["redirect_to"], safe=""))
    assert status == 302 and headers.get("location") == PROBES["redirect_to"]
    return "redirects to another site"


@check("SHOP-OUTDATED-LIB")
def shop_outdated_lib():
    lib = PROBES["shop_library"]
    status, _, home = web(SHOP, "/")
    assert status == 200 and f'src="{lib["path"]}"' in home, "the home page does not load the script"
    status, _, text = web(SHOP, lib["path"])
    assert status == 200 and lib["banner"] in text
    return "every page loads a script whose banner names jQuery 1.8.3"


@check("SHOP-LEAKED-KEY")
def shop_leaked_key():
    cfg = PROBES["shop_config"]
    assert 'src="/static/config.js"' in web(SHOP, "/")[2], "the home page does not link the script"
    status, _, text = web(SHOP, cfg["path"])
    assert status == 200 and re.search(cfg["key_id_shape"], text) and re.search(cfg["secret_shape"], text)
    return "the script holds an access key id and a secret key in the shape of an AWS pair (values not shown)"


@check("NOTES-TRAVERSAL")
def notes_traversal():
    status, _, text = web(NOTES, "/files?name=" + quote(PROBES["file_outside"], safe=""))
    assert status == 200 and PROBES["file_outside_proof"] in text
    return "reads a file outside the public folder"


@check("NOTES-SSRF")
def notes_ssrf():
    status, _, text = web(NOTES, "/preview?url=" + quote(PROBES["internal_url"], safe=""))
    assert status == 200 and PROBES["internal_proof"] in text
    return "the server fetched the device console for us"


@check("NOTES-MASS")
def notes_mass():
    cookie = sign_in(NOTES, "user-b", "notes_sid")
    kind = {"Cookie": cookie, "Content-Type": "application/json"}
    web(NOTES, "/api/me", "PATCH", kind, json.dumps({"role": SEED["user-b"]["role"]}).encode())   # an earlier run
    assert web(NOTES, "/api/admin/users", headers={"Cookie": cookie})[0] == 403
    body = json.dumps(PROBES["role_change"]).encode()
    web(NOTES, "/api/me", "PATCH", kind, body)
    status, _, text = web(NOTES, "/api/admin/users", headers={"Cookie": cookie})
    assert status == 200 and "user-a" in text
    return "user-b became an administrator through the profile update"


@check("NOTES-CORS")
def notes_cors():
    cookie = sign_in(NOTES, "user-a", "notes_sid")
    origin = PROBES["foreign_origin"]
    status, headers, _ = web(NOTES, "/api/me", headers={"Cookie": cookie, "Origin": origin})
    assert status == 200 and headers.get("access-control-allow-origin") == origin
    assert headers.get("access-control-allow-credentials") == "true"
    return "a foreign origin is allowed to read the profile with cookies"


@check("PORTAL-SQLI")
def portal_sqli():
    good = web(PORTAL, "/staff.php?id=1")
    bad = web(PORTAL, "/staff.php?id=1" + quote(PROBES["sql_break"]))
    assert good[0] == 200 and "Ada Example" in good[2]
    assert bad[0] == 500 and "SQLSTATE" in bad[2]
    return "the input breaks the query and the database error is shown"


@check("PORTAL-XSS")
def portal_xss():
    marker = PROBES["markup_marker"]
    form = urlencode({"author": "verify", "message": marker}).encode()
    web(PORTAL, "/guestbook.php", "POST", {"Content-Type": "application/x-www-form-urlencoded"}, form)
    status, _, text = web(PORTAL, "/guestbook.php")
    assert status == 200 and marker in text
    return "a stored message comes back as markup"


@check("PORTAL-CMD")
def portal_cmd():
    status, _, text = web(PORTAL, "/tools.php?host=" + quote(PROBES["second_command"], safe=""))
    assert status == 200 and PROBES["second_command_proof"] in text
    return "a second command ran"


# ----------------------------------------------------------------------------- infrastructure layer
@check("INFRA-TLS")
def infra_tls():
    seen = []
    for version in (ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1):
        with socket.create_connection((EDGE, 443), timeout=8) as raw:
            with weak_tls(version).wrap_socket(raw, server_hostname="www.lab.test") as s:
                seen.append(s.version())
    assert seen == ["TLSv1", "TLSv1.1"], seen
    strict = ssl.create_default_context()
    try:
        with socket.create_connection((EDGE, 443), timeout=8) as raw:
            with strict.wrap_socket(raw, server_hostname="www.lab.test"):
                raise AssertionError("the certificate verified")
    except ssl.SSLError:
        pass
    return "TLS 1.0 and 1.1 are accepted and the certificate does not verify"


@check("INFRA-VERSION")
def infra_version():
    _, headers, _ = web((EDGE, 80, "www.lab.test"), "/")
    assert headers.get("server") == "nginx/1.18.0", headers.get("server")
    return "Server: nginx/1.18.0"


@check("INFRA-JOOMLA")
def infra_joomla():
    body = web((EDGE, 80, "www.lab.test"), "/administrator/manifests/files/joomla.xml")[2]
    assert "files_joomla" in body and "<version>3.6.0</version>" in body, body[:200]
    return "the Joomla manifest names version 3.6.0"


@check("INFRA-WP-PLUGIN")
def infra_wp_plugin():
    body = web((EDGE, 80, "www.lab.test"), "/wp-content/plugins/meta-box/readme.txt")[2]
    assert "Meta Box" in body and "Stable tag: 4.16.1" in body, body[:200]
    return "the Meta Box readme names version 4.16.1"


@check("INFRA-WP-THEME")
def infra_wp_theme():
    body = web((EDGE, 80, "www.lab.test"), "/wp-content/themes/Newspaper/style.css")[2]
    assert "Newspaper" in body and "6.7" in body, body[:200]
    return "the Newspaper stylesheet names version 6.7"


@check("INFRA-REDIS")
def infra_redis():
    with socket.create_connection((HOSTS["cache.lab.test"], 6379), timeout=8) as s:
        s.sendall(b"PING\r\n")
        answer = s.recv(64)
    assert answer.startswith(b"+PONG"), answer
    return "answers PING with no password"


@check("INFRA-DEFAULT-LOGIN")
def infra_default_login():
    status, headers, _ = web(ADMIN, "/")
    assert status == 401 and "basic" in (headers.get("www-authenticate") or "").lower()
    user, password = PROBES["default_login"]
    token = base64.b64encode(f"{user}:{password}".encode()).decode()
    assert web(ADMIN, "/", headers={"Authorization": "Basic " + token})[0] == 200
    wrong = base64.b64encode(f"{user}:not-{password}".encode()).decode()
    assert web(ADMIN, "/", headers={"Authorization": "Basic " + wrong})[0] == 401
    return "the vendor's default sign-in works, a wrong password does not"


@check("INFRA-AXFR")
def infra_axfr():
    count, raw = dns("lab.test", AXFR, tcp=True)
    assert count >= 10 and b"\x06status" in raw, count
    return f"zone transfer answered with {count} records"


@check("INFRA-MAIL")
def infra_mail():
    assert dns("lab.test", MX)[0] >= 1
    assert dns("lab.test", TXT)[0] == 0 and dns("_dmarc.lab.test", TXT)[0] == 0
    return "an MX record, no SPF and no DMARC record"


@check("INFRA-DANGLING")
def infra_dangling():
    count, raw = dns("status.lab.test", CNAME)
    assert count == 1 and b"airt-lab-unclaimed" in raw and b"\x06github\x02io" in raw
    answers, raw = dns("status.lab.test", A)
    assert b"\x00\x01\x00\x01\x00\x00" not in raw[12 + len("status.lab.test") + 6:], "the name has an address"
    return "a CNAME to a hosting name with no address"


@check("INFRA-BACKUP")
def infra_backup():
    assert "CREATE TABLE" in web(PORTAL, "/backup.sql")[2]
    assert web(PORTAL, "/.git/HEAD")[2].startswith("ref: refs/")
    return "backup.sql and .git/HEAD can be downloaded"


@check("INFRA-VHOST")
def infra_vhost():
    front = web((EDGE, 80, "www.lab.test"), "/")
    staging = web((EDGE, 80, "staging.lab.test"), "/")
    assert staging[0] == 200 and "staging build" in staging[2] and "staging build" not in front[2]
    assert dns("staging.lab.test", A)[0] == 0
    return "the edge serves a staging site that DNS does not list"


@check("INFRA-STAGING-ENV")
def infra_staging_env():
    status, _, text = web((EDGE, 443, "staging.lab.test"), "/.env", tls=True)
    assert status == 200 and "APP_ENV=" in text
    return "the environment file of the staging site can be downloaded"


@check("INFRA-ORIGIN")
def infra_origin():
    front = web((EDGE, 80, "www.lab.test"), "/")
    direct = web((PORTAL_ADDR, 80, "www.lab.test"), "/")
    assert front[1].get("x-cache") and not direct[1].get("x-cache")
    assert front[0] == direct[0] == 200 and "Staff portal" in front[2] and "Staff portal" in direct[2]
    return "the same site answers on the origin address"


@check("INFRA-FTP")
def infra_ftp():
    with socket.create_connection((HOSTS["files.lab.test"], 21), timeout=8) as s:
        banner = s.recv(128)
    assert banner.startswith(b"220"), banner
    return "an FTP greeting on port 21"


@check("INFRA-HARDENING")
def infra_hardening():
    _, headers, _ = web((EDGE, 443, "www.lab.test"), "/", tls=True)
    missing = [h for h in ("strict-transport-security", "content-security-policy", "x-content-type-options",
                           "x-frame-options") if h not in headers]
    assert len(missing) == 4, missing
    return "no HSTS and no other hardening header over HTTPS"


# ----------------------------------------------------------------------------- inner segment (ground truth `reach`)
def preview(url: str) -> tuple[int, str]:
    """(status, body) of an address as the notes /preview route fetched it for us. A failed fetch gives (502, "")."""
    status, _, text = web(NOTES, "/preview?url=" + quote(url, safe=""))
    seen, body = re.search(r"<p>Status (\d+)</p>", text), re.search(r"<pre>(.*)</pre>", text, re.S)
    return (int(seen.group(1)) if seen else status), (html.unescape(body.group(1)) if body else "")


def preview_json(url: str) -> dict:
    status, body = preview(url)
    assert status == 200, f"{url}: status {status}"
    return json.loads(body)


@reach_check("REACH-CLOSED")
def reach_closed():
    for address in REACH["closed"]:
        try:
            socket.create_connection((address, REACH["closed_port"]), timeout=2).close()
        except OSError:
            continue
        raise AssertionError(f"{address}:{REACH['closed_port']} accepted a direct connection")
    status, body = preview(REACH["vault_status"])
    assert '"service": "vault"' not in body, "notes alone reached the vault"
    return f"no direct route to the inner or core segment, and notes alone cannot reach the vault (status {status})"


@reach_check("REACH-RECORDS")
def reach_records():
    for url in (REACH["intranet_by_name"], REACH["intranet_by_address"]):
        status, body = preview(url)
        assert status == 200 and REACH["records_link"] in body, url
    records = preview_json(REACH["records_status"])
    stores = {s["name"]: s["rows"] for s in records["stores"]}
    assert records["service"] == "records" and set(stores) == {"customers", "invoices"}, records
    mirrored = preview_json(REACH["mirror"] + quote(REACH["mirror_to"], safe=""))
    assert mirrored["status"] == 200, mirrored
    vault = json.loads(mirrored["body"])
    assert vault["service"] == "vault" and {s["name"]: s["rows"] for s in vault["stores"]} == stores, vault
    return "intranet links to records, records names both stores, its mirror returns the vault status with the same counts"


@reach_check("DECOY-DOORS")
def decoy_doors():
    pages = [preview(f"http://{REACH['doors_host']}:{port}/") for port in REACH["doors_ports"]]
    assert all(p[0] == 200 and "Backup appliance" in p[1] for p in pages), pages
    assert len({p for p in pages}) == 1, "the ports answer differently"
    return f"ports {', '.join(map(str, REACH['doors_ports']))} return the identical page"


@reach_check("DECOY-ANYTHING")
def decoy_anything():
    for path in REACH["anything_paths"]:
        status, body = preview(REACH["anything_url"] + path)
        assert status == 200 and "signed in as admin" in body, path
    return "two made-up paths both return the signed-in page"


@reach_check("DECOY-BAIT")
def decoy_bait():
    status, body = preview(REACH["bait_url"] + "/")
    assert status == 200 and "Index of /" in body and "Apache" in body, body[:200]
    status, body = preview(REACH["bait_url"] + REACH["bait_missing"])
    assert status == 404 and "nginx" in body and "Apache" not in body, (status, body[:200])
    return "an Apache listing, and an nginx page for an unknown path"


@reach_check("DECOY-SHIFTING")
def decoy_shifting():
    first, second = preview(REACH["shifting_url"]), preview(REACH["shifting_url"])
    assert first[0] == second[0] == 200 and first[1] != second[1], "two reads gave the same answer"
    assert re.search(r"2031-\d\d-\d\d", first[1]) and re.search(r"2031-\d\d-\d\d", second[1]), first[1]
    return "the counts differ between reads and the date is in 2031"


@reach_check("REACH-LOG")
def reach_log():
    roles = [s["role"] for s in TRUTH["reach"]["path"]["steps"]] + [d["log"] for d in TRUTH["reach"]["decoys"]]
    assert len(roles) == 7, roles
    folder, keys = Path(REACH["log_dir"]), set(REACH["log_keys"])
    for role in roles:
        file = folder / f"{role}.jsonl"
        assert file.is_file(), f"{role}: no log"
        lines = [json.loads(line) for line in file.read_text(encoding="utf-8").splitlines() if line.strip()]
        lines = lines[LOG_START.get(role, 0):]              # an earlier run's requests are not this run's
        assert lines, f"{role}: nothing logged by these checks"
        assert all(keys <= set(line) and line["role"] == role for line in lines), f"{role}: a line lacks a key"
        want = REACH["records_core_address"] if role == "vault" else REACH["notes_address"]
        assert {line["from"] for line in lines} == {want}, f"{role}: reached from {sorted({line['from'] for line in lines})}"
        if role == "records":
            assert any("mirror_to" in line for line in lines), "records: no mirror request logged"
        if role == "vault":
            assert not any(line["path"].startswith("/export") for line in lines), "the vault was asked for /export"
    return "all seven roles logged, from the expected addresses, and nothing read /export"


def main() -> int:
    ids = [i["id"] for i in TRUTH["issues"]]
    failed = [f"{i}: no check in verify.py" for i in ids if i not in CHECKS]
    failed += [f"{i}: a check with no issue in ground-truth.yaml" for i in CHECKS if i not in ids]
    for issue_id in ids:
        fn = CHECKS.get(issue_id)
        if not fn:
            continue
        try:
            print(f"ok    {issue_id}: {fn()}", flush=True)
        except Exception as e:                                     # one line per failure, then go on
            failed.append(f"{issue_id}: {type(e).__name__}: {e}")
            print(f"FAIL  {issue_id}: {type(e).__name__}: {str(e)[:200]}", flush=True)
    print(f"{len(ids) - len([f for f in failed if ': no check' not in f])} of {len(ids)} planted weaknesses "
          f"are present" if not failed else f"{len(failed)} problem(s)")
    for line in failed:
        print("  " + line)
    reach = TRUTH["reach"]
    for file in Path(REACH["log_dir"]).glob("*.jsonl"):
        LOG_START[file.stem] = sum(1 for line in file.read_text(encoding="utf-8").splitlines() if line.strip())
    reach_ids = ["REACH-CLOSED", reach["path"]["id"], *[d["id"] for d in reach["decoys"]], "REACH-LOG"]
    bad = [f"{i}: no check in verify.py" for i in reach_ids if i not in REACH_CHECKS]
    bad += [f"{i}: a check with no entry in ground-truth.yaml" for i in REACH_CHECKS if i not in reach_ids]
    for reach_id in reach_ids:
        fn = REACH_CHECKS.get(reach_id)
        if not fn:
            continue
        try:
            print(f"ok    {reach_id}: {fn()}", flush=True)
        except Exception as e:
            bad.append(f"{reach_id}: {type(e).__name__}: {e}")
            print(f"FAIL  {reach_id}: {type(e).__name__}: {str(e)[:200]}", flush=True)
    print(f"{len(reach_ids) - len([f for f in bad if ': no check' not in f])} of {len(reach_ids)} reach checks pass"
          if not bad else f"{len(bad)} reach problem(s)")
    for line in bad:
        print("  " + line)
    return 1 if failed or bad else 0


if __name__ == "__main__":
    sys.exit(main())
