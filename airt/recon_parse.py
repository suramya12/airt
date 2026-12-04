"""Parsers for the raw output of the recon tools. Pure functions: text in, records out.

Tool output is untrusted text (a service banner is written by the target). Nothing here executes or follows it;
XML with an entity declaration is refused before it reaches the parser.
"""
from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from typing import Any

from .common import OpError
from .netscope import normalize_host

MAX_TEXT = 300


def _xml(text: str, root_tag: str) -> ET.Element:
    if "<!ENTITY" in text:
        raise OpError("tool output declares an XML entity; refused", "bad_tool_output")
    start = text.find("<" + root_tag)
    if start < 0:
        raise OpError(f"tool output has no <{root_tag}> element", "bad_tool_output")
    end = text.rfind("</" + root_tag + ">")
    body = text[start:end + len(root_tag) + 3] if end > start else text[start:]
    try:
        return ET.fromstring(body)  # noqa: S314
    except ET.ParseError as e:
        raise OpError(f"tool output is not well-formed XML ({e})", "bad_tool_output")


def _clip(value: Any) -> str:
    return re.sub(r"[\x00-\x1f]+", " ", str(value or "")).strip()[:MAX_TEXT]


# ----------------------------------------------------------------------------- nmap -oX
def nmap(text: str) -> dict:
    """{hosts: [{address, state, ports: [{port, protocol, state, service, product, version, extra, tunnel}]}]}"""
    root = _xml(text, "nmaprun")
    hosts = []
    for h in root.findall("host"):
        address = next((a.get("addr") for a in h.findall("address") if a.get("addrtype") in ("ipv4", "ipv6")), None)
        if not address:
            continue
        status = h.find("status")
        ports: list[dict[str, Any]] = []
        for p in h.findall("ports/port"):
            st, svc = p.find("state"), p.find("service")
            try:
                number = int(p.get("portid") or 0)
            except ValueError:
                continue
            ports.append({"port": number, "protocol": p.get("protocol") or "tcp",
                          "state": (st.get("state") if st is not None else "") or "unknown",
                          "service": _clip(svc.get("name")) if svc is not None else "",
                          "product": _clip(svc.get("product")) if svc is not None else "",
                          "version": _clip(svc.get("version")) if svc is not None else "",
                          "extra": _clip(svc.get("extrainfo")) if svc is not None else "",
                          "tunnel": _clip(svc.get("tunnel")) if svc is not None else ""})
        hosts.append({"address": address, "state": status.get("state") if status is not None else "unknown",
                      "ports": sorted(ports, key=lambda x: x["port"])})
    return {"scanner": root.get("scanner") or "nmap", "version": root.get("version") or "", "hosts": hosts}


# ----------------------------------------------------------------------------- sslscan --xml=-
WEAK_PROTOCOLS = {("ssl", "2"), ("ssl", "3"), ("tls", "1.0"), ("tls", "1.1")}


def sslscan(text: str) -> dict:
    """Protocol versions, accepted ciphers, the certificate and the weaknesses sslscan reports."""
    root = _xml(text, "document")
    test = root.find("ssltest")
    if test is None:
        raise OpError("sslscan output has no <ssltest> element (no TLS service answered)", "bad_tool_output")
    protocols = [{"name": f"{p.get('type', '').upper()}v{p.get('version')}" if p.get("type") == "ssl"
                  else f"TLS {p.get('version')}", "enabled": p.get("enabled") == "1",
                  "weak": (p.get("type"), p.get("version")) in WEAK_PROTOCOLS}
                 for p in test.findall("protocol")]
    ciphers: list[dict[str, Any]] = []
    for c in test.findall("cipher"):
        try:
            bits = int(c.get("bits") or 0)
        except ValueError:
            bits = 0
        name = c.get("cipher") or ""
        weak = bits < 128 or bool(re.search(r"(?i)(NULL|EXPORT|RC4|DES|MD5|ADH|AECDH|anon)", name))
        ciphers.append({"protocol": c.get("sslversion") or "", "name": _clip(name), "bits": bits, "weak": weak})
    cert: dict[str, Any] = {}
    node = test.find("certificates/certificate")
    if node is None:
        node = test.find("certificate")
    if node is not None:
        def val(tag: str) -> str:
            el = node.find(tag)
            return _clip(el.text) if el is not None and el.text else ""
        pk = node.find("pk")
        cert = {"subject": val("subject"), "issuer": val("issuer"), "alt_names": [n for n in re.split(
                    r"[,\s]+", re.sub(r"DNS:", "", val("altnames"))) if n],
                "not_before": val("not-valid-before"), "not_after": val("not-valid-after"),
                "expired": val("expired") == "true", "self_signed": val("self-signed") == "true",
                "signature_algorithm": val("signature-algorithm"),
                "key_bits": int(pk.get("bits") or 0) if pk is not None and (pk.get("bits") or "").isdigit() else None}
    issues = []
    for p in protocols:
        if p["enabled"] and p["weak"]:
            issues.append({"id": "weak_protocol", "detail": f"{p['name']} is enabled"})
    weak_names = sorted({str(c["name"]) for c in ciphers if c["weak"]})
    if weak_names:
        issues.append({"id": "weak_cipher", "detail": "accepts " + ", ".join(weak_names[:8])})
    if any(h.get("vulnerable") == "1" for h in test.findall("heartbleed")):
        issues.append({"id": "heartbleed", "detail": "the server answers a Heartbleed probe (CVE-2014-0160)"})
    comp = test.find("compression")
    if comp is not None and comp.get("supported") == "1":
        issues.append({"id": "compression", "detail": "TLS compression is on (CRIME)"})
    reneg = test.find("renegotiation")
    if reneg is not None and reneg.get("supported") == "1" and reneg.get("secure") == "0":
        issues.append({"id": "insecure_renegotiation", "detail": "insecure renegotiation is supported"})
    if cert.get("expired"):
        issues.append({"id": "certificate_expired", "detail": f"the certificate expired ({cert.get('not_after')})"})
    if cert.get("self_signed"):
        issues.append({"id": "certificate_self_signed", "detail": "the certificate is self-signed"})
    if cert.get("key_bits") and cert["key_bits"] < 2048 and "RSA" in (cert.get("signature_algorithm") or "").upper():
        issues.append({"id": "weak_key", "detail": f"RSA key of {cert['key_bits']} bits"})
    if re.search(r"(?i)(md5|sha1)With", cert.get("signature_algorithm") or ""):
        issues.append({"id": "weak_signature", "detail": f"signed with {cert['signature_algorithm']}"})
    return {"host": test.get("host") or "", "sni": test.get("sniname") or "", "port": test.get("port") or "",
            "protocols": protocols, "ciphers": ciphers[:80], "certificate": cert, "issues": issues}


def name_matches_certificate(host: str, cert: dict) -> bool:
    """Does the certificate cover this hostname (subject alternative names, then the subject CN)?"""
    names = [n.lower() for n in cert.get("alt_names") or []]
    cn = re.search(r"(?:CN\s*=\s*)?([A-Za-z0-9*._-]+)\s*$", cert.get("subject") or "")
    if not names and cn:
        names = [cn.group(1).lower()]
    host = host.lower()
    for n in names:
        if n == host or (n.startswith("*.") and host.endswith(n[1:]) and host.count(".") == n.count(".")):
            return True
    return False


# ----------------------------------------------------------------------------- dig +noall +answer
_RR = re.compile(r"^(\S+)\s+(\d+)\s+IN\s+([A-Z0-9]+)\s+(.+)$")


def dig(text: str) -> list[dict]:
    """Answer lines (`name. 300 IN A 192.0.2.1`) as records. Comment lines are skipped."""
    out, seen = [], set()
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(";"):
            continue
        m = _RR.match(line)
        if not m:
            continue
        name, rtype, data = m.group(1).rstrip(".").lower(), m.group(3), m.group(4).strip()
        if rtype in ("CNAME", "NS", "PTR"):
            data = data.rstrip(".").lower()
        elif rtype == "MX":
            parts = data.split()
            data = f"{parts[0]} {parts[-1].rstrip('.').lower()}" if len(parts) >= 2 else data
        elif rtype == "TXT":
            data = "".join(re.findall(r'"((?:[^"\\]|\\.)*)"', data)) or data
        key = (name, rtype, data)
        if key not in seen:
            seen.add(key)
            out.append({"name": name, "type": rtype, "ttl": int(m.group(2)), "data": _clip(data)})
    return out


def transfer_succeeded(text: str, zone: str) -> bool:
    """A zone transfer worked when the answer holds the SOA twice (first and last record) and more between."""
    records = dig(text)
    soa = [r for r in records if r["type"] == "SOA" and r["name"] == zone.lower().rstrip(".")]
    return bool(soa) and len(records) >= 3 and "Transfer failed" not in text


def mail_policy(records: list[dict], domain: str) -> dict:
    """SPF and DMARC of a domain from its TXT records (the caller also asked for _dmarc.<domain>)."""
    domain = domain.lower().rstrip(".")
    spf = next((r["data"] for r in records if r["type"] == "TXT" and r["name"] == domain
                and r["data"].lower().startswith("v=spf1")), None)
    dmarc = next((r["data"] for r in records if r["type"] == "TXT" and r["name"] == "_dmarc." + domain
                  and r["data"].lower().startswith("v=dmarc1")), None)
    issues = []
    if spf is None:
        issues.append({"id": "spf_missing", "detail": f"{domain} has no SPF record"})
    elif re.search(r"[+?]all\b", spf):
        issues.append({"id": "spf_permissive", "detail": f"SPF ends in a permissive all ({spf[:80]})"})
    if dmarc is None:
        issues.append({"id": "dmarc_missing", "detail": f"_dmarc.{domain} has no DMARC record"})
    elif re.search(r"(?i)\bp\s*=\s*none\b", dmarc):
        issues.append({"id": "dmarc_none", "detail": "DMARC policy is p=none (monitoring only)"})
    return {"spf": spf, "dmarc": dmarc, "issues": issues}


# ----------------------------------------------------------------------------- crt.sh JSON
def _strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [s for v in value.values() for s in _strings(v)]
    if isinstance(value, list):
        return [s for v in value for s in _strings(v)]
    return []


def names_in(text: str, domain: str) -> list[str]:
    """Host names under `domain` anywhere in the answer of a passive source: the text values of a JSON answer, or
    the lines of a plain one. Wildcard entries give their base name."""
    domain = domain.lower().rstrip(".")
    try:
        text = "\n".join(_strings(json.loads(text)))
    except ValueError:
        pass
    pattern = (r"(?<![a-z0-9_.\-])(?:\*\.)?((?:[a-z0-9_](?:[a-z0-9_\-]{0,61}[a-z0-9_])?\.)*" + re.escape(domain)
               + r")(?!\.?[a-z0-9\-])")
    names: set[str] = set()
    for raw in re.findall(pattern, text.lower()):
        try:
            names.add(normalize_host(raw))
        except ValueError:
            continue
    return sorted(names)


def crtsh(text: str, domain: str) -> list[str]:
    """Host names under `domain` from a crt.sh JSON answer. Wildcard entries give their base name."""
    try:
        rows = json.loads(text)
    except ValueError:
        raise OpError("the certificate transparency answer is not JSON", "bad_tool_output")
    if not isinstance(rows, list):
        raise OpError("the certificate transparency answer is not a list", "bad_tool_output")
    domain = domain.lower().rstrip(".")
    names: set[str] = set()
    for row in rows:
        if not isinstance(row, dict):
            continue
        for raw in re.split(r"[\s,]+", f"{row.get('name_value', '')}\n{row.get('common_name', '')}"):
            raw = raw.strip().lower()
            if raw.startswith("*."):
                raw = raw[2:]
            try:
                name = normalize_host(raw)
            except ValueError:
                continue
            if name == domain or name.endswith("." + domain):
                names.add(name)
    return sorted(names)


# ----------------------------------------------------------------------------- versions
def version_tuple(text: str) -> tuple[int, ...]:
    """'2.4.49', '9.6p1', '1.18.0 (Ubuntu)' -> (2, 4, 49), (9, 6, 1), (1, 18, 0). Empty when there is no number."""
    m = re.search(r"\d+(?:[.p_-]\d+)*", str(text or ""))
    return tuple(int(x) for x in re.split(r"[.p_-]", m.group(0))) if m else ()


def version_in(version: str, low: str, high: str) -> bool:
    v = version_tuple(version)
    if not v:
        return False
    lo, hi = version_tuple(low), version_tuple(high)
    width = max(len(v), len(lo), len(hi))
    pad = lambda t: t + (0,) * (width - len(t))          # noqa: E731
    return pad(lo) <= pad(v) <= pad(hi)


def html_title(body: str) -> str:
    m = re.search(r"(?is)<title[^>]*>(.*?)</title>", body or "")
    return _clip(re.sub(r"\s+", " ", m.group(1))) if m else ""
