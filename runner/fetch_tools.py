"""Image build helper (WITH_TOOLS=1): download the Linux toolbelt binaries from their official GitHub releases into
a folder, each verified against the checksums published with the release, exactly like `airt.toolbelt install`
(setup.ps1 -Toolbelt). It refuses any host outside GitHub's release hosts and writes nothing for a checksum
mismatch. The table and the verification mirror airt/toolbelt.py (tests/test_sealed_runner.py keeps them equal).

    python fetch_tools.py /opt/airt/tools [ffuf,nuclei,katana,dalfox]
"""
import hashlib
import io
import json
import re
import sys
import tarfile
import urllib.request
import zipfile
from pathlib import Path
from urllib.parse import urlsplit

# Every tool is fetched from one named release (never "latest"); scripts/gen_docs.py lists the tags in docs/TOOLS.md.
GITHUB_API = "https://api.github.com/repos/{repo}/releases/tags/{tag}"
ALLOWED_HOSTS = ("api.github.com", "github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com")
PLATFORM = "linux-amd64"
RELEASES = {
    "ffuf": {"repo": "ffuf/ffuf", "tag": "v2.3.0", "checksums": r"^ffuf_.*_checksums\.txt$",
             "assets": {"linux-amd64": r"_linux_amd64\.tar\.gz$"}},
    "nuclei": {"repo": "projectdiscovery/nuclei", "tag": "v3.11.1", "checksums": r"^nuclei_.*_checksums\.txt$",
               "assets": {"linux-amd64": r"_linux_amd64\.zip$"}},
    "katana": {"repo": "projectdiscovery/katana", "tag": "v1.9.0", "checksums": r"^katana-.*-checksums\.txt$",
               "assets": {"linux-amd64": r"_linux_amd64\.zip$"}},
    "dalfox": {"repo": "hahwul/dalfox", "tag": "v3.3.0", "checksums": r"^checksum\.txt$",
               "assets": {"linux-amd64": r"-linux-x86_64\.tar\.gz$"}},
}


def fetch(url):
    p = urlsplit(url)
    if p.scheme != "https" or (p.hostname or "") not in ALLOWED_HOSTS:
        raise ValueError(f"refusing to download from {url}: only https GitHub release hosts are allowed")
    req = urllib.request.Request(url, headers={"User-Agent": "airt-runner-build", "Accept": "*/*"})
    with urllib.request.urlopen(req, timeout=120) as r:
        return r.read()


def verify_checksum(data, checksums_text, filename):
    got = hashlib.sha256(data).hexdigest()
    for line in checksums_text.splitlines():
        m = re.match(r"^\s*([0-9a-fA-F]{64})\s+\*?(.+?)\s*$", line)
        if m and Path(m.group(2).replace("\\", "/")).name == filename:
            if m.group(1).lower() != got:
                raise ValueError(f"checksum mismatch for {filename}: published {m.group(1).lower()}, downloaded {got}")
            return got
    only = re.fullmatch(r"\s*([0-9a-fA-F]{64})\s*(\S*)\s*", checksums_text)
    if only and Path(only.group(2).replace("\\", "/")).name in ("", filename):
        if only.group(1).lower() != got:
            raise ValueError(f"checksum mismatch for {filename}: published {only.group(1).lower()}, downloaded {got}")
        return got
    raise ValueError(f"{filename} is not listed in the published checksums (or the digest does not match)")


def extract(data, name, binary, dest):
    dest.mkdir(parents=True, exist_ok=True)
    if name.endswith(".zip"):
        z = zipfile.ZipFile(io.BytesIO(data))
        for m in z.namelist():
            if Path(m).name == binary:
                out = dest / binary
                out.write_bytes(z.read(m))
                out.chmod(0o755)
                return out
    else:
        t = tarfile.open(fileobj=io.BytesIO(data), mode="r:gz")
        for m in t.getmembers():
            if m.isfile() and Path(m.name).name == binary:
                out = dest / binary
                out.write_bytes(t.extractfile(m).read())
                out.chmod(0o755)
                return out
    raise ValueError(f"{name} does not contain {binary}")


def install(tool, dest):
    spec = RELEASES[tool]
    url = GITHUB_API.format(repo=spec["repo"], tag=spec["tag"])
    print(f"  fetch {url}")
    rel = json.loads(fetch(url).decode("utf-8"))
    if rel.get("tag_name") != spec["tag"]:
        raise ValueError(f"{tool}: asked for release {spec['tag']}, the answer is {rel.get('tag_name')}")
    assets = {a["name"]: a["browser_download_url"] for a in rel.get("assets", [])}
    name = next((n for n in assets if re.search(spec["assets"][PLATFORM], n)), None)
    # A per-asset "<asset>.sha256" (dalfox v3) wins over a release-wide list that may omit the binaries.
    sums = (name + ".sha256") if name and (name + ".sha256") in assets else \
        next((n for n in assets if re.search(spec["checksums"], n)), None)
    if not name or not sums:
        raise ValueError(f"{tool}: release {rel.get('tag_name')} has no {PLATFORM} asset or no checksums file")
    print(f"  download {assets[name]}")
    blob = fetch(assets[name])
    print(f"  download {assets[sums]}")
    digest = verify_checksum(blob, fetch(assets[sums]).decode("utf-8", "replace"), name)
    out = extract(blob, name, tool, dest)
    print(f"  verified sha256 {digest[:16]}... -> {out}")


def main(argv):
    if not argv:
        print("usage: fetch_tools.py DEST [tool,tool]", file=sys.stderr)
        return 2
    dest = Path(argv[0])
    names = [x for x in (argv[1].split(",") if len(argv) > 1 else RELEASES) if x]
    failed = 0
    for n in names:
        print(f"{n}:")
        try:
            install(n, dest)
        except (ValueError, OSError) as e:
            failed += 1
            print(f"  REFUSED: {e}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
