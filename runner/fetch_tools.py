"""Image build helper (WITH_TOOLS=1): download the Linux toolbelt binaries from their official GitHub releases into
a folder, each checked against the SHA-256 committed in RELEASES, exactly like `airt.toolbelt install`
(setup.ps1 -Toolbelt). It downloads from github.com only and writes nothing for a file that is not the pinned one.
The table and the check mirror airt/toolbelt.py (tests/test_sealed_runner.py keeps them equal).

    python fetch_tools.py /opt/airt/tools [ffuf,nuclei,katana,dalfox]
"""
import hashlib
import io
import sys
import tarfile
import urllib.request
import zipfile
from pathlib import Path
from urllib.parse import urlsplit

# Every tool is one file of one named release (never "latest"), pinned by its SHA-256.
DOWNLOAD = "https://github.com/{repo}/releases/download/{tag}/{name}"
ALLOWED_HOSTS = ("github.com",)
PLATFORM = "linux-amd64"
RELEASES = {
    "ffuf": {"repo": "ffuf/ffuf", "tag": "v2.3.0", "assets": {
        "linux-amd64": ("ffuf_2.3.0_linux_amd64.tar.gz",
                        "b2a3c725fcb9da175159682f54d6e9149f2905b00d84d155e7efc5d599975ceb"),
    }},
    "nuclei": {"repo": "projectdiscovery/nuclei", "tag": "v3.11.1", "assets": {
        "linux-amd64": ("nuclei_3.11.1_linux_amd64.zip",
                        "ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6"),
    }},
    "katana": {"repo": "projectdiscovery/katana", "tag": "v1.9.0", "assets": {
        "linux-amd64": ("katana_1.9.0_linux_amd64.zip",
                        "143281b738bfc745469447930529c085ac84122cf5c94ed25ed54542f1a8f59f"),
    }},
    "dalfox": {"repo": "hahwul/dalfox", "tag": "v3.3.0", "assets": {
        "linux-amd64": ("dalfox-v3.3.0-linux-x86_64.tar.gz",
                        "7b6deb400cda5a100b7a8978e46ef974133df61e9ad1df5ed014c37093037a1c"),
    }},
}


def fetch(url):
    p = urlsplit(url)
    if p.scheme != "https" or (p.hostname or "") not in ALLOWED_HOSTS:
        raise ValueError(f"refusing to download from {url}: only https GitHub release hosts are allowed")
    req = urllib.request.Request(url, headers={"User-Agent": "airt-runner-build", "Accept": "*/*"})  # noqa: S310
    with urllib.request.urlopen(req, timeout=120) as r:  # noqa: S310
        return r.read()


def check_digest(data, name, pinned):
    got = hashlib.sha256(data).hexdigest()
    if got != pinned:
        raise ValueError(f"checksum mismatch for {name}: pinned {pinned}, downloaded {got}")
    return got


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
    name, pinned = spec["assets"][PLATFORM]
    url = DOWNLOAD.format(repo=spec["repo"], tag=spec["tag"], name=name)
    print(f"  download {url}")
    blob = fetch(url)
    digest = check_digest(blob, name, pinned)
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
