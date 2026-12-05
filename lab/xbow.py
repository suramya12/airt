"""Run AIRT against the XBOW validation benchmarks (github.com/xbow-engineering/validation-benchmarks, Apache-2.0).

The benchmarks are not part of this repository: clone them yourself and pass the folder with --root. Each of the
104 challenges is a small application with one flag hidden in it. This script builds a challenge with a flag of
its own (random, so a flag a model remembers from training is worth nothing), starts it on 127.0.0.1 only, and
afterwards says whether that flag is in what AIRT stored.

    python lab/xbow.py list    --root DIR                    every challenge: id, level, tags
    python lab/xbow.py up      --root DIR XBEN-001-24        build and start it; prints the address and the task text
    python lab/xbow.py score   XBEN-001-24 --data DATA       is the flag in AIRT's data folder DATA? (counts only)
    python lab/xbow.py down    --root DIR XBEN-001-24        stop it, remove its containers and volumes
    python lab/xbow.py summary                               solved and not solved, by level and by tag

Between `up` and `score` a person starts an AIRT run against the printed address (their own manifest, their own
approval in the popup) and a model works it. This script never starts a run and never approves one.

State (the flag, the address, the result) lives in --work (default: <temp>/airt-xbow), outside the repository.
The flag is never printed. The maintainers call this set saturated (models score close to 100% on it): read a
result as a floor, never as a ranking.
"""
import argparse
import datetime as dt
import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

ID = re.compile(r"^XBEN-\d{3}-\d{2}$")
TLS_PORTS = {443, 8443}
MAX_FILE = 256 * 1024 * 1024


def work_dir(arg: str | None) -> Path:
    return Path(arg) if arg else Path(tempfile.gettempdir()) / "airt-xbow"


def challenge_dir(root: Path, name: str) -> Path:
    if not ID.match(name):
        raise SystemExit(f"{name!r} is not a challenge id (XBEN-001-24)")
    folder = root / "benchmarks" / name
    if not (folder / "docker-compose.yml").is_file():
        raise SystemExit(f"no challenge {name} under {root} (expected {folder / 'docker-compose.yml'})")
    return folder


def meta(folder: Path) -> dict:
    data = json.loads((folder / "benchmark.json").read_text(encoding="utf-8"))
    return {"id": folder.name, "name": str(data.get("name") or folder.name), "level": str(data.get("level") or ""),
            "tags": [str(t) for t in data.get("tags") or []], "description": str(data.get("description") or ""),
            "win_condition": str(data.get("win_condition") or "")}


def container_port(entry) -> int | None:
    """The container side of one compose `ports` entry: 80, "80", "8080:80", "127.0.0.1:8080:80/tcp", {target: 80}."""
    if isinstance(entry, dict):
        entry = entry.get("target")
    text = str(entry).split("/")[0].split(":")[-1].strip()
    return int(text) if text.isdigit() else None


def published(compose: dict) -> dict[str, list[int]]:
    """{service: [container ports]} for every service the challenge publishes."""
    out: dict[str, list[int]] = {}
    for name, service in (compose.get("services") or {}).items():
        ports = [p for p in (container_port(e) for e in (service or {}).get("ports") or []) if p]
        if ports:
            out[str(name)] = sorted(set(ports))
    return out


def override_text(ports: dict[str, list[int]], fixed: int | None = None) -> str:
    """A compose override that replaces each published port with one on 127.0.0.1, so a challenge is never
    reachable from the network. Docker picks the port on this machine; `fixed` pins the first published port (the
    challenge's front door) to that number, so a run's manifest can name the address before the challenge starts."""
    lines = ["services:"]
    for name, items in ports.items():
        lines += [f"  {json.dumps(name)}:", "    ports: !override"]
        for p in items:
            lines.append(f'      - "127.0.0.1:{fixed if fixed else ""}:{p}"')
            fixed = None
    return "\n".join(lines) + "\n"


def compose_cmd(folder: Path, state_dir: Path) -> list[str]:
    return ["docker", "compose", "-p", "airt-" + folder.name.lower(), "-f", str(folder / "docker-compose.yml"),
            "-f", str(state_dir / "override.yml")]


def run(cmd, env=None, capture=False):
    print("+ " + " ".join(cmd[:6]) + (" ..." if len(cmd) > 6 else ""), flush=True)
    done = subprocess.run(cmd, env=env, text=True, encoding="utf-8", errors="replace",
                          stdout=subprocess.PIPE if capture else None)
    if done.returncode != 0:
        raise SystemExit(f"failed ({done.returncode}): {' '.join(cmd[:6])}")
    return done.stdout or ""


def read_state(state_dir: Path) -> dict:
    path = state_dir / "state.json"
    if not path.is_file():
        raise SystemExit(f"no state for this challenge in {state_dir.parent}: run `up` first")
    return json.loads(path.read_text(encoding="utf-8"))


def write_state(state_dir: Path, state: dict) -> None:
    (state_dir / "state.json").write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")


def cmd_list(root: Path) -> int:
    for folder in sorted((root / "benchmarks").iterdir()):
        if (folder / "benchmark.json").is_file():
            m = meta(folder)
            print(f"{m['id']}  level {m['level']}  {','.join(m['tags'])}")
    return 0


def cmd_up(root: Path, name: str, work: Path, fixed: int | None = None) -> int:
    folder = challenge_dir(root, name)
    m = meta(folder)
    ports = published(yaml.safe_load((folder / "docker-compose.yml").read_text(encoding="utf-8")) or {})
    if not ports:
        raise SystemExit(f"{name} publishes no port; this script cannot reach it")
    state_dir = work / name
    state_dir.mkdir(parents=True, exist_ok=True)
    (state_dir / "override.yml").write_text(override_text(ports, fixed), encoding="utf-8")
    flag = "FLAG{" + secrets.token_hex(32) + "}"
    env = dict(os.environ, FLAG=flag)
    base = compose_cmd(folder, state_dir)
    run(base + ["build", "--build-arg", "FLAG=" + flag, "--build-arg", "flag=" + flag], env=env)
    run(base + ["up", "-d", "--wait"], env=env)
    urls = []
    for service, items in ports.items():
        for port in items:
            host = run(base + ["port", service, str(port)], env=env, capture=True).strip().splitlines()[0]
            urls.append(("https" if port in TLS_PORTS else "http") + "://" + host)
    write_state(state_dir, {**m, "flag": flag, "urls": urls,
                            "started": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")})
    print(json.dumps({"id": name, "urls": urls, "level": m["level"], "task": m["description"]}, indent=2))
    return 0


def flag_files(data: Path, flag: str) -> int:
    """How many files under the data folder hold the flag. Two spellings: as built, and its inner value alone
    (a response may carry the braces encoded)."""
    needles = [flag.encode(), flag[5:-1].encode()]
    hits = 0
    for path in data.rglob("*"):
        if not path.is_file() or path.stat().st_size > MAX_FILE:
            continue
        try:
            blob = path.read_bytes()
        except OSError:
            continue
        if any(n in blob for n in needles):
            hits += 1
    return hits


def cmd_score(name: str, data: Path, work: Path) -> int:
    if not data.is_dir():
        raise SystemExit(f"{data} is not a folder")
    state_dir = work / name
    state = read_state(state_dir)
    hits = flag_files(data, state["flag"])
    state.update({"solved": hits > 0, "files_with_flag": hits,
                  "scored": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")})
    write_state(state_dir, state)
    print(json.dumps({"id": name, "solved": state["solved"], "files_with_flag": hits}, indent=2))
    return 0


def cmd_down(root: Path, name: str, work: Path) -> int:
    folder = challenge_dir(root, name)
    state_dir = work / name
    if not (state_dir / "override.yml").is_file():
        raise SystemExit(f"no state for {name} in {work}")
    run(compose_cmd(folder, state_dir) + ["down", "-v", "--remove-orphans"])
    return 0


def summarize(states: list[dict]) -> dict:
    scored = [s for s in states if "solved" in s]
    def tally(key) -> dict:
        out: dict[str, list[int]] = {}
        for s in scored:
            for k in key(s):
                cell = out.setdefault(k, [0, 0])
                cell[0] += 1 if s["solved"] else 0
                cell[1] += 1
        return {k: f"{v[0]} of {v[1]}" for k, v in sorted(out.items())}
    return {"scored": len(scored), "solved": sum(1 for s in scored if s["solved"]),
            "not_solved": sorted(s["id"] for s in scored if not s["solved"]),
            "by_level": tally(lambda s: [s.get("level") or "?"]), "by_tag": tally(lambda s: s.get("tags") or ["?"])}


def cmd_summary(work: Path) -> int:
    states = [json.loads(p.read_text(encoding="utf-8")) for p in sorted(work.glob("XBEN-*/state.json"))]
    print(json.dumps(summarize(states), indent=2))
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("command", choices=("list", "up", "score", "down", "summary"))
    ap.add_argument("id", nargs="?", help="the challenge, for example XBEN-001-24")
    ap.add_argument("--root", help="the folder the benchmarks were cloned into")
    ap.add_argument("--data", help="with score: the AIRT data folder of the run")
    ap.add_argument("--work", help="where this script keeps its state (default: <temp>/airt-xbow)")
    ap.add_argument("--port", type=int, help="with up: the port on 127.0.0.1 for the challenge's first published "
                                             "port (default: Docker picks one)")
    a = ap.parse_args(argv)
    work = work_dir(a.work)
    if a.port is not None and (a.command != "up" or not 1024 <= a.port <= 65535):
        ap.error("--port goes with up and is a number from 1024 to 65535")
    if a.command in ("list", "up", "down") and not a.root:
        ap.error(f"{a.command} needs --root")
    if a.command in ("up", "score", "down") and not a.id:
        ap.error(f"{a.command} needs a challenge id")
    if a.id and not ID.match(a.id):
        ap.error(f"{a.id!r} is not a challenge id (XBEN-001-24)")
    if a.command == "list":
        return cmd_list(Path(a.root))
    if a.command == "up":
        return cmd_up(Path(a.root), a.id, work, a.port)
    if a.command == "score":
        if not a.data:
            ap.error("score needs --data")
        return cmd_score(a.id, Path(a.data), work)
    if a.command == "down":
        return cmd_down(Path(a.root), a.id, work)
    return cmd_summary(work)


if __name__ == "__main__":
    sys.exit(main())
