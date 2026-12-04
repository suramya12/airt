"""Reproduce the lab numbers in docs/BENCHMARK.md with one command (needs Docker):

    python lab/bench.py            build and start the lab, prove every planted weakness is present, run AIRT
                                   against the infrastructure targets, score the run, write lab/results/
    python lab/bench.py --down     stop the lab and remove its containers and network

The run is the scripted one (tests/test_lab_live.py): AIRT's operations in the order a model would call them, with
no model, so the result is the same on every machine except for the time. It happens in a container inside the
lab network, because the lab publishes no port.
"""
import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path

LAB = Path(__file__).resolve().parent
KIT = LAB.parent
COMPOSE = ["docker", "compose", "-f", str(LAB / "docker-compose.yml")]
SHARED = "/var/airt-lab"                      # a folder on the Docker host, see docker-compose.yml
RESULTS = ("scripted-infra.json", "scripted-infra-findings.json")


def run(cmd, check=True, capture=False, env=None):
    print("+ " + " ".join(str(c) for c in cmd), flush=True)
    done = subprocess.run([str(c) for c in cmd], cwd=KIT, env=env, text=True, encoding="utf-8", errors="replace",
                          stdout=subprocess.PIPE if capture else None)
    if check and done.returncode != 0:
        raise SystemExit(f"failed ({done.returncode}): {' '.join(str(c) for c in cmd)}")
    return done


def commit() -> str:
    """The commit the numbers belong to; '-dirty' when the working tree differs from it."""
    head = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=KIT, text=True, capture_output=True)
    if head.returncode != 0:
        return "unknown"
    dirty = subprocess.run(["git", "status", "--porcelain"], cwd=KIT, text=True, capture_output=True).stdout.strip()
    return head.stdout.strip() + ("-dirty" if dirty else "")


def runner_image():
    """AIRT's network tools run in its runner image. Build it once if this machine does not have it."""
    if run(["docker", "image", "inspect", "airt-runner:1"], check=False, capture=True).returncode != 0:
        run([sys.executable, "-m", "airt.runner", "build", "--with-tools"])


def verify(tries=6):
    """Every planted weakness is present. The services need a moment after `up`."""
    for n in range(tries):
        if run(COMPOSE + ["--profile", "tools", "run", "--rm", "verify"], check=False).returncode == 0:
            return
        time.sleep(5)
    raise SystemExit("the lab does not show every planted weakness; see the output of lab/verify.py above")


def fetch(name: str) -> str:
    out = run(["docker", "run", "--rm", "-v", f"{SHARED}:{SHARED}:ro", "busybox:1.36", "cat",
               f"{SHARED}/results/{name}"], capture=True, env={**os.environ, "MSYS_NO_PATHCONV": "1"})
    return out.stdout


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Run AIRT against the lab and score it.")
    ap.add_argument("--down", action="store_true", help="stop the lab and remove its containers and network")
    ap.add_argument("--keep", action="store_true", help="leave the lab running afterwards")
    a = ap.parse_args(argv)
    if a.down:
        run(COMPOSE + ["--profile", "tools", "down", "-v", "--remove-orphans"])
        return 0
    env = {**os.environ, "AIRT_LAB_COMMIT": commit()}
    runner_image()
    run(COMPOSE + ["up", "-d", "--build"], env=env)
    verify()
    run(COMPOSE + ["--profile", "tools", "build", "airt"], env=env)
    status = run(COMPOSE + ["--profile", "tools", "run", "--rm", "airt"], check=False, env=env).returncode
    out = LAB / "results"
    out.mkdir(exist_ok=True)
    for name in RESULTS:
        (out / name).write_text(fetch(name), encoding="utf-8", newline="\n")
    result = json.loads((out / RESULTS[0]).read_text(encoding="utf-8"))
    sys.path.insert(0, str(LAB))
    import score
    print("\n" + score.table(result))
    print(f"\ncommit {result.get('commit')}; results in {out}")
    if not a.keep:
        run(COMPOSE + ["--profile", "tools", "down", "-v", "--remove-orphans"])
    return status


if __name__ == "__main__":
    sys.exit(main())
