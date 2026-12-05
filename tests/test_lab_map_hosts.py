"""Live test of the console's Map hosts stage against the lab (lab/docker-compose.yml): the stage's own calls to the
recon operations run for real, through the gated container. It proves the argument and result shapes the stage relies
on, which the unit tests (tests/test_recon_stage.py) only fake.

It runs inside the lab network, as its own run:

    docker compose -f lab/docker-compose.yml run --rm airt python -m pytest -q -p no:cacheprovider -m lab tests/test_lab_map_hosts.py

The approval popup is stood in for by the test double the rest of the suite uses (tests/netlab.py).
"""
import os
import time
from pathlib import Path

import pytest

from airt import ops, recon_stage

from . import netlab

KIT = Path(__file__).resolve().parent.parent
pytestmark = [pytest.mark.lab,
              pytest.mark.skipif(os.environ.get("AIRT_LAB") != "1",
                                 reason="runs inside the lab network: see the module docstring")]
STATE: dict = {}


@pytest.fixture(scope="module")
def run_id():
    root = Path(os.environ.get("AIRT_LAB_ROOT", "/var/airt-lab"))
    data = root / f"data-map-{time.strftime('%Y%m%d-%H%M%S')}"
    data.mkdir(parents=True, exist_ok=True)
    os.environ["AIRT_DATA_ROOT"] = str(data)
    os.environ["AIRT_PROJECTS_DIR"] = str(KIT / "lab" / "projects")
    os.environ["AIRT_KIT_ROOT"] = str(KIT)
    run = ops.call("start_engagement", {"target_url": "http://www.lab.test", "scope_id": "lab-infra",
                                        "credential_profile": "none",
                                        "checklist_path": str(KIT / "examples" / "checklist-synthetic.csv")})
    out = ops.authorize_active_with_provider(netlab.Ticks(), run["run_id"])
    assert out["status"] == "approved", out
    return run["run_id"]


def in_scope(run_id):
    return ops.call("inventory", {"run_id": run_id, "state": "in_scope"})["hosts"]


def test_one_press_resolves_the_named_hosts_and_maps_what_dns_showed(run_id):
    events = []
    out = recon_stage.map_hosts(run_id, events.append, lambda: False)
    STATE["first"] = out
    refused = [e for e in events if not e["ok"]]
    assert out["stopped"] is None, (out, refused)
    assert not refused, refused                               # every call the stage made was one the operations accept
    steps = {e["step"] for e in events}
    assert steps == {"resolve_dns", "scan_ports", "identify_service", "audit_tls", "probe_web"}, steps
    hosts = in_scope(run_id)
    names = {h["host"] for h in hosts}
    assert {"lab.test", "www.lab.test", "portal.lab.test", "admin.lab.test", "cache.lab.test",
            "files.lab.test"} <= names                        # the zone transfer of the first step listed them
    addresses = [a for h in hosts for a in h["addresses"] if not (a.get("third_party") or a.get("excluded"))]
    assert addresses and all(a["scanned"] for a in addresses)
    ports = [p for a in addresses for p in a["ports"]]
    assert ports and all(p.get("service_identified") for p in ports)
    assert all(p.get("tls_audited") for p in ports if p.get("tls"))
    assert any(p.get("http") for p in ports)


def test_a_second_press_repeats_no_scan(run_id):
    events = []
    out = recon_stage.map_hosts(run_id, events.append, lambda: False)
    assert out["stopped"] is None
    assert not {e["step"] for e in events} & {"scan_ports", "identify_service", "audit_tls"}, events
    assert out["steps_run"] < STATE["first"]["steps_run"]
