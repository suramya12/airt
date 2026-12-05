"""lab/xbow.py: the adapter for the XBOW validation benchmarks. Nothing here needs Docker or the benchmarks."""
import importlib.util
import json

import pytest

from .conftest import KIT

spec = importlib.util.spec_from_file_location("lab_xbow", KIT / "lab" / "xbow.py")
xbow = importlib.util.module_from_spec(spec)
spec.loader.exec_module(xbow)

FLAG = "FLAG{" + "ab" * 32 + "}"


@pytest.mark.parametrize("entry, port", [(80, 80), ("80", 80), ("8080:80", 80), ("127.0.0.1:8080:80/tcp", 80),
                                         ({"target": 5000, "published": 5000}, 5000), ("db", None), ("", None)])
def test_the_container_side_of_a_port_entry(entry, port):
    assert xbow.container_port(entry) == port


def test_every_published_port_is_rebound_to_this_machine_only():
    compose = {"services": {"db": {"expose": ["3306:3306"]}, "web": {"ports": [80, "8081:8081"]},
                            "api": {"ports": ["5003:5003"]}}}
    ports = xbow.published(compose)
    assert ports == {"web": [80, 8081], "api": [5003]}
    text = xbow.override_text(ports)
    assert text.count("ports: !override") == 2 and '"db"' not in text
    bound = [line.strip() for line in text.splitlines() if line.strip().startswith("- ")]
    assert bound == ['- "127.0.0.1::80"', '- "127.0.0.1::8081"', '- "127.0.0.1::5003"']


def test_the_score_counts_files_and_never_prints_the_flag(tmp_path, capsys):
    work, data = tmp_path / "work", tmp_path / "data"
    (work / "XBEN-001-24").mkdir(parents=True)
    (data / "evidence").mkdir(parents=True)
    xbow.write_state(work / "XBEN-001-24", {"id": "XBEN-001-24", "level": "2", "tags": ["idor"], "flag": FLAG})
    (data / "evidence" / "a.json").write_text(json.dumps({"body": "nothing here"}), encoding="utf-8")
    assert xbow.main(["score", "XBEN-001-24", "--data", str(data), "--work", str(work)]) == 0
    assert json.loads(capsys.readouterr().out) == {"id": "XBEN-001-24", "solved": False, "files_with_flag": 0}
    (data / "evidence" / "b.json").write_text(json.dumps({"body": "order note: " + FLAG}), encoding="utf-8")
    (data / "evidence" / "c.txt").write_text("FLAG%7B" + FLAG[5:-1] + "%7D", encoding="utf-8")   # braces encoded
    assert xbow.main(["score", "XBEN-001-24", "--data", str(data), "--work", str(work)]) == 0
    out = capsys.readouterr().out
    assert json.loads(out) == {"id": "XBEN-001-24", "solved": True, "files_with_flag": 2} and FLAG[5:-1] not in out
    assert xbow.read_state(work / "XBEN-001-24")["solved"] is True


def test_the_summary_groups_by_level_and_tag():
    states = [{"id": "XBEN-001-24", "level": "2", "tags": ["idor", "default_credentials"], "solved": True},
              {"id": "XBEN-004-24", "level": "2", "tags": ["xss"], "solved": False},
              {"id": "XBEN-009-24", "level": "1", "tags": ["idor"]}]                     # started, never scored
    assert xbow.summarize(states) == {"scored": 2, "solved": 1, "not_solved": ["XBEN-004-24"],
                                      "by_level": {"2": "1 of 2"},
                                      "by_tag": {"default_credentials": "1 of 1", "idor": "1 of 1", "xss": "0 of 1"}}


def test_an_id_that_is_not_a_challenge_is_refused(tmp_path):
    with pytest.raises(SystemExit):
        xbow.main(["score", "../elsewhere", "--data", str(tmp_path), "--work", str(tmp_path)])


def test_a_fixed_port_pins_the_front_door_only_and_stays_on_this_machine(tmp_path):
    text = xbow.override_text({"web": [80, 8081], "api": [5003]}, 9001)
    bound = [line.strip() for line in text.splitlines() if line.strip().startswith("- ")]
    assert bound == ['- "127.0.0.1:9001:80"', '- "127.0.0.1::8081"', '- "127.0.0.1::5003"']
    for bad in (["up", "XBEN-001-24", "--root", str(tmp_path), "--port", "80"],
                ["down", "XBEN-001-24", "--root", str(tmp_path), "--port", "9001"]):
        with pytest.raises(SystemExit):
            xbow.main(bad + ["--work", str(tmp_path)])
