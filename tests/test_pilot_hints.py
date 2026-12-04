"""P13 item 6: pilot micro-prompts carry the open hints of the cell and stay under the size assert."""
from airt import ops, pilot

from . import test_work_packets as shared

site, _clear_redact, start = shared.site, shared._clear_redact, shared.start      # fixtures and helper reused


def test_pilot_prompt_lists_open_hints_for_the_cell_within_the_size_cap(workspace, site):
    ws, run_id = start(workspace, site)
    ops.call("add_surface", {"run_id": run_id, "method": "GET", "path": "/go", "params": "next"})
    ops.call("send_request", {"run_id": run_id, "method": "GET", "url": site + "/go?next=needle99",
                              "test_class": "open_redirect", "test_param": "next", "test_family": "absolute_url"})
    engine = pilot.PilotEngine.__new__(pilot.PilotEngine)
    engine.run_id = run_id
    cell = {"vuln_class": "open_redirect", "method": "GET", "path_template": "/go", "param": "next"}
    lines = engine.hint_lines(cell)
    sink = [x for x in lines if x.startswith("H-sink-many")]
    assert sink and len(lines) <= 4
    other = engine.hint_lines({**cell, "path_template": "/elsewhere"})
    assert not any("/go" in x for x in other)
    base = {"req": {"method": "GET", "url": site + "/go?next=1", "body": None},
            "summary": {"status": 200, "length": 9000, "elapsed_ms": 5, "body": "x" * 9000}}
    prompt = pilot.build_write_prompt(cell, {"id": "absolute_url", "name": "A"}, "g" * 5000, base, "airt00000000",
                                      site, False, lines * 4)
    assert "Open hints for this target" in prompt and sink[0][:40] in prompt
    assert len(pilot.SYSTEM) + len(prompt) <= pilot.MAX_PROMPT
    plain = pilot.build_write_prompt(cell, {"id": "absolute_url", "name": "A"}, "g", base, "airt00000000", site, False)
    assert "Open hints" not in plain
