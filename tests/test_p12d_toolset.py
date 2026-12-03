"""P11 section 5: agent-mode chat sends a phase-scoped tool subset (chat.toolset auto|full)."""
import json

from airt import bridge, review_chat
from airt.providers import CHAT_KEYS


def size(specs):
    return len(json.dumps(specs, separators=(",", ":")))


def test_intake_set_is_under_a_quarter_of_the_full_set_and_has_the_named_tools():
    full = review_chat.phase_specs("", "full")
    intake = review_chat.phase_specs("", "auto")
    assert [s["name"] for s in full] == [s["name"] for s in bridge.tool_specs()]
    assert {s["name"] for s in intake} == set(review_chat.INTAKE_TOOLS) and len(intake) == 10
    assert size(intake) < 0.25 * size(full), (size(intake), size(full))


def test_testing_set_has_the_working_ops_and_none_of_the_setup_ops():
    testing = {s["name"] for s in review_chat.phase_specs("RUN-1", "auto")}
    for name in ("coverage_status", "record_coverage", "send_request", "send_requests", "browser_navigate",
                 "propose_finding", "validate_finding", "build_report", "critique_findings", "get_evidence",
                 "authz_status", "read_skill", "import_openapi", "request_state_change", "runner_selftest",
                 "next_task", "ack_hint", "record_lens", "request_scope_amendment", "target_health"):
        assert name in testing, name
    for name in ("create_manifest", "start_engagement", "list_scopes", "describe_scope", "dry_run", "doctor"):
        assert name not in testing, name
    assert len(testing) < len(review_chat.phase_specs("RUN-1", "full"))
    assert review_chat.phase_specs("RUN-1", None) == review_chat.phase_specs("RUN-1", "auto")        # auto is the default


def test_toolset_is_a_saved_chat_setting_and_human_only_ops_never_appear():
    assert "toolset" in CHAT_KEYS
    for toolset in ("auto", "full"):
        for run in ("", "RUN-1"):
            names = {s["name"] for s in review_chat.phase_specs(run, toolset)}
            assert not names & {"authorize_active", "decide", "amend_scope", "browser_login", "attach_artifact"}
