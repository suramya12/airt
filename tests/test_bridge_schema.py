"""P13 item 0: boolean op inputs are typed boolean in the model-facing schema."""
import inspect

from airt import bridge, ops


def props(name):
    return {s["name"]: s for s in bridge.tool_specs()}[name]["input_schema"]["properties"]


def test_bool_inputs_are_boolean_and_ids_are_strings():
    send = props("send_request")
    for key in ("save_body", "state_changing", "follow_redirects"):
        assert send[key]["type"] == "boolean", key
    assert send["finding_id"]["type"] == "string" and send["before_evidence_id"]["type"] == "string"
    assert props("target_health")["probe"]["type"] == "boolean"
    assert props("propose_finding")["separate"]["type"] == "boolean"
    assert props("build_report")["final"]["type"] == "boolean"


def test_every_bool_default_parameter_of_a_model_op_is_boolean():
    for spec in bridge.tool_specs():
        fn = ops.OPS[spec["name"]].fn
        for key, p in inspect.signature(fn).parameters.items():
            if isinstance(p.default, bool):
                assert spec["input_schema"]["properties"][key]["type"] == "boolean", (spec["name"], key)


def test_true_strings_are_still_accepted_by_the_ops():
    from airt.probe import _truthy
    assert _truthy(True) and _truthy("true") and _truthy("True") and not _truthy("false") and not _truthy(False)
