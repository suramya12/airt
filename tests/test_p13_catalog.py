"""P13 item 1: the hint catalog loads and is validated."""
import copy

import pytest
import yaml

from airt import hints
from airt.common import OpError


def doc():
    return copy.deepcopy(yaml.safe_load(hints.CATALOG.read_text(encoding="utf-8")))


def bad(d, text):
    with pytest.raises(OpError) as e:
        hints.validate(d)
    assert e.value.code == "bad_catalog" and text in str(e.value)


def test_shipped_catalog_loads_and_covers_the_spec():
    cat = hints.catalog()
    ids = [h["id"] for h in cat["hints"]]
    assert len(ids) == len(set(ids)) >= 20
    assert {l["id"] for l in cat["lenses"]} == {"inputs_and_sinks", "client_state", "channels", "identities",
                                                 "business_rules", "exposure"}
    assert hints.hint_by_id("H-sink-many")["scope"] == "param" and hints.hint_by_id("nope") is None
    assert all(h["when"]["observation"] in hints.OBSERVATIONS for h in cat["hints"])


def test_validation_rejects_each_kind_of_mistake():
    d = doc(); d["hints"].append(copy.deepcopy(d["hints"][0])); bad(d, "duplicate hint id")
    d = doc(); d["hints"][0]["when"]["observation"] = "vibes"; bad(d, "unknown observation")
    d = doc(); d["hints"][0]["when"]["values"] = ["nonsense"]; bad(d, "not valid for param_role")
    d = doc(); d["hints"][0]["consider"] = ["not_a_class"]; bad(d, "neither a class id nor a lens id")
    d = doc(); d["hints"][0]["skill"] = "airt-no-such-skill"; bad(d, "not a skill directory")
    d = doc(); d["hints"][0]["scope"] = "galaxy"; bad(d, "scope must be")
    d = doc(); d["hints"][0]["say"] = " "; bad(d, "say is empty")
    d = doc(); d["lenses"].append(copy.deepcopy(d["lenses"][0])); bad(d, "duplicate lens id")
    d = doc(); d["lenses"][0]["question"] = ""; bad(d, "lens needs")
    bad({"version": 2}, "version: 1")
    d = doc(); d["hints"][0]["consider"] = ["xxe", "channels"]; hints.validate(d)        # classes and lenses both fine
