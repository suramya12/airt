from datetime import datetime, timezone

import pytest

from airt.common import OpError
from airt.scope import load_manifest

from .conftest import KIT

MANIFEST = KIT / "projects" / "demo" / "engagements" / "demo-local.yaml"


def scope():
    return load_manifest(MANIFEST)


@pytest.mark.parametrize("url,allowed", [
    ("https://localhost:8443/", True),
    ("https://localhost:8443/account?x=1", True),
    ("https://LOCALHOST:8443/login", True),
    ("about:blank", True),
    ("data:text/html,hi", True),
    ("http://localhost:8443/", False),               # scheme differs
    ("https://localhost:9443/", False),              # port differs
    ("https://localhost/", False),                   # default port differs
    ("https://sub.localhost:8443/", False),          # host differs
    ("https://out-of-scope.example.invalid/", False),
    ("https://localhost:8443@evil.example/", False),  # userinfo trick
    ("https://user:pw@localhost:8443/", False),
    ("https://localhost:8443/admin", False),         # path_deny
    ("https://localhost:8443/admin/users", False),
    ("https://localhost:8443/x/../admin", False),    # traversal into a denied path
    ("https://localhost:8443/%61dmin", False),       # encoded deny
    ("file:///etc/passwd", False),
    ("ftp://localhost:8443/", False),
])
def test_check_url(url, allowed):
    assert scope().check_url(url)[0] is allowed


def test_window_and_budget():
    s = scope()
    assert s.check_window()[0]
    assert not s.check_window(datetime(2020, 1, 1, tzinfo=timezone.utc))[0]
    assert not s.check_window(datetime(2040, 1, 1, tzinfo=timezone.utc))[0]
    s.budgets["max_requests"] = 2
    assert s.gate("https://localhost:8443/")[0] and s.gate("https://localhost:8443/")[0]
    ok, why = s.gate("https://localhost:8443/")
    assert not ok and "budget" in why
    assert s.gate("about:blank")[0]          # inert URLs are free


def test_missing_keys_rejected(tmp_path):
    p = tmp_path / "m.yaml"
    p.write_text("engagement_id: x\n", encoding="utf-8")
    with pytest.raises(OpError) as e:
        load_manifest(p)
    assert "origins" in str(e.value)
