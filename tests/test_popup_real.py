"""The real approval popup (airt/trust/provider.py PopupProvider), not a stand-in. The window is built by the
real code with real widgets; the test reads what it shows and presses its buttons where the analyst would."""
import sys

import pytest

from airt import netscope, ops
from airt.common import OpError
from airt.trust import provider

from . import netlab

pytestmark = pytest.mark.unit

POWER_LABELS = ("Passive host discovery", "DNS", "Port scanning", "TLS audit", "Web probing", "Content discovery",
                "Default sign-ins", "Cloud storage", "Template scan")


def walk(widget):
    yield widget
    for child in widget.winfo_children():
        yield from walk(child)


class Hands:
    """Stands where the analyst sits: reads the window, unticks boxes, presses one button."""

    def __init__(self, untick=(), press="Approve"):
        self.untick, self.press = tuple(untick), press
        self.title, self.labels, self.boxes, self.buttons = "", [], [], []

    def __call__(self, root):
        root.update()
        widgets = list(walk(root))
        self.title = root.title()
        self.topmost = bool(root.attributes("-topmost"))
        self.labels = [str(w.cget("text")) for w in widgets if w.winfo_class() == "Label"]
        boxes = {str(w.cget("text")): w for w in widgets if w.winfo_class() == "Checkbutton"}
        buttons = {str(w.cget("text")): w for w in widgets if w.winfo_class() == "Button"}
        self.boxes, self.buttons = list(boxes), list(buttons)
        for text, box in boxes.items():
            if text.startswith(self.untick) and self.untick:
                box.invoke()
        buttons[self.press].invoke()


@pytest.fixture
def popup(monkeypatch):
    real = provider.PopupProvider()
    if not real.available():
        if sys.platform == "win32":
            pytest.fail("the approval popup cannot open a window on Windows")
        pytest.skip("no display: the approval popup cannot open here (run under xvfb-run)")
    import tkinter

    def show(hands):
        monkeypatch.setattr(tkinter.Tk, "mainloop", lambda self, n=0: hands(self))
        return real
    return show


def test_the_real_popup_shows_the_scope_and_one_tick_box_per_power(workspace, monkeypatch, popup):
    ws, run_id, _ = netlab.start(workspace, monkeypatch, authorize=False)
    hands = Hands(untick=("Content discovery",))
    out = ops.authorize_active_with_provider(popup(hands), run_id)
    assert out["status"] == "approved", out

    assert hands.title == provider.POPUP_TITLE == "AIRT approval" and hands.topmost
    assert sorted(hands.buttons) == ["Approve", "Decline"]
    # one tick box per power the manifest asks for, each with its own description
    assert len(hands.boxes) == len(netscope.POWERS) == len(POWER_LABELS)
    for label in POWER_LABELS:
        assert sum(1 for text in hands.boxes if text.startswith(label)) == 1, label
    # the window names what will be touched
    shown = "\n".join(hands.labels)
    assert "NETWORK SCOPE" in shown and "203.0.113.0/28" in shown and "payroll.corp.example.test" in shown
    assert "9 RECON POWERS" in shown and run_id[:4] and "Expires (UTC):" in shown

    # what the analyst left ticked is what AIRT may do, and nothing more
    netlab.gate(monkeypatch)
    assert ops.call("scan_ports", {"run_id": run_id, "target": netlab.HOST})["evidence_id"]
    with pytest.raises(OpError) as e:
        ops.call("discover_content", {"run_id": run_id, "url": ws.target + "/"})
    assert e.value.code == "power_not_granted" and "content_discovery" in str(e.value)


def test_declining_in_the_real_popup_grants_nothing(workspace, monkeypatch, popup):
    ws, run_id, _ = netlab.start(workspace, monkeypatch, authorize=False)
    hands = Hands(press="Decline")
    out = ops.authorize_active_with_provider(popup(hands), run_id)
    assert out["status"] == "declined" and len(hands.boxes) == 9, out
    netlab.gate(monkeypatch)
    with pytest.raises(OpError) as e:
        ops.call("scan_ports", {"run_id": run_id, "target": netlab.HOST})
    assert e.value.code == "active_not_authorized"


def test_a_window_that_fails_to_open_once_is_tried_once_more(monkeypatch):
    import tkinter
    monkeypatch.setattr(provider, "WINDOW_RETRY_S", 0)
    calls = []

    class Tcl:
        TclError = tkinter.TclError

        @staticmethod
        def Tk():
            calls.append(1)
            if len(calls) == 1:
                raise tkinter.TclError("Can't find a usable init.tcl")
            return "window"

    assert provider._open_window(Tcl) == "window" and len(calls) == 2


def test_a_display_that_is_missing_is_reported_after_the_second_try(monkeypatch):
    import tkinter
    monkeypatch.setattr(provider, "WINDOW_RETRY_S", 0)
    calls = []

    class Tcl:
        TclError = tkinter.TclError

        @staticmethod
        def Tk():
            calls.append(1)
            raise tkinter.TclError("no display name")

    with pytest.raises(provider.PresenceUnavailable) as e:
        provider._open_window(Tcl)
    assert len(calls) == 2 and "no display name" in str(e.value)
