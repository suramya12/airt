"""Trust providers: a human at this machine answers an approve/decline popup for an exact proposal.

The provider is chosen in code only (get_platform_provider). No env var, config key, or CLI flag
can select another provider; AIRT_TRUST_DISABLE=1 can only force UnavailableProvider (fail closed).
There is deliberately no console fallback: a model can type into a console.
"""
from __future__ import annotations

import os
import sys
import time

POPUP_TIMEOUT_S = 600
WINDOW_RETRY_S = 0.3              # pause before the one second try at opening the window
POPUP_TITLE = "AIRT approval"      # fixed: handoff instructions tell computer control never to touch it


class PresenceUnavailable(Exception):
    """No confirmation popup can be shown (no display, trust disabled)."""


class TrustProvider:
    name = "base"

    def available(self) -> bool:
        raise NotImplementedError

    def confirm(self, proposal: dict) -> str:
        """Return "approved", "declined" or "no_answer"; raise PresenceUnavailable if nothing can be shown."""
        raise NotImplementedError

    def status(self) -> dict:
        return {"provider": self.name, "available": bool(self.available())}


class UnavailableProvider(TrustProvider):
    name = "unavailable"

    def available(self) -> bool:
        return False

    def confirm(self, proposal: dict) -> str:
        raise PresenceUnavailable("no confirmation popup is available on this machine")


def _open_window(tk):
    """A new top-level window. Tcl now and then fails to start on the first call (seen on Windows build machines);
    one more try a moment later settles that, and a display that is really missing fails both."""
    for attempt in (1, 2):
        try:
            return tk.Tk()
        except tk.TclError as e:
            if attempt == 2:
                raise PresenceUnavailable(f"cannot open a display: {e}")
            time.sleep(WINDOW_RETRY_S)


class PopupProvider(TrustProvider):
    """Topmost tkinter window with Approve / Decline. Closing it or ten minutes of silence = no_answer."""
    name = "popup"

    def available(self) -> bool:
        try:
            import tkinter
        except ImportError:
            return False
        if sys.platform.startswith("linux"):
            if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
                return False
            try:
                root = tkinter.Tk()
                root.withdraw()
                root.destroy()
            except tkinter.TclError:
                return False
        return True   # Windows and macOS always have a desktop; nothing is opened just to check

    def confirm(self, proposal: dict) -> str:
        return self.confirm_options({k: v for k, v in proposal.items() if k != "options"})[0]

    def confirm_options(self, proposal: dict) -> tuple[str, list[str]]:
        """Like confirm, with one tick box per entry of proposal["options"] ([{id, label}], ticked at first unless
        the entry says default False). An entry of kind "switch" is shown first as two choices (off_label, label).
        Returns the answer and the ids left ticked or switched on."""
        try:
            import tkinter as tk
        except ImportError:
            raise PresenceUnavailable("tkinter is not installed")
        root = _open_window(tk)
        answer = {"v": "no_answer"}
        root.title(POPUP_TITLE)
        root.attributes("-topmost", True)
        root.resizable(False, False)
        frame = tk.Frame(root, padx=16, pady=12)
        frame.pack()
        rows = (("Action", proposal["action"]), ("Account", proposal["account_alias"]),
                ("Environment", proposal["environment"]),
                ("Row / check", f"{proposal['row_id']} / {proposal['check_id']}"),
                ("Reason", proposal["reason"]), ("Expires (UTC)", proposal["expires_at"]),
                ("If declined", proposal["effect_if_declined"]), ("Decision ID", proposal["id"]))
        for i, (label, value) in enumerate(rows):
            tk.Label(frame, text=label + ":", font=("Segoe UI", 9, "bold"), anchor="ne", justify="right"
                     ).grid(row=i, column=0, sticky="ne", padx=(0, 8), pady=2)
            tk.Label(frame, text=str(value), wraplength=460, anchor="nw", justify="left"
                     ).grid(row=i, column=1, sticky="nw", pady=2)
        ticks: dict[str, tk.BooleanVar] = {}
        every = list(proposal.get("options") or [])
        switches = [o for o in every if o.get("kind") == "switch"]
        options = [o for o in every if o.get("kind") != "switch"]
        at = len(rows)
        for opt in switches:                    # two choices, never both: the entry's id is granted on the second
            ticks[opt["id"]] = tk.BooleanVar(master=root, value=bool(opt.get("default")))
            box = tk.LabelFrame(frame, text=str(opt.get("title") or "Choose one"), padx=8, pady=6)
            box.grid(row=at, column=0, columnspan=2, sticky="we", pady=(8, 0))
            at += 1
            for value, text in ((False, opt.get("off_label") or "Off"), (True, opt["label"])):
                tk.Radiobutton(box, text=str(text), variable=ticks[opt["id"]], value=value, wraplength=520,
                               anchor="w", justify="left").pack(anchor="w")
        if options:
            box = tk.LabelFrame(frame, text=str(proposal.get("options_title") or "Options"), padx=8, pady=6)
            box.grid(row=at, column=0, columnspan=2, sticky="we", pady=(8, 0))
            at += 1
            for opt in options:
                ticks[opt["id"]] = tk.BooleanVar(master=root, value=opt.get("default") is not False)
                tk.Checkbutton(box, text=str(opt["label"]), variable=ticks[opt["id"]], wraplength=520, anchor="w",
                               justify="left").pack(anchor="w")
        chosen: list[str] = []

        def done(value):
            answer["v"] = value
            chosen[:] = [k for k, v in ticks.items() if v.get()]
            root.destroy()

        buttons = tk.Frame(frame, pady=10)
        buttons.grid(row=at, column=0, columnspan=2)
        tk.Button(buttons, text="Approve", width=14, command=lambda: done("approved")).pack(side="left", padx=8)
        tk.Button(buttons, text="Decline", width=14, command=lambda: done("declined")).pack(side="left", padx=8)
        root.protocol("WM_DELETE_WINDOW", lambda: done("no_answer"))
        root.after(POPUP_TIMEOUT_S * 1000, lambda: done("no_answer"))
        root.lift()
        root.focus_force()
        root.mainloop()
        return answer["v"], (chosen if answer["v"] == "approved" else [])


def confirm_with_options(provider, proposal: dict) -> tuple[str, list[str]]:
    """Ask the provider, returning (answer, option ids granted). A provider that cannot show tick boxes grants
    with its approval every listed option that starts ticked: the options are named in the proposal it showed.
    An option that starts off (default False, such as the approval switch on a manifest that does not ask for
    master approval) is never granted by a provider that could not show it."""
    options = [o["id"] for o in proposal.get("options") or []]
    ask = getattr(provider, "confirm_options", None)
    if ask is None or not options:
        answer = provider.confirm(proposal)
        starts_on = [o["id"] for o in proposal.get("options") or [] if o.get("default") is not False]
        return answer, (starts_on if answer == "approved" else [])
    answer, chosen = ask(proposal)
    return answer, [o for o in options if o in set(chosen)]


def get_platform_provider() -> TrustProvider:
    if os.environ.get("AIRT_TRUST_DISABLE") == "1":
        return UnavailableProvider()
    p = PopupProvider()
    return p if p.available() else UnavailableProvider()
