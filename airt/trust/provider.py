"""Trust providers: a human at this machine answers an approve/decline popup for an exact proposal.

The provider is chosen in code only (get_platform_provider). No env var, config key, or CLI flag
can select another provider; AIRT_TRUST_DISABLE=1 can only force UnavailableProvider (fail closed).
There is deliberately no console fallback: a model can type into a console.
"""
from __future__ import annotations

import os
import sys

POPUP_TIMEOUT_S = 600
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
        try:
            import tkinter as tk
        except ImportError:
            raise PresenceUnavailable("tkinter is not installed")
        try:
            root = tk.Tk()
        except tk.TclError as e:
            raise PresenceUnavailable(f"cannot open a display: {e}")
        answer = {"v": "no_answer"}

        def done(value):
            answer["v"] = value
            root.destroy()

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
        buttons = tk.Frame(frame, pady=10)
        buttons.grid(row=len(rows), column=0, columnspan=2)
        tk.Button(buttons, text="Approve", width=14, command=lambda: done("approved")).pack(side="left", padx=8)
        tk.Button(buttons, text="Decline", width=14, command=lambda: done("declined")).pack(side="left", padx=8)
        root.protocol("WM_DELETE_WINDOW", lambda: done("no_answer"))
        root.after(POPUP_TIMEOUT_S * 1000, lambda: done("no_answer"))
        root.lift()
        root.focus_force()
        root.mainloop()
        return answer["v"]


def get_platform_provider() -> TrustProvider:
    if os.environ.get("AIRT_TRUST_DISABLE") == "1":
        return UnavailableProvider()
    p = PopupProvider()
    return p if p.available() else UnavailableProvider()
