"""Cell formatters shared by the report sections: Markdown table cells and escaped HTML."""
from __future__ import annotations

import html


def _cell(v) -> str:
    return str(v).replace("|", "\\|").replace("\n", " ")


def _lines(v) -> str:
    """A Markdown table cell that keeps its line breaks."""
    return "<br>".join(str(p).replace("|", "\\|") for p in str(v).split("\n"))


def _e(v) -> str:
    return html.escape(str(v), quote=True)


def _td(v) -> str:
    return "<td>" + "<br>".join(_e(p) for p in str(v).split("\n")) + "</td>"
