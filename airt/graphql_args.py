"""GraphQL request bodies: the arguments a sweep can reach. A GraphQL body is a JSON object whose `query` is text that
starts with query, mutation, subscription or an opening brace. Its arguments are the string and number literals written
inline in the query (`name: "text"`, `name: 12`) and the string and number values of `variables`. An inline argument
is called by its name (`name#2` for the second one of that name); a variable is called `$key`."""
from __future__ import annotations

import json
import re

MAX_ARGS = 60
ENVELOPE = ("query", "variables", "operationName")
_START = re.compile(r"\s*(?:(?:query|mutation|subscription)\b|\{)")
_BLOCK = r'"""[\s\S]*?"""'
_STRING = r'"(?:[^"\\\n]|\\.)*"'
_NUMBER = r"-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?(?![\w.])"
# Comments and strings are skipped whole, so a name inside one is never read as an argument.
_TOKEN = re.compile(rf'(?P<skip>#[^\n]*|{_BLOCK}|{_STRING})|(?P<name>[A-Za-z_]\w*)[\s,]*:[\s,]*'
                    rf'(?P<lit>{_BLOCK}|{_STRING}|{_NUMBER})')


def parse(body) -> dict | None:
    """The body (JSON text or an already parsed object) as a GraphQL request, or None when it is not one."""
    doc = body
    if isinstance(body, (str, bytes)):
        try:
            doc = json.loads(body)
        except ValueError:
            return None
    if not isinstance(doc, dict):
        return None
    query = doc.get("query")
    return doc if isinstance(query, str) and _START.match(query) else None


def _text(literal: str) -> str:
    if literal.startswith('"""'):
        return literal[3:-3]
    try:
        value = json.loads(literal)
    except ValueError:
        return literal[1:-1]
    return value if isinstance(value, str) else literal[1:-1]


def arguments(body) -> list[dict]:
    """Every argument of a GraphQL body: {name, kind (inline or variable), numeric, value} and, for an inline one,
    its `span` in the query text; for a variable its `key`. Empty when the body is not GraphQL."""
    doc = parse(body)
    if doc is None:
        return []
    out: list[dict] = []
    seen: dict[str, int] = {}
    for m in _TOKEN.finditer(doc["query"]):
        lit = m.group("lit")
        if lit is None:
            continue
        name = m.group("name")
        seen[name] = seen.get(name, 0) + 1
        numeric = not lit.startswith('"')
        out.append({"name": name if seen[name] == 1 else f"{name}#{seen[name]}", "kind": "inline", "numeric": numeric,
                    "value": lit if numeric else _text(lit), "span": (m.start("lit"), m.end("lit"))})
    variables = doc.get("variables")
    if isinstance(variables, dict):
        for key, value in variables.items():
            if isinstance(value, (str, int, float)) and not isinstance(value, bool):
                out.append({"name": "$" + str(key), "kind": "variable", "numeric": not isinstance(value, str),
                            "value": str(value), "key": key})
    return out[:MAX_ARGS]


def current(body, name: str) -> str | None:
    """The text of a string argument, or None when there is none of that name or it is a number."""
    arg = next((a for a in arguments(body) if a["name"] == name), None)
    return None if arg is None or arg["numeric"] else arg["value"]


def replace(body, name: str, value: str) -> str | None:
    """The body (JSON text) with the string argument set to `value`: a variable inside `variables`, an inline literal
    inside the query text (escaped as a JSON string); everything else unchanged. None when it cannot be set."""
    doc = parse(body)
    arg = next((a for a in arguments(doc) if a["name"] == name), None) if doc is not None else None
    if doc is None or arg is None or arg["numeric"]:
        return None
    if arg["kind"] == "variable":
        doc["variables"] = {**doc["variables"], arg["key"]: value}
    else:
        start, end = arg["span"]
        doc["query"] = doc["query"][:start] + json.dumps(value) + doc["query"][end:]
    return json.dumps(doc)
