"""P14: the op table in docs/OPERATIONS.md is generated from the registry and must not drift."""
import importlib.util
from pathlib import Path

import pytest

from airt import ops

KIT = Path(__file__).resolve().parent.parent


def load_gen():
    spec = importlib.util.spec_from_file_location("gen_docs", KIT / "scripts" / "gen_docs.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


gen = load_gen()


def test_op_table_is_the_generated_one():
    text = (KIT / "docs" / "OPERATIONS.md").read_text(encoding="utf-8")
    assert gen.render(text) == text, "docs/OPERATIONS.md is stale: run python scripts/gen_docs.py"


def test_every_registered_op_has_a_row_with_its_exposure():
    table = gen.table()
    for name, o in ops.OPS.items():
        assert f"`{name}`" in table, name
    for row in gen.rows():
        assert len(row) == 5 and all(c.strip() for c in row), row
    human = [n for n, o in ops.OPS.items() if o.human_only]
    assert human and all(any(f"`{n}`" in r[0] and "human_only" in r[2] for r in gen.rows()) for n in human)


def test_notes_file_names_only_registered_ops_once():
    groups = gen.load_groups()
    listed = [n for g in groups for n in g.get("ops", [])]
    assert len(listed) == len(set(listed)) and set(listed) <= set(ops.OPS)
    with pytest.raises(SystemExit):
        gen.rows(ops.OPS, [{"ops": ["no_such_op"], "what": "x", "traffic": "y", "tested": "z"}])


def test_first_sentence_keeps_abbreviations_and_human_only_marker():
    assert gen.first_sentence("Read a skill, e.g. airt-method. More text.") == "Read a skill, e.g. airt-method."
    assert gen.first_sentence("HUMAN ONLY. Approve a thing. More.") == "HUMAN ONLY. Approve a thing."
    assert gen.first_sentence("") == ""


def test_stale_table_is_detected():
    text = (KIT / "docs" / "OPERATIONS.md").read_text(encoding="utf-8")
    assert gen.render(text.replace("| Operation |", "| Op |", 1)) != text.replace("| Operation |", "| Op |", 1)


def test_readme_stays_short_and_its_links_resolve():
    """The README is the front door: short, with every relative link pointing at a file that ships."""
    import re
    text = (KIT / "README.md").read_text(encoding="utf-8")
    assert len(text.splitlines()) <= 300 and text.count("```mermaid") == 2
    for doc in [KIT / "README.md"] + sorted((KIT / "docs").glob("*.md")):
        body = doc.read_text(encoding="utf-8")
        for target in re.findall(r"\]\((?!https?://|#|mailto:)([^)#\s]+)(?:#[^)]*)?\)", body):
            assert (doc.parent / target).resolve().exists(), (doc.name, target)
