"""Read the kit's skills (workflows, playbooks, reporting) by name. Names are checked, never paths."""
import re

import yaml

from .common import OpError, kit_root

NAME = re.compile(r"airt-[a-z0-9-]{1,60}\Z")


def _root():
    return (kit_root() / ".agents" / "skills").resolve()


def names():
    root = _root()
    if not root.is_dir():
        return []
    return sorted(p.name for p in root.iterdir() if NAME.fullmatch(p.name) and (p / "SKILL.md").is_file())


def read(name):
    if not isinstance(name, str) or not NAME.fullmatch(name):
        raise OpError("Unknown skill.", "skill_not_found")
    root = _root()
    path = (root / name / "SKILL.md").resolve()
    if path.parent.parent != root or not path.is_file():
        raise OpError("Skill is unavailable in this kit.", "skill_not_found")
    return path.read_text(encoding="utf-8")


def catalog():
    entries = []
    for name in names():
        try:
            meta = yaml.safe_load(read(name).split("---", 2)[1])
            entries.append(f"{name}: {meta['description']}")
        except (OpError, IndexError, KeyError, TypeError, yaml.YAMLError):
            continue
    return "\n".join(entries)
