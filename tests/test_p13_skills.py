"""P13 items 7 and 8: every playbook family bullet ends with a short Read: sentence; the autonomous skill names the
P13 ops; the .claude mirrors match."""
import re
from pathlib import Path

KIT = Path(__file__).resolve().parent.parent
SKILLS, MIRROR = KIT / ".agents" / "skills", KIT / ".claude" / "skills"
BULLET = re.compile(r"^- `([a-z0-9_]+)` \(")


def families(text):
    section = ""
    for line in text.splitlines():
        if line.startswith("## "):
            section = line[3:].strip().lower()
        elif section == "families" and BULLET.match(line):
            yield line


def test_every_family_bullet_has_a_short_read_sentence():
    total = 0
    for d in sorted(SKILLS.glob("airt-pb-*")):
        text = (d / "SKILL.md").read_text(encoding="utf-8")
        for line in families(text):
            total += 1
            assert line.count(" Read: ") == 1, (d.name, line[:60])
            sentence = line.split(" Read: ")[1]
            assert len(("Read: " + sentence).split()) < 40 and sentence.endswith("."), (d.name, line[:60])
        assert text == (MIRROR / d.name / "SKILL.md").read_text(encoding="utf-8"), d.name
    assert total >= 280


def test_autonomous_skill_names_the_p13_loop_and_mirrors_match():
    text = (SKILLS / "airt-autonomous" / "SKILL.md").read_text(encoding="utf-8")
    for needle in ("airt-method", "ack_hint", "record_lens", "next_task", "lenses_open", "complete_run"):
        assert needle in text, needle
    assert text == (MIRROR / "airt-autonomous" / "SKILL.md").read_text(encoding="utf-8")
