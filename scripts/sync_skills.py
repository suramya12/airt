"""Copy the skills from .agents/skills (the one source) to .claude/skills, or check that the copy is current.

    python scripts/sync_skills.py           write the copy
    python scripts/sync_skills.py --check   exit 1 and list what differs (CI runs this)
"""
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC, DST = ROOT / ".agents" / "skills", ROOT / ".claude" / "skills"


def files(base: Path) -> dict:
    return {p.relative_to(base).as_posix(): p for p in sorted(base.rglob("*")) if p.is_file()}


def differences() -> list[str]:
    src, dst = files(SRC), files(DST)
    out = [f"missing in .claude/skills: {n}" for n in src if n not in dst]
    out += [f"not in .agents/skills: {n}" for n in dst if n not in src]
    out += [f"differs: {n}" for n in src if n in dst and src[n].read_bytes() != dst[n].read_bytes()]
    return out


def sync() -> int:
    src, dst = files(SRC), files(DST)
    for name, path in src.items():
        out = DST / name
        if name not in dst or out.read_bytes() != path.read_bytes():
            out.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, out)
    for name, path in dst.items():
        if name not in src:
            path.unlink()
    for folder in sorted((p for p in DST.rglob("*") if p.is_dir()), reverse=True):
        if not any(folder.iterdir()):
            folder.rmdir()
    return len(src)


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if "--check" in argv:
        diff = differences()
        for line in diff:
            print(line)
        print("skills: " + ("in sync" if not diff else f"{len(diff)} difference(s); run scripts/sync_skills.py"))
        return 1 if diff else 0
    print(f"skills: {sync()} files copied to .claude/skills")
    return 0


if __name__ == "__main__":
    sys.exit(main())
