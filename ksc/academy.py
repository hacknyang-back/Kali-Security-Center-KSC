"""The course (/academy): 19 lessons in content/academy/chNN.json, measured results in runs.json, diagrams in viz.json.
Reading a lesson never starts a tool: results are files made by scripts/academy_runs.py on a practice machine."""
import json
from functools import cache
from pathlib import Path

DIR = Path(__file__).parent / "content" / "academy"
PARTS = {1: range(1, 7), 2: range(7, 12), 3: range(12, 19), 4: range(19, 20)}


@cache
def _file(name: str):
    return json.loads((DIR / name).read_text("utf-8"))


@cache
def outline() -> list[dict]:
    """All 19 lessons in order: number, part, title, goal. `ready` = the lesson is written."""
    return [{**c, "part": next(p for p, r in PARTS.items() if c["no"] in r), "ready": (DIR / f"{c['id']}.json").is_file()} for c in _file("outline.json")]


def lesson(cid: str) -> dict | None:
    o = next((c for c in outline() if c["id"] == cid and c["ready"]), None)
    return {**_file(f"{cid}.json"), **o} if o else None


def around(cid: str) -> tuple[dict | None, dict | None]:
    """The lessons before and after this one that can be opened."""
    ready = [c for c in outline() if c["ready"]]
    i = [c["id"] for c in ready].index(cid)
    return (ready[i - 1] if i else None), (ready[i + 1] if i + 1 < len(ready) else None)


@cache
def runs() -> dict:
    return {r["id"]: r for r in _file("runs.json")}


def drawing(name: str) -> dict | None:
    return _file("viz.json").get(name)


@cache
def comparisons():
    return {row["id"]: row for row in _file("workshop.json")}


WORK_FIELDS = ("prediction", "evidence_one", "evidence_two", "alternative", "next_check")
WORK_MODES = ("example", "recorded", "observed", "not_run")
VERDICTS = ("not_reproduced", "held", "different", "missing", "persists", "new")
