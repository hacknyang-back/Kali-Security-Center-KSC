"""The course: 19 lessons, every reference works, every shown result was really measured. Needs no practice server and no network."""
import importlib.util
import json
import re
import sys
from pathlib import Path

import pytest

from ksc import academy, content, db, easy

ROOT = Path(__file__).parent.parent
READY = [c["id"] for c in academy.outline() if c["ready"]]
TEMPLATES = ROOT / "ksc" / "templates"


def walk(o, path=""):
    yield path, o
    for k, v in (o.items() if isinstance(o, dict) else enumerate(o) if isinstance(o, list) else ()):
        yield from walk(v, f"{path}.{k}")


def raw(cid):
    return json.loads((academy.DIR / f"{cid}.json").read_text("utf-8"))


def used_runs(d):
    return {v for p, v in walk(d) if p.endswith((".run", ".proof"))}


def examples():
    sys.path.insert(0, str(ROOT / "scripts"))
    spec = importlib.util.spec_from_file_location("academy_examples", ROOT / "scripts" / "academy_examples.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m.EXAMPLES


def test_nineteen_lessons_in_four_parts():
    o = academy.outline()
    assert [c["no"] for c in o] == list(range(1, 20)) and len({c["id"] for c in o}) == 19
    assert [sum(c["part"] == p for c in o) for p in (1, 2, 3, 4)] == [6, 5, 7, 1]
    assert {f.stem for f in academy.DIR.glob("ch*.json")} <= {c["id"] for c in o}


@pytest.mark.parametrize("cid", READY)
def test_a_lesson_has_every_part_and_every_reference_works(cid):
    d = raw(cid)
    for k in ("why", "viz", "blocks", "mistake", "quiz", "interview", "go", "refs"):
        assert d.get(k), k
    for v in d["viz"] + d.get("viz_more", []):
        assert academy.drawing(v) or (TEMPLATES / f"_viz_{v}.html").is_file(), v
    assert all(content.get(c) for c in d.get("cards", [])) and all(e in easy.BY_ID for e in d.get("easy", []))
    assert len(d["quiz"]) >= 2 and all(0 <= q["answer"] < len(q["choices"]) >= 2 and q["explain"] for q in d["quiz"])
    assert all(r["url"].startswith("https://") for r in d["refs"])
    assert used_runs(d) <= set(academy.runs())
    ids = [i["id"] for p, b in walk(d) if isinstance(b, dict) and b.get("t") == "pick" for i in b["items"]]
    assert len(ids) == len(set(ids))


def test_nothing_that_ksc_already_teaches_is_left_out():
    """All 19 lessons are written, and every card, Easy scenario and diagram has a place in one of them."""
    assert len(READY) == 19
    lessons = [raw(c) for c in READY]
    assert {c for d in lessons for c in d.get("cards", [])} == set(content.cards())
    assert {e for d in lessons for e in d.get("easy", [])} == set(easy.BY_ID)
    drawn = {f.stem.removeprefix("_viz_") for f in TEMPLATES.glob("_viz_*.html")} - {"draw"} | set(json.loads((academy.DIR / "viz.json").read_text("utf-8")))
    assert {v for d in lessons for v in d["viz"] + d.get("viz_more", [])} == drawn


@pytest.mark.parametrize("name", [*READY, "viz", "outline"])
def test_both_languages_everywhere(name):
    d = json.loads((academy.DIR / f"{name}.json").read_text("utf-8"))
    for path, o in walk(d):
        if isinstance(o, dict) and ("ko" in o or "en" in o):
            assert set(o) == {"ko", "en"} and o["ko"].strip() and o["en"].strip(), path
            assert not re.search("[가-힣]", o["en"]), path
            assert not any(x.count("`") % 2 for x in o.values()), f"{path}: a code mark is not closed"
        elif isinstance(o, str):
            assert not re.search("[가-힣]", o) or path.endswith(".ko"), f"{path}: text without a translation"


def test_every_example_is_measured_and_used():
    ex, runs = {e["id"]: e for e in examples()}, academy.runs()
    assert set(ex) == set(runs)
    assert set().union(*(used_runs(raw(c)) for c in READY)) == set(runs)
    for i, r in runs.items():
        assert r["cmd"] == ex[i].get("cmd", "") and r["date"], i
        if r["state"] == "not_run":
            assert r["why"]
            continue
        assert r["exit"] == ex[i].get("exit", 0) and r["tool"], i
        assert all(re.search(x, r["out"], re.M) for x in ex[i].get("expect", [])), i
        assert not any(re.search(x, r["out"], re.M) for x in ex[i].get("absent", [])), i


def test_results_name_no_private_place():
    text = (academy.DIR / "runs.json").read_text("utf-8")
    assert not re.search(r"/home/(?!student)|\b(?:10|192\.168|172\.(?:1[6-9]|2\d|3[01]))(?:\.\d{1,3}){2,3}\b", text)


def test_only_this_computer_is_contacted():
    for e in examples():
        for host in re.findall(r"https?://([^/:'\" ]+)", e.get("cmd", "") + e.get("real", "")):
            assert host in ("127.0.0.1", "localhost"), e["id"]


def test_the_shown_code_is_the_code_that_ran():
    lab = re.sub(r"\s+", " ", (ROOT / "scripts" / "academy_lab.py").read_text("utf-8"))
    (pick,) = [b for b in raw("ch12")["blocks"] if b["t"] == "pick"]
    for i in pick["items"]:
        if i["id"] in ("sqli", "xss", "csrf", "idor", "path", "auth"):
            (code,) = [b for b in i["blocks"] if b["t"] == "code"]
            for half in ("weak", "fixed"):
                for line in code[half].splitlines():
                    assert re.sub(r"\s+", " ", line.strip()) in lab, line
