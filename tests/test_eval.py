"""Offline checks of the evaluation's scoring code (the evaluation itself needs network)."""

import importlib.util
import random
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("run_eval", ROOT / "eval" / "run_eval.py")
ev = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ev)


def test_alias_groups_merge_chains():
    groups = ev.alias_groups(
        [
            {"id": "GHSA-a", "aliases": ["CVE-1"]},
            {"id": "PYSEC-1", "aliases": ["CVE-1"]},
            {"id": "GHSA-b", "aliases": []},
        ]
    )
    assert sorted(map(sorted, groups)) == [["CVE-1", "GHSA-a", "PYSEC-1"], ["GHSA-b"]]


def test_detection_counts_hits_misses_extras_and_duplicates():
    pkg = ("PyPI", "demo", "1.0")
    truth = {pkg: [frozenset({"GHSA-a", "PYSEC-1"}), frozenset({"GHSA-b"})]}
    reported = {pkg: [{"PYSEC-1"}, {"GHSA-a"}, {"GHSA-zzz"}], ("PyPI", "other", "2"): [{"X"}]}
    m = ev.detection(truth, reported)
    assert (m["tp"], m["fn"], m["fp"], m["duplicates"]) == (1, 1, 2, 1)
    assert m["misses"] == ["demo 1.0: GHSA-b"]


def test_render_templates_marks_secret_lines(tmp_path):
    (tmp_path / "a.env.tmpl").write_text("X=1\nKEY={{FAKE:github}}\n")
    truth = ev.render_templates(tmp_path, random.Random(1))
    assert truth == {("a.env", 2)}
    text = (tmp_path / "a.env").read_text()
    assert "{{FAKE" not in text and not (tmp_path / "a.env.tmpl").exists()


def test_package_verdicts():
    rows = [
        {"package": "a", "truth": "used", "label": "not_found", "reason": "imported, but no direct use of f"},
        {"package": "b", "truth": "used", "label": "not_found", "reason": "no import of b found"},
        {"package": "c", "truth": "unused", "label": "unknown", "reason": "dynamic imports"},
    ]
    v = {x["package"]: x["verdict"] for x in ev.package_verdicts([{"name": "p", "reachability": rows}])}
    assert v == {"a": "imported", "b": "not imported", "c": "unknown"}
    assert ev.package_confusion(ev.package_verdicts([{"name": "p", "reachability": rows}])) == {
        "tp": 1,
        "fp": 1,
        "fn": 1,
        "tn": 0,
    }
