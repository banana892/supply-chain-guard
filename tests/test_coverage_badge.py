import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("coverage_badge", ROOT / "scripts" / "coverage_badge.py")
badge = importlib.util.module_from_spec(spec)
spec.loader.exec_module(badge)


def test_badge_is_written_and_stale_badges_fail(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(badge, "ROOT", tmp_path)
    monkeypatch.setattr(badge, "BADGE", tmp_path / "coverage.svg")

    def measured(pct):
        (tmp_path / "coverage.json").write_text(json.dumps({"totals": {"percent_covered": pct}}))

    measured(95.9)
    assert badge.main(["--check"]) == 1  # no badge yet
    assert badge.main([]) == 0
    svg = (tmp_path / "coverage.svg").read_text()
    assert "coverage: 95%" in svg and "#2e7d32" in svg  # rounded down, never overstated
    measured(94.2)
    assert badge.main(["--check"]) == 0  # within one point: Python versions differ slightly
    measured(91.0)
    assert badge.main(["--check"]) == 1
    assert "stale" in capsys.readouterr().out
