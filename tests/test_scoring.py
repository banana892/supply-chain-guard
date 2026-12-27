import pytest

from supply_chain_guard.models import Dependency, Finding, Reachability
from supply_chain_guard.scoring import cvss3_base_score, fixed_version, score, severity


@pytest.mark.parametrize(
    ("vector", "expected"),
    [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
        ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
        ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", 5.9),
        ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", 9.9),
        ("CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H", 7.2),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
        ("CVSS:3.1/AV:X/AC:L", None),  # malformed
        ("garbage", None),
    ],
)
def test_cvss3_base_score(vector, expected):
    assert cvss3_base_score(vector) == expected


def test_severity_prefers_github_label_and_normalizes_moderate():
    v = {
        "database_specific": {"severity": "MODERATE"},
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
    }
    assert severity(v) == ("MEDIUM", 9.8)


def test_severity_from_cvss_when_no_label():
    v = {"severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}]}
    assert severity(v) == ("HIGH", 7.5)


def test_severity_unknown_when_only_cvss4_or_nothing():
    assert severity({"severity": [{"type": "CVSS_V4", "score": "CVSS:4.0/AV:N"}]}) == (None, None)
    assert severity({}) == (None, None)


LODASH_VULN = {
    "affected": [
        {
            "package": {"name": "lodash", "ecosystem": "npm"},
            "ranges": [{"events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}],
        },
        {"package": {"name": "lodash-es", "ecosystem": "npm"}, "ranges": [{"events": [{"fixed": "4.99.0"}]}]},
        {
            "package": {"name": "lodash", "ecosystem": "RubyGems"},
            "ranges": [{"events": [{"fixed": "4.17.18"}]}],
        },
    ]
}


def test_fixed_version_matches_only_this_package_and_ecosystem():
    assert fixed_version(LODASH_VULN, "lodash", "npm", "4.17.15") == "4.17.21"


def test_fixed_version_picks_lowest_fix_above_current_across_branches():
    v = {
        "affected": [
            {
                "package": {"name": "PyYAML", "ecosystem": "PyPI"},
                "ranges": [
                    {"events": [{"introduced": "0"}, {"fixed": "4.2b1"}]},
                    {"events": [{"introduced": "5.1"}, {"fixed": "5.4"}]},
                    {"events": [{"introduced": "5.1"}, {"fixed": "5.3.1"}]},
                ],
            }
        ]
    }
    assert fixed_version(v, "pyyaml", "PyPI", "5.3") == "5.3.1"  # name normalized, 4.2b1 is below current


def test_no_fix_when_only_last_affected_or_unparseable():
    v = {
        "affected": [
            {
                "package": {"name": "x", "ecosystem": "npm"},
                "ranges": [{"events": [{"introduced": "0"}, {"last_affected": "1.0.0"}]}],
            }
        ]
    }
    assert fixed_version(v, "x", "npm", "0.5.0") is None
    assert fixed_version(LODASH_VULN, "lodash", "npm", "not-a-version") is None


def _finding(sev, reach, fixed="9.9.9"):
    vuln = {
        "id": "GHSA-fake",
        "database_specific": {"severity": sev} if sev else {},
        "affected": [
            {
                "package": {"name": "pkg", "ecosystem": "PyPI"},
                "ranges": [{"events": [{"introduced": "0"}] + ([{"fixed": fixed}] if fixed else [])}],
            }
        ],
    }
    return Finding(Dependency("pkg", "1.0", "PyPI", True, "requirements.txt"), vuln, reach)


FUNC = Reachability("reachable", "uses x", "function", ["a.py:1"])
IMPORT = Reachability("reachable", "imported", "import", ["a.py:1"])
UNKNOWN = Reachability("unknown", "indirect")
NOT_FOUND = Reachability("not_found", "no import")


@pytest.mark.parametrize(
    ("sev", "reach", "fixed", "total", "priority"),
    [
        ("CRITICAL", FUNC, "9.9.9", 100, "P1"),
        ("HIGH", IMPORT, "9.9.9", 78, "P1"),
        ("HIGH", UNKNOWN, "9.9.9", 68, "P2"),
        ("CRITICAL", NOT_FOUND, "9.9.9", 65, "P2"),
        ("MEDIUM", NOT_FOUND, None, 30, "P4"),
        ("LOW", NOT_FOUND, None, 17, "P4"),
        (None, IMPORT, None, 55, "P2"),  # unknown severity treated as MEDIUM
    ],
)
def test_score_totals_and_priorities(sev, reach, fixed, total, priority):
    s = score(_finding(sev, reach, fixed))
    assert (s.total, s.priority) == (total, priority)
    assert len(s.reasons) == 3
    assert sum(int(r.rsplit("+", 1)[1]) for r in s.reasons) == s.total  # explanation adds up


def test_reachable_always_outranks_not_found_at_same_severity():
    assert score(_finding("HIGH", IMPORT)).total > score(_finding("HIGH", UNKNOWN)).total
    assert score(_finding("HIGH", UNKNOWN)).total > score(_finding("HIGH", NOT_FOUND)).total
    assert score(_finding("HIGH", NOT_FOUND)).total > 0


def test_explanations_are_readable():
    s = score(_finding(None, NOT_FOUND, None))
    assert s.reasons == [
        "severity not published, treated as MEDIUM: +25",
        "no use found (not proof of safety): +5",
        "no fixed version published: +0",
    ]
