#!/usr/bin/env python3
"""Offline unit tests: manifest parsing + report formatting against a canned
OSV response (no network). Plain asserts, run via `python3 tests/test_offline.py`.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import check_deps as cd

# --- manifest parsing -------------------------------------------------------

def test_requirements_txt():
    text = "flask==2.3.0\n# comment\ndjango==3.2.0\nrequests[security]==2.31.0\n-e .\n"
    assert cd.parse_requirements_txt(text) == [
        ("PyPI", "flask", "2.3.0"),
        ("PyPI", "django", "3.2.0"),
        ("PyPI", "requests", "2.31.0"),
    ]


def test_package_json():
    text = '{"dependencies": {"lodash": "^4.17.0"}, "devDependencies": {"left-pad": "1.3.0"}}'
    assert cd.parse_package_json(text) == [
        ("npm", "lodash", "4.17.0"),
        ("npm", "left-pad", "1.3.0"),
    ]


def test_package_lock_json():
    text = '''{"packages": {"": {}, "node_modules/lodash": {"version": "4.17.15"}}}'''
    assert cd.parse_package_lock_json(text) == [("npm", "lodash", "4.17.15")]


def test_go_mod():
    text = (
        "module example.com/foo\n\ngo 1.20\n\n"
        "require (\n\tgithub.com/gin-gonic/gin v1.7.0\n)\n\n"
        "require github.com/sirupsen/logrus v1.8.1\n"
    )
    assert cd.parse_go_mod(text) == [
        ("Go", "github.com/gin-gonic/gin", "v1.7.0"),
        ("Go", "github.com/sirupsen/logrus", "v1.8.1"),
    ]


# --- report formatting against a canned OSV vuln record --------------------

CANNED_VULN = {
    "id": "GHSA-35jh-r3h4-6jhm",
    "summary": "Command Injection in lodash",
    "aliases": ["CVE-2021-23337"],
    "database_specific": {"severity": "HIGH"},
    "affected": [
        {
            "package": {"name": "lodash", "ecosystem": "npm"},
            "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}],
        }
    ],
}


def test_format_report_vulnerable():
    out = cd.format_report("lodash", "2.4.0", "npm", [CANNED_VULN])
    assert out.startswith("VULN  npm:lodash@2.4.0 -- 1 advisory(ies):")
    assert "CVE-2021-23337" in out
    assert "[HIGH]" in out
    assert "upgrade to 4.17.21" in out


def test_format_report_safe():
    out = cd.format_report("lodash", "4.17.21", "npm", [])
    assert out == "OK    npm:lodash@4.17.21 -- no known advisories"


def test_format_report_dedupes_same_cve():
    dup = dict(CANNED_VULN, id="CVE-2021-23337-nvd-mirror")
    out = cd.format_report("lodash", "2.4.0", "npm", [CANNED_VULN, dup])
    assert out.count("CVE-2021-23337") == 1


def test_nearest_fixed_no_fix():
    no_fix = {
        "affected": [
            {"package": {"name": "foo"}, "ranges": [{"events": [{"introduced": "0"}]}]}
        ]
    }
    assert cd._nearest_fixed(no_fix, "foo") is None


TESTS = [v for k, v in sorted(globals().items()) if k.startswith("test_")]


def main():
    failed = 0
    for t in TESTS:
        try:
            t()
            print(f"PASS  {t.__name__}")
        except AssertionError as e:
            failed += 1
            print(f"FAIL  {t.__name__}: {e}")
    print(f"\n{len(TESTS) - failed}/{len(TESTS)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
