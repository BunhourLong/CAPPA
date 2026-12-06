from __future__ import annotations

import json

import pytest

from scripts.check_osv_image import main


def affected(ecosystem="Debian:13", name="openssl", urgency="medium", *, fixed=False):
    events = [{"introduced": "0"}]
    if fixed:
        events.append({"fixed": "3.5.1-2"})
    return {
        "package": {"name": name, "ecosystem": ecosystem},
        "ecosystem_specific": {"urgency": urgency},
        "ranges": [{"type": "ECOSYSTEM", "events": events}],
    }


def vulnerability(*affected_entries, severity="", identifier="DEBIAN-CVE-2026-1234"):
    return {"id": identifier, "database_specific": {"severity": severity}, "affected": list(affected_entries)}


def report(*vulnerabilities, score="", analysis=None, source_type="os", grouped=True):
    package = {"name": "libssl3t64", "os_package_name": "openssl", "version": "3.5.1-1", "ecosystem": "Debian:13"}
    group = {
        "ids": [item["id"] for item in vulnerabilities],
        "max_severity": score,
        "experimental_analysis": analysis or {},
    }
    return {
        "results": [
            {
                "source": {"type": source_type},
                "packages": [
                    {"package": package, "groups": [group] if grouped else [], "vulnerabilities": list(vulnerabilities)}
                ],
            }
        ]
    }


def write_report(tmp_path, data, code=1, label="api"):
    path = tmp_path / f"{label}.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return ["--report", f"{label}={path}:{code}"]


def test_clean_report(tmp_path):
    assert main(write_report(tmp_path, {"results": []}, code=0)) == 0


@pytest.mark.parametrize(("score", "urgency"), [("5.3", "medium"), ("3.7", "low"), ("", "not yet assigned")])
def test_unfixed_non_high_os_warns(tmp_path, capsys, score, urgency):
    data = report(vulnerability(affected(urgency=urgency)), score=score)
    assert main(write_report(tmp_path, data)) == 0
    output = capsys.readouterr().out.lower()
    for value in ("api", "warn", "unfixed", "libssl3t64", "3.5.1-1", "debian-cve-2026-1234", score or "unknown"):
        assert value in output


@pytest.mark.parametrize("analysis", [False, True])
def test_high_cvss_unimportant_os_warns(tmp_path, capsys, analysis):
    if analysis:
        data = report(
            vulnerability(affected(urgency="not yet assigned"), severity="CRITICAL"),
            score="9.8",
            analysis={"DEBIAN-CVE-2026-1234": {"unimportant": True}},
        )
    else:
        data = report(vulnerability(affected(urgency="unimportant"), severity="CRITICAL"), score="9.8")
    assert main(write_report(tmp_path, data)) == 0
    assert "unimportant" in capsys.readouterr().out.lower()


def test_mixed_group_does_not_inherit_unimportant(tmp_path, capsys):
    data = report(
        vulnerability(affected(urgency="unimportant")),
        vulnerability(affected(urgency="high"), identifier="DEBIAN-CVE-2026-2345"),
        score="9.8",
        analysis={"DEBIAN-CVE-2026-1234": {"unimportant": True}},
    )
    assert main(write_report(tmp_path, data)) == 1
    assert "DEBIAN-CVE-2026-2345" in capsys.readouterr().out


def test_unimportant_requires_all_matching_affected_entries(tmp_path):
    data = report(vulnerability(affected(urgency="unimportant"), affected(urgency="medium")), score="9.8")
    assert main(write_report(tmp_path, data)) == 1


@pytest.mark.parametrize("name", ["libssl3t64", "openssl"])
def test_fixable_low_os_fails(tmp_path, capsys, name):
    data = report(vulnerability(affected(ecosystem="debian:13", name=name, urgency="low", fixed=True)), score="3.7")
    assert main(write_report(tmp_path, data)) == 1
    assert "fixable" in capsys.readouterr().out.lower()


def test_fixable_unimportant_os_still_fails(tmp_path):
    data = report(vulnerability(affected(urgency="unimportant", fixed=True)), score="9.8")
    assert main(write_report(tmp_path, data)) == 1


def test_fixed_unrelated_affected_entries_do_not_count(tmp_path, capsys):
    data = report(
        vulnerability(
            affected(),
            affected(ecosystem="Debian:12", urgency="critical", fixed=True),
            affected(ecosystem="Debian:14", urgency="high", fixed=True),
            affected(name="perl", urgency="critical", fixed=True),
        ),
        score="5.3",
    )
    assert main(write_report(tmp_path, data)) == 0
    assert "unfixed" in capsys.readouterr().out.lower()


@pytest.mark.parametrize(
    ("score", "severity", "urgency"),
    [
        ("7.5", "", "medium"),
        ("9.8", "", "medium"),
        ("", "HIGH", "medium"),
        ("", "CRITICAL", "medium"),
        ("", "", "high"),
        ("", "", "critical"),
        ("NaN", "HIGH", "medium"),
        ("inf", "", "high"),
    ],
)
def test_unfixed_high_or_critical_os_fails(tmp_path, score, severity, urgency):
    data = report(vulnerability(affected(urgency=urgency), severity=severity), score=score)
    assert main(write_report(tmp_path, data)) == 1


@pytest.mark.parametrize("score", ["NaN", "inf", "-inf", "invalid"])
def test_invalid_score_is_not_high_severity(tmp_path, score):
    data = report(vulnerability(affected(urgency="low")), score=score)
    assert main(write_report(tmp_path, data)) == 0


@pytest.mark.parametrize("score", ["3.7", ""])
def test_non_os_findings_fail(tmp_path, score):
    data = report(vulnerability(affected(urgency="low")), source_type="artifact", score=score)
    assert main(write_report(tmp_path, data)) == 1


def test_ungrouped_vulnerability_fails(tmp_path):
    data = report(vulnerability(affected()), grouped=False)
    assert main(write_report(tmp_path, data)) == 1


@pytest.mark.parametrize("code", [2, 127])
def test_scanner_error_codes_fail(tmp_path, capsys, code):
    assert main(write_report(tmp_path, {"results": []}, code=code)) == 1
    assert str(code) in capsys.readouterr().err


@pytest.mark.parametrize(
    ("data", "code"),
    [({"results": []}, 1), ({}, 0), ([], 0), ({"results": {}}, 0), ({"results": [None]}, 0)],
)
def test_bad_report_shape_fails(tmp_path, data, code):
    assert main(write_report(tmp_path, data, code=code)) == 1


@pytest.mark.parametrize("field", ["groups", "vulnerabilities"])
def test_bad_package_shape_fails(tmp_path, field):
    data = report(grouped=False)
    data["results"][0]["packages"][0][field] = {}
    assert main(write_report(tmp_path, data, code=0)) == 1


def test_missing_or_corrupt_json_fails(tmp_path):
    path = tmp_path / "api.json"
    args = ["--report", f"api={path}:0"]
    assert main(args) == 1
    path.write_text("{broken", encoding="utf-8")
    assert main(args) == 1


def test_invalid_report_arg_does_not_hide_other_results(tmp_path, capsys):
    data = report(vulnerability(affected()), score="9.8")
    assert main(["--report", "invalid", *write_report(tmp_path, data, label="engine")]) == 1
    output = capsys.readouterr()
    assert "invalid" in output.err
    assert "engine" in output.out


def test_reports_both_images_before_failing(tmp_path, capsys):
    data = report(vulnerability(affected()), score="9.8")
    api = write_report(tmp_path, data, label="api")
    engine = write_report(tmp_path, data, label="engine")
    assert main(api + engine) == 1
    output = capsys.readouterr().out
    assert "api" in output
    assert "engine" in output
