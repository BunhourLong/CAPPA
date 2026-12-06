"""Apply the image scan policy to OSV-Scanner JSON reports."""

from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path


def group_status(group: dict, vulnerabilities: dict, package: dict, source_type: str) -> tuple[str, str, str]:
    if source_type != "os":
        return "FAIL", "non-OS vulnerability", group.get("max_severity") or "unknown"

    try:
        score = float(group.get("max_severity") or "nan")
    except (TypeError, ValueError, OverflowError):
        score = math.nan
    severity = str(score) if math.isfinite(score) else "unknown"
    high = math.isfinite(score) and score >= 7.0
    names = {package["name"], package.get("os_package_name", package["name"])}
    ecosystem = package["ecosystem"].casefold()
    analysis = group.get("experimental_analysis") or {}
    unimportant = True

    for identifier in group["ids"]:
        vulnerability = vulnerabilities[identifier]
        matching = [
            entry
            for entry in vulnerability.get("affected", [])
            if entry["package"]["ecosystem"].casefold() == ecosystem and entry["package"]["name"] in names
        ]
        if any(
            event.get("fixed") for entry in matching for span in entry.get("ranges", []) for event in span["events"]
        ):
            return "FAIL", "fixable OS vulnerability", severity

        urgencies = [entry.get("ecosystem_specific", {}).get("urgency", "").casefold() for entry in matching]
        marked = analysis.get(identifier, {}).get("unimportant") is True
        unimportant &= marked or (bool(urgencies) and all(urgency == "unimportant" for urgency in urgencies))
        levels = {vulnerability.get("database_specific", {}).get("severity", "").casefold(), *urgencies}
        if "critical" in levels:
            severity = "critical"
            high = True
        elif "high" in levels and severity != "critical":
            severity = "high"
            high = True

    if unimportant:
        return "WARN", "unfixed unimportant OS vulnerability", severity
    if high:
        return "FAIL", "unfixed high/critical OS vulnerability", severity
    return "WARN", "unfixed OS vulnerability", severity


def check_report(label: str, path: str, exit_code: int) -> bool:
    if exit_code not in (0, 1):
        raise ValueError(f"scanner exit code {exit_code}")
    report = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(report, dict) or not isinstance(report.get("results"), list):
        raise ValueError("expected a JSON object with a results list")

    passed = True
    found = False
    for result in report["results"]:
        source_type = result["source"]["type"]
        if not isinstance(result["packages"], list):
            raise ValueError("expected a packages list")
        for entry in result["packages"]:
            package = entry["package"]
            records = entry.get("vulnerabilities", [])
            groups = entry.get("groups", [])
            if not isinstance(records, list) or not isinstance(groups, list):
                raise ValueError("expected lists for vulnerabilities and groups")
            vulnerabilities = {item["id"]: item for item in records}
            grouped_ids = set()
            for group in groups:
                ids = group["ids"]
                if not isinstance(ids, list) or not ids or not set(ids) <= vulnerabilities.keys():
                    raise ValueError("expected group IDs with matching vulnerability records")
                grouped_ids.update(ids)
                found = True
                status, reason, severity = group_status(group, vulnerabilities, package, source_type)
                print(
                    f"image={label!r} package={package['name']!r} version={package['version']!r} "
                    f"ids={','.join(ids)!r} severity={severity!r} {status} {reason}"
                )
                passed &= status != "FAIL"
            if vulnerabilities.keys() - grouped_ids:
                raise ValueError(f"package {package['name']!r} has ungrouped vulnerabilities")

    if not found:
        if exit_code == 1:
            raise ValueError("scanner exit code 1 with no findings")
        print(f"image={label!r} PASS no vulnerabilities")
    return passed


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", action="append", required=True, metavar="LABEL=PATH:EXIT_CODE")
    passed = True
    for spec in parser.parse_args(argv).report:
        label, separator, rest = spec.partition("=")
        path, colon, code = rest.rpartition(":")
        try:
            if not (label and separator and path and colon):
                raise ValueError("expected LABEL=PATH:EXIT_CODE")
            passed &= check_report(label, path, int(code))
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
            print(f"image={label!r} FAIL invalid scan report ({error})", file=sys.stderr)
            passed = False
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
