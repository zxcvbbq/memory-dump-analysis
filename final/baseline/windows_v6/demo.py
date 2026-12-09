"""Show the Windows baseline results and optionally replay RedLine and ransomware decisions."""
from __future__ import annotations

import argparse
from pathlib import Path

from final import poc_memory_rules as pipeline

from .evaluate import HERE, evaluate, read_json


def show_results(results: dict) -> None:
    review = results["review_status"]
    print(f"Baseline v{results['profile_version']} | Policy {results['decision_policy']}")
    print(f"Required checks complete: {results['complete_required_checks']}/{results['evaluated']}")
    for reference, counts in results["by_reference"].items():
        print(f"{reference}: " + ", ".join(f"{verdict}={count}" for verdict, count in counts.items()))
    print(f"Human cases: {review.get('required', 0)} | Coverage gaps: {review.get('coverage_gap', 0)}"
          f" | Technical blocks: {review.get('technical_block', 0)}")
    print()
    print("Sample | Verdict | Review status | Decision evidence")
    for row in results["samples"]:
        indicators = [
            (f"{item['id']} ({item['renamed_files']} documents ending in {item['suffix']}, "
             f"{item['note_directories']} note directories)") if item["id"] == pipeline.RANSOMWARE_FILE_INDICATOR
            else f"{item['id']} (PID {item['pid']})"
            for item in row["supporting_indicators"]
        ]
        evidence = ", ".join(row["supporting_rules"] + indicators) or row["reason"]
        sample = Path(row["path"])
        print(f"{sample.parent.name}/{sample.name} | {row['verdict']} | {row['human_review_status']} | {evidence}")


def report_with_indicator(reports_dir: Path, results: dict, indicator: str) -> dict:
    target = next(row for row in results["samples"] if any(
        item["id"] == indicator for item in row["supporting_indicators"]
    ))
    reports = (read_json(path) for path in reports_dir.glob("*/report.json"))
    return next(report for report in reports if report["sha256"] == target["sha256"])


def replay_redline(reports_dir: Path, results: dict, profile: dict) -> None:
    report = report_with_indicator(reports_dir, results, pipeline.REDLINE_INDICATOR)
    redline = report["decision_evidence"]
    pids = {item["pid"] for item in redline["supporting_indicators"] if item["id"] == pipeline.REDLINE_INDICATOR}
    connections = report["connections"]
    without_pid = [connection for connection in connections if connection["pid"] not in pids]
    print("\nRedLine decision replay (changes held in memory)")
    for label, rows, expected in (
        ("Observed evidence", connections, ("Malicious", "not_required")),
        ("Without NetScan records for the matching PID", without_pid, ("Review", "coverage_gap")),
    ):
        report["connections"] = rows
        pipeline.apply_baseline_and_verdict(report, profile)
        actual = (report["verdict"], report["human_review"]["status"])
        if actual != expected:
            raise ValueError(f"{label}: expected {expected}, got {actual}")
        print(f"{label} -> {actual[0]}/{actual[1]}")


def replay_file_artifacts(reports_dir: Path, results: dict, profile: dict) -> None:
    report = report_with_indicator(reports_dir, results, pipeline.RANSOMWARE_FILE_INDICATOR)
    print(f"\nRansomware decision replay for {Path(report['sample']).name} (changes held in memory)")
    for label, artifacts, expected in (
        ("YARA-X and observed FileScan evidence", report["ransomware_file_artifacts"], ("Malicious", "not_required")),
        ("Same YARA-X matches without FileScan corroboration", [], ("Review", "coverage_gap")),
    ):
        report["ransomware_file_artifacts"] = artifacts
        pipeline.apply_baseline_and_verdict(report, profile)
        actual = (report["verdict"], report["human_review"]["status"])
        if actual != expected:
            raise ValueError(f"{label}: expected {expected}, got {actual}")
        print(f"{label} -> {actual[0]}/{actual[1]}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reports_dir", nargs="?", type=Path, help="Local reports to verify and replay")
    args = parser.parse_args()
    results = evaluate(args.reports_dir) if args.reports_dir else read_json(HERE / "results.json")
    show_results(results)
    if args.reports_dir:
        profile = read_json(HERE / "profile.json")
        replay_redline(args.reports_dir, results, profile)
        replay_file_artifacts(args.reports_dir, results, profile)


if __name__ == "__main__":
    main()
