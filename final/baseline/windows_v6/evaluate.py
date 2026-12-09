"""Summarize a completed offline batch against the labeled reference corpus."""
from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]


def read_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def evaluate(reports_dir: Path) -> dict:
    manifest = read_json(HERE / "samples.json")
    profile = read_json(HERE / "profile.json")
    reports = {}
    for path in reports_dir.glob("*/report.json"):
        report = read_json(path)
        sample_path = Path(report["sample"]).resolve().relative_to(ROOT).as_posix()
        if sample_path in reports:
            raise ValueError(f"Duplicate report for {sample_path}")
        reports[sample_path] = report
    expected = {sample["path"] for sample in manifest["samples"]}
    if reports.keys() != expected:
        raise ValueError(f"Missing reports: {sorted(expected - reports.keys())}. "
                         f"Unexpected reports: {sorted(reports.keys() - expected)}.")

    rows = []
    for sample in manifest["samples"]:
        path = sample["path"]
        report = reports[path]
        if report["sha256"] != sample["sha256"]:
            raise ValueError(f"Dump SHA-256 mismatch for {path}")
        if "vmsn_sha256" in sample:
            snapshot = (ROOT / path).with_suffix(".vmsn")
            if hashlib.sha256(snapshot.read_bytes()).hexdigest() != sample["vmsn_sha256"]:
                raise ValueError(f"Snapshot SHA-256 mismatch for {snapshot.name}")
        evidence = report["decision_evidence"]
        yara = report["yara"]
        if (evidence["policy_version"] != profile["decision_policy"]
                or report["tools"]["volatility_engine_sha256"] != profile["volatility_engine_sha256"]
                or yara["version"] != profile["yara_engine_version"]
                or sorted(source["sha256"] for source in yara["rule_sources"]) != sorted(profile["yara_rule_sha256s"])):
            raise ValueError(f"Report provenance differs from the calibrated toolchain for {path}")

        metrics = report["baseline_metrics"]
        review = report["human_review"]
        if ("case_key" in review) != (review["status"] == "required"):
            raise ValueError(f"Unexpected human review case state for {path}")
        rows.append({
            "path": path, "sha256": report["sha256"], "size_bytes": report["size_bytes"],
            "reference": sample["reference"], "kernel_symbol_id": report["kernel_symbol_id"],
            "plugins": {name: {"status": plugin["status"], "rows": plugin.get("row_count")}
                        for name, plugin in report["volatility"].items()},
            "yara_status": yara["status"], "matched_rules": [match["rule"] for match in yara["matches"]],
            "correlated_processes": (len(metrics["correlated_psscan_only_malfind_pids"])
                                     if evidence["correlated_pids"] is not None else None),
            "missing_checks": evidence["missing_checks"], "supporting_rules": evidence["supporting_rules"],
            "supporting_indicators": evidence["supporting_indicators"],
            "review_rules": evidence["review_rules"], "verdict": report["verdict"],
            "reason": report["verdict_reason"], "human_review_status": review["status"],
            "baseline_status": report["baseline_comparison"]["status"],
        })

    clean = [row for row in rows if row["reference"] == "clean_control"]
    positive = [row for row in rows if row["reference"] == "scenario_positive"]
    return {
        "profile_version": profile["version"], "decision_policy": profile["decision_policy"],
        "volatility_engine_sha256": profile["volatility_engine_sha256"],
        "yara_engine_version": profile["yara_engine_version"], "evaluated": len(rows),
        "by_reference": {label: dict(Counter(row["verdict"] for row in group))
                         for label, group in (("clean_control", clean), ("scenario_positive", positive))},
        "review_status": dict(Counter(row["human_review_status"] for row in rows)),
        "complete_required_checks": sum(not row["missing_checks"] for row in rows),
        "clean_flagged_malicious": sum(row["verdict"] == "Malicious" for row in clean),
        "positive_returned_safe": sum(row["verdict"] == "Safe" for row in positive),
        "samples": rows,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reports_dir", type=Path)
    parser.add_argument("--output", type=Path, help="Write the evaluated results to this JSON file")
    args = parser.parse_args()
    results = json.dumps(evaluate(args.reports_dir), indent=2) + "\n"
    if args.output:
        args.output.write_text(results, encoding="utf-8")
    else:
        print(results, end="")


if __name__ == "__main__":
    main()
