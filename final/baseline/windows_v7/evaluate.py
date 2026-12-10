"""Evaluate Windows v7 from saved plugin reports and a fresh YARA-X scan."""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path
from tempfile import NamedTemporaryFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SAVED_REPORTS = ROOT / "tmp" / "baseline-volatility-reports"


def read_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def confusion(rows: list[dict], view: str) -> dict:
    counts = dict.fromkeys(("tp", "tn", "fp", "fn", "unavailable"), 0)
    for row in rows:
        flagged = row["views"][view]
        positive = row["reference"] == "scenario_positive"
        key = "unavailable" if flagged is None else (
            ("tp" if positive else "fp") if flagged else ("fn" if positive else "tn")
        )
        counts[key] += 1
    return counts


def evaluate(reports_dir: Path, workspace: Path) -> dict:
    sys.path.insert(0, str(HERE.parents[1]))  # Resolve the pipeline under Python -I.
    import poc_memory_rules as pipeline

    samples = read_json(HERE / "samples.json")["samples"]
    profile = read_json(HERE / "profile.json")
    reports = {}
    for path in sorted(reports_dir.glob("*/report.json")):
        report = read_json(path)
        digest = report["sha256"]
        if digest in reports:
            raise ValueError(f"Duplicate saved report for SHA-256 {digest}")
        reports[digest] = report
    if reports.keys() != {sample["sha256"] for sample in samples}:
        raise ValueError("Saved reports must cover exactly the SHA-256 values in the Windows v7 manifest.")

    compiled = pipeline.compile_yara(pipeline.DEFAULT_RULES)
    rules, details = compiled
    if rules is None:
        raise ValueError(details["error"])
    if (details["version"] != profile["yara_engine_version"]
            or details["rule_count"] != profile["yara_rule_count"]
            or sorted(item["sha256"] for item in details["rule_sources"]) != sorted(profile["yara_rule_sha256s"])):
        raise ValueError("Compiled rule pack differs from the Windows v7 profile.")

    rows = []
    for index, sample in enumerate(samples, 1):
        dump = workspace / sample["path"]
        print(f"[{index}/{len(samples)}] {dump.name}", file=sys.stderr, flush=True)
        report = reports[sample["sha256"]]
        if (report["platform"] != profile["platform"]
                or report["tools"]["volatility_engine_sha256"] != profile["volatility_engine_sha256"]
                or report["volatility"]["network"]["plugin"] != pipeline.PLATFORM_PLUGINS["windows"]["network"]):
            raise ValueError(f"Saved report provenance differs from the expected toolchain for {dump.name}")
        if dump.stat().st_size != report["size_bytes"] or pipeline.sha256_file(dump) != sample["sha256"]:
            raise ValueError(f"Dump size or SHA-256 mismatch for {dump.name}")
        if "vmsn_sha256" in sample and pipeline.sha256_file(dump.with_suffix(".vmsn")) != sample["vmsn_sha256"]:
            raise ValueError(f"Snapshot SHA-256 mismatch for {dump.name}")

        scan = pipeline.yara_matches(dump, pipeline.DEFAULT_RULES, compiled)
        if scan["status"] not in {"success", "no_match"}:
            raise ValueError(f"YARA-X scan failed for {dump.name}: {scan['error']}")
        if pipeline.has_ransomware_rule_pair(scan) and "filescan" not in report["volatility"]:
            raise ValueError(f"Saved FileScan report required for {dump.name}")
        report["yara"] = scan
        pipeline.apply_baseline_and_verdict(report, profile)

        evidence = report["decision_evidence"]
        review = report["human_review"]
        if review.get("case_key") != (f"{sample['sha256']}:evidence_review" if review["status"] == "required" else None):
            raise ValueError(f"Unexpected review case key for {dump.name}")
        raw_matches = sorted({match["rule"] for match in scan["matches"]})
        indicators = sorted({item["id"] for item in evidence["supporting_indicators"]})
        behavior = bool(evidence["correlated_pids"]) or any(
            item in indicators for item in (pipeline.REDLINE_INDICATOR, pipeline.STRUCTURAL_INDICATOR)
        )
        behavior_complete = all(report["volatility"][name]["status"] == "success"
                                for name in ("info", "pslist", "psscan", "malfind", "network"))
        behavior_complete = behavior_complete and bool(report["baseline_metrics"]["pslist_processes"])
        rows.append({
            "path": sample["path"], "sha256": sample["sha256"], "reference": sample["reference"],
            "kernel_symbol_id": report["kernel_symbol_id"],
            "plugin_status": {name: plugin["status"] for name, plugin in report["volatility"].items()},
            "yara_status": scan["status"], "matched_rules": raw_matches,
            "supporting_rules": evidence["supporting_rules"], "review_rules": evidence["review_rules"],
            "indicator_ids": indicators, "structural_process_pids": evidence["structural_process_pids"],
            "correlated_pids": evidence["correlated_pids"], "missing_checks": evidence["missing_checks"],
            "baseline_status": report["baseline_comparison"]["status"],
            "verdict": report["verdict"], "human_review_status": review["status"],
            "case_key": review.get("case_key"),
            "views": {"yara_only": bool(raw_matches),
                      "behavior_only": True if behavior else (False if behavior_complete else None),
                      "combined": None if review["status"] == "technical_block" else report["verdict"] != "Safe"},
        })

    by_reference = {label: dict(Counter(row["verdict"] for row in rows if row["reference"] == label))
                    for label in ("clean_control", "scenario_positive")}
    return {
        "profile_version": profile["version"], "decision_policy": profile["decision_policy"],
        "plugin_source": "Native plugin reports kept in the local analysis archive for the same SHA-256 values",
        "volatility_engine_sha256": profile["volatility_engine_sha256"],
        "yara_engine_version": details["version"], "yara_rule_count": details["rule_count"],
        "evaluated": len(rows), "complete_required_checks": sum(not row["missing_checks"] for row in rows),
        "by_reference": by_reference, "review_status": dict(Counter(row["human_review_status"] for row in rows)),
        "views": {view: confusion(rows, view) for view in ("yara_only", "behavior_only", "combined")},
        "samples": rows,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reports_dir", type=Path, nargs="?", default=SAVED_REPORTS,
                        help="Directory of saved sample reports")
    parser.add_argument("--workspace", type=Path, default=ROOT, help="Root containing the manifest's dump paths")
    parser.add_argument("--output", type=Path, help="Write the evaluated results to this JSON file")
    args = parser.parse_args()
    results = json.dumps(evaluate(args.reports_dir, args.workspace), indent=2) + "\n"
    if args.output is None:
        print(results, end="")
        return
    with NamedTemporaryFile(mode="w", encoding="utf-8", dir=args.output.parent, delete=False) as handle:
        temporary = Path(handle.name)
        handle.write(results)
    try:
        temporary.replace(args.output)
    finally:
        temporary.unlink(missing_ok=True)
    print(f"Wrote evaluation for {len(read_json(args.output)['samples'])} dumps", file=sys.stderr)


if __name__ == "__main__":
    main()
