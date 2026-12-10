"""Print the saved Windows v7 results without opening any dumps."""
from pathlib import Path

from .evaluate import HERE, read_json


def main() -> None:
    results = read_json(HERE / "results.json")
    print(f"Windows baseline v{results['profile_version']} | Policy {results['decision_policy']} | "
          f"{results['complete_required_checks']}/{results['evaluated']} complete")
    for view, counts in results["views"].items():
        print(f"{view}: " + ", ".join(f"{key.upper()}={count}" for key, count in counts.items()))
    print("\nSample | YARA matches | Behavior evidence | Verdict | Review status")
    for row in results["samples"]:
        print(f"{Path(row['path']).name} | {len(row['matched_rules'])} | "
              f"{row['views']['behavior_only']} | {row['verdict']} | {row['human_review_status']}")


if __name__ == "__main__":
    main()
