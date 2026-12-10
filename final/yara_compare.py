"""Compare the two YARA rule sets on the Windows v7 dump corpus."""

import argparse
import csv
import json
import sys
from pathlib import Path
from tempfile import NamedTemporaryFile

FINAL = Path(__file__).resolve().parent
WORKSPACE = FINAL.parent
MANIFEST = FINAL / "baseline" / "windows_v7" / "samples.json"
DEFAULT_OUTPUT = WORKSPACE / "outputs" / "yara_rule_comparison" / "results.csv"


def compare(output: Path) -> None:
    sys.path.insert(0, str(FINAL))  # Resolve the local helper when Python runs with -I.
    from poc_memory_rules import compile_yara, sha256_file, yara_matches

    groups = {}
    for group in ("vendor", "project"):
        folder = FINAL / "rules" / group
        rules, details = compile_yara(folder)
        if rules is None:
            raise SystemExit(f"{group}: {details['error']}")
        groups[group] = (folder, (rules, details))
        print(f"{group}: {details['rule_count']} rules, YARA-X {details['version']}", flush=True)

    samples = json.loads(MANIFEST.read_text(encoding="utf-8"))["samples"]
    rows = []
    for index, sample in enumerate(samples, start=1):
        dump = WORKSPACE / sample["path"]
        print(f"[{index}/{len(samples)}] {dump.name}", flush=True)
        if not dump.is_file() or sha256_file(dump) != sample["sha256"]:
            raise SystemExit(f"Missing dump or SHA-256 mismatch: {dump.name}")
        row = {"dump": dump.name, "reference": sample["reference"], "sha256": sample["sha256"]}
        for group, (folder, compiled) in groups.items():
            scan = yara_matches(dump, folder, compiled)
            if scan["status"] not in ("success", "no_match"):
                raise SystemExit(f"{dump.name} / {group}: {scan['error']}")
            matches = sorted(scan["matches"], key=lambda match: match["rule"])
            row.update({
                "yara_x_version": scan["version"],
                f"{group}_rules_compiled": scan["rule_count"],
                f"{group}_status": "match" if matches else "no_match",
                f"{group}_match_count": len(matches),
                f"{group}_matches": "; ".join(f"{match['rule']} ({len(match['strings'])})" for match in matches),
                f"{group}_seconds": scan["seconds"],
            })
            print(f"  {group}: {len(matches)} matching rules in {scan['seconds']:.2f} s", flush=True)
        rows.append(row)

    output.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(mode="w", encoding="utf-8-sig", newline="", dir=output.parent, delete=False) as handle:
        temporary = Path(handle.name)
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    temporary.replace(output)
    print(f"Wrote {len(rows)} rows to {output.name}", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT, help="Destination CSV")
    compare(parser.parse_args().output)
