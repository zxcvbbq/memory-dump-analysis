# Memory Dump Analysis

Analyze saved memory dumps offline with Volatility-compatible plugins and YARA-X. The tool writes HTML, JSON and CSV reports. MemProcFS can optionally cross-check process IDs.

## Setup on Windows

Use Python 3.10 or newer from the repository root. Install the dependencies and make a Windows x64 `vol-rs.exe` and local Windows symbols available. The command below accepts the path to your engine. [vol-rs build and symbol setup](https://github.com/zxcvbbq/vol-rs)

```powershell
py -m venv .venv
$python = '.\.venv\Scripts\python.exe'
& $python -m pip install -r .\final\requirements.txt
& $python .\poc_memory_rules.py -f '<path-to-memory-dump>' --volatility '<path-to-vol-rs.exe>' --output .\output
```

The default scan compiles the bundled 15 rules once and scans each dump once. Open `output/<dump-name>/report.html`. The same directory contains `report.json` and plugin output in `raw/`. FileScan paths are processed in memory and the report records only aggregate evidence from that plugin. An input directory also produces `summary.html` and `summary.csv`. Use authorized dumps and keep detailed outputs local.

| Option | Use |
| --- | --- |
| `--yara <file-or-folder>` | Supply a custom set of self-contained YARA rules |
| `--memprocfs` | Cross-check process IDs using the optional `memprocfs` Python binding |
| `--platform windows` or `--platform linux` | Set the OS when automatic detection cannot identify it |
| `--baseline <profile.json>` | Compare with a custom profile |
| `--baseline none` | Run without baseline comparison |

## Read the verdict

| Verdict | Policy 5 behavior |
| --- | --- |
| `Malicious` | A verified Cobalt Strike pattern cluster, corroborated RedLine indicators, or a verified ransomware rule pair corroborated by Windows file objects meets the configured threshold. |
| `Review/required` | Ambiguous evidence calls for a human assessment and receives a `case_key`. |
| `Review/technical_block` | A required check is incomplete and there is insufficient positive evidence to decide. |
| `Review/coverage_gap` | The applicable Windows profile could not validate the result. Check the report for the unmet condition. |
| `Safe` | Required checks completed and configured indicators were below the decision thresholds. The default Windows profile also requires matching kernel, engine, policy, YARA-X version and rule hashes. |

## Tests and baseline demo

```powershell
& $python -m unittest discover -s tests -v
& $python -m final.baseline.windows_v6.demo
```

The demo reads saved counts and decisions from an 11-image regression run. Six controls came from one desktop VM and five images were labeled positive from their scenarios. The run classified six controls as `Safe` and four positives as `Malicious`. One positive remained `Review/coverage_gap` and no case entered the manual review queue. These counts describe the regression corpus. [Results](final/baseline/windows_v6/results.json) · [Profile](final/baseline/windows_v6/profile.json) · [Rule catalog](final/rules/README.md)

To reproduce the baseline evaluation, place your authorized copies of the inputs at the relative paths in `final/baseline/windows_v6/samples.json`. Run the scanner over that corpus with the matching engine and local symbols. Then pass the local output directory to the evaluator and demo.

```powershell
& $python -m final.baseline.windows_v6.evaluate .\output
& $python -m final.baseline.windows_v6.demo .\output
```
