# Memory Dump Analysis

Analyze saved memory dumps offline with Volatility-compatible plugins and YARA-X. The pipeline correlates process, memory, network, and signature evidence to classify each image as `Safe`, `Malicious`, or `Review`. It writes HTML, JSON, and CSV reports.

## Analysis workflow

```mermaid
flowchart LR
    A["Memory image"] --> P["Parallel analysis"]
    P --> B["vol-rs · Info, PsList, PsScan, Malfind, NetScan"]
    P --> C["YARA-X · 28 rules"]
    B --> J{"Windows and verified ransomware pair matches?"}
    C --> J
    J -->|"Yes"| D["FileScan"]
    J -->|"All other cases"| E["Correlate evidence"]
    D --> E
    F["Windows baseline"] --> E
    E --> G["Safe · Malicious · Review"]
    G --> H["HTML, JSON, CSV reports"]
```

After platform detection and SHA-256 hashing, the pipeline collects vol-rs plugin output while a separate YARA-X process scans the same image. The pipeline compiles the bundled **24 public rules and 4 project rules** once per run and scans each image once. PsList and PsScan identify processes and their lifetimes. Malfind and NetScan add memory and network evidence by PID, name, and timestamp. Once both branches finish, the pipeline runs FileScan on Windows images that match the verified ransomware rule pair. It then correlates the evidence and checks it against the Windows baseline. [Rule catalog](final/rules/README.md)

## Run on Windows

Use Python 3.10 or newer, a Windows x64 `vol-rs.exe`, and local symbols that match the memory image. Run from the repository root and supply your own image and engine paths. [vol-rs build and symbol setup](https://github.com/zxcvbbq/vol-rs)

```powershell
py -m venv .venv
$python = '.\.venv\Scripts\python.exe'
& $python -m pip install -r .\final\requirements.txt
& $python -I .\poc_memory_rules.py -f '<path-to-memory-image>' --volatility '<path-to-vol-rs.exe>' --output .\output
```

| Option | Use |
|---|---|
| `-f` | Analyze a memory image or a directory of images |
| `--yara` | Supply a file or directory of self-contained YARA rules |
| `--memprocfs` | Cross-check process IDs using the MemProcFS Python binding |
| `--platform` | Select `windows` or `linux` for the input image |
| `--baseline` | Select a JSON baseline profile |

Each image gets `report.html` and `report.json`. A directory scan adds `summary.html` and `summary.csv`. Use authorized memory images and store the images, plugin data, and detailed reports in an access-controlled location.

## Read the result

| Result | Evidence or action |
|---|---|
| `Malicious` | A verified Cobalt Strike cluster, corroborated RedLine indicators, or the ransomware rule pair with matching FileScan evidence reaches the decision threshold |
| `Safe` | Required checks complete, indicators stay below the decision thresholds, and the active profile passes |
| `Review/required` | Assess the rules and PIDs grouped under the image's `case_key` |
| `Review/technical_block` | Resolve the required checks listed in `human_review.checks` |
| `Review/coverage_gap` | Review the image configuration against the baseline and collect corroborating evidence |

## Evaluation

The evaluation corpus contains six controls from a Windows desktop VM and five scenario-positive images. All **11 images** completed the required checks. The pipeline returned **6 `Safe`, 4 `Malicious`, and 1 `Review/coverage_gap`**. The public YARA rules flagged **3/5** scenario-positive images, and the project rules flagged **4/5**. The combined pipeline flagged **5/5**, including the image routed to review. [Classification results](final/baseline/windows_v7/results.json) · [YARA comparison](final/baseline/windows_v7/results.csv)

Run the test suite from the repository root.

```powershell
& $python -m unittest discover -s tests -v
```
