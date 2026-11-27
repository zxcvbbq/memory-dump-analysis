# Memory Dump Analysis

Project 1 prototype for analyzing saved memory dumps. It reads process, network, and memory artifacts with Volatility-compatible plugins, scans the dump with YARA, and generates a standalone HTML report for each input. MemProcFS can optionally cross-check the process list.

## Setup on Windows

Clone this repository and open PowerShell in the repository root. Use Python 3.10 or newer.

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r .\final\requirements.txt
```

### Install the analysis engine

Build the Windows x64 executable from [zxcvbbq/vol-rs](https://github.com/zxcvbbq/vol-rs/tree/fb4a2eef09ea81312ee94c933989c20f6ea34245). Run the following from a PowerShell session with Rust and the Visual Studio C++ build tools available.

```powershell
git clone https://github.com/zxcvbbq/vol-rs.git ..\vol-rs
git -C ..\vol-rs checkout fb4a2eef09ea81312ee94c933989c20f6ea34245
cargo build --release --locked --manifest-path ..\vol-rs\Cargo.toml
New-Item -ItemType Directory -Force .\final\tools | Out-Null
Copy-Item ..\vol-rs\target\release\vol-rs.exe .\final\tools\vol-rs.exe
```

Use `--volatility <path-to-executable>` to select a different compatible engine. Make the symbols for the dump available to the engine. See the [vol-rs symbol setup](https://github.com/zxcvbbq/vol-rs/tree/fb4a2eef09ea81312ee94c933989c20f6ea34245#symbols).

### Download the default YARA rules

The default Windows baseline references the exact YARA Forge Core rule pack below. If you already have a rule file or folder, pass its path with `--yara` instead.

```powershell
$rulesTemp = Join-Path ([System.IO.Path]::GetTempPath()) ("memory-dump-rules-" + [guid]::NewGuid())
New-Item -ItemType Directory $rulesTemp | Out-Null
$archive = Join-Path $rulesTemp "core.zip"
Invoke-WebRequest "https://github.com/YARAHQ/yara-forge/releases/download/20261122/yara-forge-rules-core.zip" -OutFile $archive
Expand-Archive -LiteralPath $archive -DestinationPath $rulesTemp
$rules = Join-Path $rulesTemp "packages/core/yara-rules-core.yar"
$expected = "342de234eedfcdc02c767da571d3c73582508e586f027b875d3d3132d81a853e"
if ((Get-FileHash -LiteralPath $rules -Algorithm SHA256).Hash -ne $expected) {
    throw "Unexpected YARA rule pack SHA-256"
}
Copy-Item -LiteralPath $rules -Destination .\final\rules\yara-forge-core-20261122.yar
```

## Analyze one dump

```powershell
.\.venv\Scripts\python.exe .\poc_memory_rules.py -f "D:\dumps\memory.dmp" --output ".\output"
```

Open `output/<dump-name>/report.html`. The same directory contains `report.json` and the original plugin outputs in `raw/`. The terminal prints the verdict and HTML path. Passing a directory with multiple dumps also creates `summary.html` and `summary.csv`.

| Option | Use |
| --- | --- |
| `--yara <file-or-folder>` | Use a different set of YARA rules |
| `--memprocfs` | Cross-check process IDs with MemProcFS. Install `memprocfs` in the Python environment first |
| `--platform windows` or `--platform linux` | Set the OS when automatic detection cannot identify it |
| `--baseline <profile.json>` | Compare with a custom baseline |
| `--baseline none` | Skip baseline comparison |

Keep a VMware `.vmem` file beside its matching `.vmsn` or `.vmss` when the capture includes one.

## Read the result

- `Malicious` indicates a configured YARA rule eligible for memory scanning matched, or the same process ID was found only by PsScan and flagged by Malfind.
- `Safe` means the required checks completed without a finding that met those criteria.
- `Review` means required data was incomplete and no finding met those criteria.

Baseline status is reported separately. The bundled profile describes six captures from one Windows desktop VM. It is tied to the pinned YARA rule pack.

Use authorized dumps and keep both dumps and generated reports private when they contain sensitive data.
