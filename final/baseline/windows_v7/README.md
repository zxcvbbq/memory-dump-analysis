# Windows baseline

The baseline uses six Windows 10 Pro desktop snapshots from one VM. The profile records the kernel symbol identifier, toolchain digests, YARA-X rule digests, and the expected process and evidence checks. The evaluation covers the six controls and five scenario-positive images. [Profile](profile.json) · [Sample manifest](samples.json)

| Evaluation view | Scenario-positive images flagged | Controls flagged |
|---|---:|---:|
| YARA matches | 4/5 | 0/6 |
| Process, memory, and network evidence | 1/5 | 0/6 |
| Combined pipeline | 5/5 | 0/6 |

The combined pipeline returned four `Malicious` and one `Review/coverage_gap` verdicts on the scenario-positive images. It returned `Safe` for each control. The YARA comparison records each group's rule names, pattern counts, and scan time per image. [Classification results](results.json) · [YARA comparison](results.csv)

A live run collects vol-rs plugin output in parallel with a separate YARA-X process. The saved evaluation uses existing plugin reports and reruns the YARA-X scan for each image.

## Inspect the saved evaluation

Run from the repository root.

```powershell
python -m final.baseline.windows_v7.demo
```

The evaluator takes a workspace containing the images at the manifest paths and a directory of saved plugin reports. It verifies image digests, snapshot digests where applicable, and plugin report provenance, then runs the bundled YARA-X rules and recomputes the verdicts. The comparison script scans the same images with the public and project rule directories independently. Use local, authorized copies of the input images and plugin reports.

```powershell
python -I .\final\baseline\windows_v7\evaluate.py '<saved-report-directory>' --workspace '<image-workspace>'
python -I .\final\yara_compare.py --output .\outputs\yara_rule_comparison\results.csv
```

The comparison script resolves image paths from the repository root. Place the authorized images at the paths listed in the manifest for that command.
