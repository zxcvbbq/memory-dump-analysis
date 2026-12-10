# YARA-X memory rules

The default `memory/` pack contains 28 rules for raw memory images. `vendor/` contains 24 public rules, and `project/` contains 4 project rules. Both directories preserve the source bytes used by the default pack. The scanner records a SHA-256 digest for each source file. The pipeline compiles the pack once per run. For each image, a separate YARA-X process scans the image while vol-rs collects plugin output.

| Rule or evidence | Role |
|---|---|
| Cobalt Strike D | Supports `Malicious` when the Windows scan matches a verified rule source and six distinct patterns start within 4 KiB |
| `PROJECT_Ransomware_Note_Text` and `PROJECT_Ransomware_File_Artifacts` | Trigger Windows FileScan corroboration when the verified pair matches |
| `PROJECT_REvil_Opcode_Cluster` | Opens a review case when the verified Windows rule produces the required opcode cluster |
| `PROJECT_XMRig_Runtime_Cluster` and other public rules | Record context for the analyst and count toward YARA coverage |

FileScan corroborates the ransomware pair when note objects occur in at least two directories and at least three documents share an added suffix across two directories and two original file types. The report records the counts and suffix. [MITRE ATT&CK T1486](https://attack.mitre.org/techniques/T1486/)

The public excerpts come from [YARA Forge Core](https://github.com/YARAHQ/yara-forge). The source files preserve author attribution and license notices, including the upstream attribution for the REvil and XMRig adaptations.
