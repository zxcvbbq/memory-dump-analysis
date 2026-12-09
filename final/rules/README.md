# YARA-X memory rules

The default pack has 15 rules from eight sources under `memory/`. The evaluator records the SHA-256 of each source. Git preserves the exact rule bytes across platforms so the Windows profile can verify the same sources used during calibration.

| Group | Rule or family | Decision role |
| --- | --- | --- |
| Remote control | Cobalt Strike D | A verified source and six distinct patterns within 4 KiB can support `Malicious`. |
| Ransomware | `PROJECT_Ransomware_Note_Text`, `PROJECT_Ransomware_File_Artifacts` | A verified pair triggers FileScan corroboration on Windows. |
| Ransomware | `PROJECT_REvil_Opcode_Cluster` | Four distinct patterns within 4 KiB from the verified source can open a review case. |
| Other indicators | Mimikatz Skeleton Key, SUNBURST, Agent Tesla, DeepData, QuasarRAT, QakBot, DISGOMOJI, BRICKSTORM, reGeorg, Snake and XMRig | Context for analysis. |

The ransomware pair looks for nearby note text and filenames with an extra suffix. FileScan corroborates the pair when note objects appear in at least two directories and at least three documents share an added suffix across two directories and two original file types. Common backup and archive suffixes are excluded. The project tests include a synthetic unknown suffix. The measured coverage depends on the note wording, filename patterns and file objects present in the image. [MITRE ATT&CK T1486](https://attack.mitre.org/techniques/T1486/)

The Volexity, CAPE and Signature Base excerpts come from [YARA Forge Core 20261122](https://github.com/YARAHQ/yara-forge/releases/tag/20261122). License notices remain with the source rule files. The project REvil and XMRig adaptations retain their upstream attribution. The full Forge Core rule file for that release has SHA-256 `342de234eedfcdc02c767da571d3c73582508e586f027b875d3d3132d81a853e`.
