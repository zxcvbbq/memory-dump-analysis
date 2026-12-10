#!/usr/bin/env python3
from __future__ import annotations

import argparse
import csv
import hashlib
import html
import io
import ipaddress
import json
import multiprocessing
import os
import re
import subprocess
import sys
import time
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from datetime import datetime, timezone
from importlib.metadata import version
from pathlib import Path, PureWindowsPath
from typing import Any
from urllib.parse import unquote


ROOT = Path(__file__).resolve().parent
DEFAULT_RULES = ROOT / "rules" / "memory"
DEFAULT_VOLATILITY = ROOT / "tools" / "vol-rs.exe"
REFERENCE_VOLATILITY = Path(r"E:\Tools\vol-rs\vol-rs\target\release\vol-rs.exe")
DEFAULT_BASELINE = ROOT / "baseline" / "windows_v7" / "profile.json"
DECISION_POLICY = 6
STRUCTURAL_INDICATOR = "PROCESS_MEMORY_NETWORK"
SCRIPT_OR_LOADER_PROCESSES = {"cmd.exe", "powershell.exe", "wscript.exe", "cscript.exe",
                              "mshta.exe", "rundll32.exe", "regsvr32.exe"}
REDLINE_INDICATOR = "REDLINE_PROCESS_MEMORY_NETWORK"
RANSOMWARE_FILE_INDICATOR = "RANSOMWARE_NOTE_AND_RENAMED_FILES"
RANSOMWARE_RULE_SOURCE = "6c90a61728b07324c82b17f7bcdf34884e3ca69d17081e5f3adb57d6c0ef3033"
RANSOMWARE_RULES = {"PROJECT_Ransomware_File_Artifacts", "PROJECT_Ransomware_Note_Text"}
RANSOMWARE_NOTE_FILENAME = re.compile(
    r"(?:ryukreadme|how[ _-]*to[ _-]*decrypt|decrypt[ _-]*instructions|"
    r"(?:recover|restore)[ _-]*(?:your[ _-]*)?files)\.(?:txt|hta|html?)", re.IGNORECASE,
)
DOCUMENT_EXTENSIONS = set("doc docx xls xlsx ppt pptx pdf txt csv odt ods rtf jpg jpeg png db sqlite zip".split())
COMMON_SUFFIXES = DOCUMENT_EXTENSIONS | set("bak backup old orig tmp temp part partial lnk ini log gz bz2 xz zst rar 7z sig asc".split())
COBALT_RULE = ("VOLEXITY_Malware_Win_Cobaltstrike_D",
               "a73cbb018c94f42e10c708a8aa84e59fe42e49d06090719e5d5ae2c16a2cedfb")
REVIL_RULE = ("PROJECT_REvil_Opcode_Cluster",
              "e5f7ddb879cd9cef58c06a5418c6e8844e36c05daf0dfbe3aba5404a4b1e95ab")
PLATFORM_PLUGINS = {
    "windows": {
        "info": "windows.info.Info",
        "pslist": "windows.pslist.PsList",
        "psscan": "windows.psscan.PsScan",
        "network": "windows.netscan.NetScan",
        "malfind": "windows.malware.malfind.Malfind",
    },
    "linux": {
        "info": "banners.Banners",
        "pslist": "linux.pslist.PsList",
        "psscan": "linux.psscan.PsScan",
        "network": "linux.sockstat.Sockstat",
        "malfind": "linux.malfind.Malfind",
    },
}
SUPPORTED_SUFFIXES = {
    ".dmp", ".vmem", ".img", ".mddramimage", ".bin", ".raw", ".mem",
    ".lime", ".elf", ".core", ".vmcore", ".vmss", ".dump", ".dd",
}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(8 * 1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def display_path(path: Path) -> str:
    try:
        return str(path.relative_to(ROOT))
    except ValueError:
        return str(path)


def parse_json_output(text: str) -> Any | None:
    decoder = json.JSONDecoder()
    for index, char in enumerate(text):
        if char not in "[{":
            continue
        try:
            value, _ = decoder.raw_decode(text[index:])
            return value
        except json.JSONDecodeError:
            continue
    return None


def flatten_rows(value: Any) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    if isinstance(value, dict):
        row = {key: item for key, item in value.items() if key != "__children"}
        if row:
            rows.append(row)
        children = value.get("__children", [])
        if isinstance(children, list):
            for child in children:
                rows.extend(flatten_rows(child))
    elif isinstance(value, list):
        for item in value:
            rows.extend(flatten_rows(item))
    return rows


def run_volatility(
    vol: Path,
    dump: Path,
    plugin: str,
    raw_dir: Path,
    timeout_seconds: int = 900,
    *,
    persist: bool = True,
) -> dict[str, Any]:
    raw_dir.mkdir(parents=True, exist_ok=True)
    safe_name = plugin.replace(".", "_")
    started = time.perf_counter()
    command = [str(vol), "-q", "-f", str(dump), "-r", "json", plugin]
    try:
        is_vol_rs = vol.name.lower() in {"vol-rs", "vol-rs.exe"}
        if is_vol_rs:
            command.insert(1, "--offline")
        if sys.platform == "win32" and is_vol_rs:
            local_app_data = os.environ.get("LOCALAPPDATA")
            if local_app_data:
                cache = Path(local_app_data) / "vol-rs"
                cache.mkdir(parents=True, exist_ok=True)
                command[1:1] = ["--cache-path", str(cache)]
            symbols = Path.home() / ".local" / "share" / "vol-rs" / "symbols"
            if symbols.is_dir():
                command[1:1] = ["--symbol-dirs", str(symbols)]
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_seconds,
            check=False,
        )
        elapsed = round(time.perf_counter() - started, 2)
        output = result.stdout or ""
        parsed = parse_json_output(output)
        if ".malfind." in plugin.lower():
            # Keep finding metadata without writing captured code to reports or logs.
            if parsed is not None:
                parsed = [
                    {key: value for key, value in row.items() if key.lower() not in {"hexdump", "disasm"}}
                    for row in flatten_rows(parsed)
                ]
            output = "[Malfind stdout omitted; metadata is recorded in JSON on success.]"
        if persist:
            (raw_dir / f"{safe_name}.log").write_text(
                f"COMMAND: {subprocess.list2cmdline(command)}\nEXIT: {result.returncode}\n"
                f"STDERR:\n{result.stderr}\nSTDOUT:\n{output}",
                encoding="utf-8",
            )
        if result.returncode != 0 or parsed is None:
            return {
                "status": "error",
                "plugin": plugin,
                "seconds": elapsed,
                "exit_code": result.returncode,
                "error": (result.stderr or output)[-2500:] if persist else "Plugin did not return usable JSON.",
                "rows": [],
            }
        rows = flatten_rows(parsed)
        details = {"status": "success", "plugin": plugin, "seconds": elapsed, "row_count": len(rows), "rows": rows}
        if persist:
            (raw_dir / f"{safe_name}.json").write_text(
                json.dumps(parsed, ensure_ascii=False, indent=2), encoding="utf-8"
            )
            details["raw_json"] = f"raw/{safe_name}.json"
        return details
    except subprocess.TimeoutExpired:
        return {
            "status": "error",
            "plugin": plugin,
            "seconds": round(time.perf_counter() - started, 2),
            "error": f"Timed out after {timeout_seconds} seconds",
            "rows": [],
        }
    except OSError as error:
        return {
            "status": "error",
            "plugin": plugin,
            "seconds": round(time.perf_counter() - started, 2),
            "error": str(error),
            "rows": [],
        }


def row_value(row: dict[str, Any], *names: str) -> Any:
    lowered = {str(key).lower(): value for key, value in row.items()}
    for name in names:
        if name.lower() in lowered:
            return lowered[name.lower()]
    return None


def windows_kernel_symbol_id(rows: list[dict[str, Any]]) -> str | None:
    for row in rows:
        if str(row_value(row, "Variable")).lower() == "symbols":
            location = unquote(str(row_value(row, "Value")))
            match = re.search(r"[/\\]([0-9a-f]{32}-[0-9]+)\.json(?:\.(?:xz|gz|bz2|zst))?$", location, re.IGNORECASE)
            return match.group(1).upper() if match else None
    return None


def optional_integer(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def optional_text(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return None if text.lower() in {"", "-", "n/a", "n/a.", "unreadable", "not available", "not applicable"} else text


def normalize_processes(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    records = []
    for row in rows:
        pid = optional_integer(row_value(row, "PID", "ProcessId"))
        if pid is None:
            continue
        records.append({
            "pid": pid,
            "ppid": optional_integer(row_value(row, "PPID", "ParentProcessId")),
            "name": optional_text(row_value(row, "ImageFileName", "Process", "Name", "COMM", "Command")),
            "created_utc": optional_text(row_value(row, "CreateTime", "Create Time")),
            "exited_utc": optional_text(row_value(row, "ExitTime", "Exit Time")),
        })
    return records


def normalize_network(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    records = []
    for row in rows:
        protocol = optional_text(row_value(row, "Proto", "Protocol"))
        records.append({
            "pid": optional_integer(row_value(row, "PID", "ProcessId")),
            "owner": optional_text(row_value(row, "Owner", "Process Name", "Process")),
            "protocol": re.sub(r"(?<=[a-z])v[46]$", "", protocol.lower()) if protocol else None,
            "family": optional_text(row_value(row, "Family")) or (
                {"v4": "AF_INET", "v6": "AF_INET6"}.get(protocol.lower()[-2:]) if protocol else None
            ),
            "local_address": optional_text(row_value(row, "LocalAddr", "Local Address", "Source Addr")),
            "local_port": optional_integer(row_value(row, "LocalPort", "Local Port", "Source Port")),
            "remote_address": optional_text(row_value(row, "ForeignAddr", "Foreign Address", "Destination Addr")),
            "remote_port": optional_integer(row_value(row, "ForeignPort", "Foreign Port", "Destination Port")),
            "state": optional_text(row_value(row, "State")),
            "created_utc": optional_text(row_value(row, "Created", "CreateTime")),
        })
    return records


def correlate_pids(psscan_only, psscan, malfind_rows):
    malfind_pids = {optional_integer(row_value(row, "PID", "ProcessId")) for row in malfind_rows}
    return sorted(pid for pid in psscan_only if pid in psscan and pid in malfind_pids and not psscan[pid]["exited_utc"])


def ransomware_file_artifacts(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    paths = {PureWindowsPath(name) for row in rows if (name := optional_text(row_value(row, "Name")))}
    note_paths = {path for path in paths if len(path.parts) > 1 and RANSOMWARE_NOTE_FILENAME.fullmatch(path.name)}
    note_directories = {path.parent for path in note_paths}
    if len(note_directories) < 2:
        return []

    renamed = {}
    for path in paths:
        suffix = path.suffix.lower().lstrip(".")
        if len(path.parts) <= 1 or suffix in COMMON_SUFFIXES or not re.fullmatch(r"[a-z0-9]{2,12}", suffix):
            continue
        original_extension = path.with_suffix("").suffix.lower().lstrip(".")
        if original_extension in DOCUMENT_EXTENSIONS:
            renamed.setdefault(suffix, []).append((path, original_extension))

    evidence = []
    for suffix, files in sorted(renamed.items()):
        directories = {path.parent for path, _ in files}
        extensions = {extension for _, extension in files}
        if len(files) >= 3 and len(directories) >= 2 and len(extensions) >= 2:
            evidence.append({"suffix": f".{suffix}", "notes": len(note_paths), "note_directories": len(note_directories),
                             "renamed_files": len(files), "renamed_directories": len(directories),
                             "original_extensions": len(extensions)})
    return evidence


def has_ransomware_rule_pair(yara: dict[str, Any]) -> bool:
    return yara["status"] == "success" and RANSOMWARE_RULES <= {
        match["rule"] for match in yara.get("matches", ()) if match.get("source_sha256") == RANSOMWARE_RULE_SOURCE
    }


def load_baseline(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    try:
        profile = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return profile if isinstance(profile, dict) else None


def compare_baseline(values: dict[str, Any], profile: dict[str, Any] | None, *,
                     platform: str = "unknown", rule_sources=(), yara_engine_version: str | None = None,
                     yara_complete: bool = True, complete: bool = True,
                     decision_policy: int | None = None, kernel_symbol_id: str | None = None,
                     volatility_engine_sha256: str | None = None) -> dict[str, Any]:
    if not profile or not profile.get("rules"):
        return {"status": "no_baseline", "checks": [], "violations": []}

    rules = profile["rules"]
    checks, violations = [], []
    expected_hashes = profile.get("yara_rule_sha256s") or (
        [profile["yara_rules_sha256"]] if profile.get("yara_rules_sha256") else []
    )
    expected_version = profile.get("yara_engine_version")
    expected_policy = profile.get("decision_policy")
    expected_kernel = profile.get("kernel_symbol_id")
    expected_engine = profile.get("volatility_engine_sha256")
    mismatch = None
    if platform != "unknown" and profile.get("platform", platform) != platform:
        mismatch = "Profile OS differs from the dump OS."
    elif decision_policy is not None and decision_policy != expected_policy:
        mismatch = "Decision policy differs from the profile."
    elif expected_engine and volatility_engine_sha256 and expected_engine != volatility_engine_sha256:
        mismatch = "Volatility engine binary differs from the profile."
    elif expected_kernel and kernel_symbol_id and expected_kernel != kernel_symbol_id:
        mismatch = "Windows kernel symbol ID differs from the clean controls."
    elif yara_engine_version and expected_version != yara_engine_version:
        mismatch = "YARA-X version differs from the profile."
    elif yara_complete and expected_hashes and rule_sources and (
        sorted(entry["sha256"] for entry in rule_sources) != sorted(expected_hashes)
    ):
        mismatch = "YARA rule pack differs from the profile."
    if mismatch:
        return {"status": "not_applicable", "reason": mismatch, "checks": [], "violations": []}

    def judge(rule_name: str, actual, ok: bool | None, detail: str):
        checks.append({"rule": rule_name, "actual": actual, "pass": ok, "detail": detail})
        if ok is False:
            violations.append(rule_name)

    for rule_name, metric in (
        ("rated_yara_must_be_zero", "rated_yara"),
        ("review_yara_must_be_zero", "review_yara"),
        ("correlated_psscan_only_malfind_must_be_zero", "correlated"),
        ("structural_process_must_be_zero", "structural"),
    ):
        if rule_name in rules:
            actual = values.get(metric)
            judge(rule_name, actual, None if actual is None else actual == 0, rules[rule_name]["why"])

    if "network_scan_required" in rules:
        judge("network_scan_required", values.get("network_complete"), values.get("network_complete"),
              rules["network_scan_required"]["why"])

    mf_rule = rules.get("malfind_regions_upper_bound")
    if mf_rule:
        actual = values.get("malfind_regions")
        judge("malfind_regions_upper_bound", actual,
              None if actual is None else actual <= mf_rule["value"],
              f"{mf_rule['why']} (bound {mf_rule['value']})")

    ti = profile.get("tolerance_interval") or {}
    reference = None
    if ti and values.get("pslist") is not None:
        reference = {
            "metric": ti.get("metric"),
            "actual": values["pslist"],
            "range": [ti.get("lo"), ti.get("hi")],
            "inside": ti.get("lo") <= values["pslist"] <= ti.get("hi"),
            "used_for_decision": bool(ti.get("used_for_decision")),
            "note": ti.get("note"),
        }

    reason = None
    if not complete or not yara_complete:
        status, reason = "inconclusive", "Required analysis checks did not complete."
    elif (expected_kernel and not kernel_symbol_id) or (expected_engine and not volatility_engine_sha256):
        status, reason = "inconclusive", "Kernel symbol ID or Volatility engine hash is missing."
    elif (expected_hashes and not rule_sources) or (expected_version and not yara_engine_version):
        status, reason = "inconclusive", "YARA-X version or rule hashes are missing."
    elif not checks or any(check["pass"] is None for check in checks):
        status, reason = "inconclusive", "One or more baseline metrics are missing."
    elif violations:
        status, reason = "fail", "Observed evidence exceeds the clean profile thresholds."
    else:
        status, reason = "pass", "All configured clean profile checks passed."
    return {
        "status": status,
        "reason": reason,
        "profile_version": profile.get("version"),
        "checks": checks,
        "violations": violations,
        "reference_only": reference,
        "source": profile.get("source"),
        "samples": profile.get("samples"),
        "design": profile.get("design"),
    }


def cobalt_window(hits):
    offsets = sorted((hit["offset"], hit["identifier"]) for hit in hits
                     if hit["identifier"] in {"$s1", "$s2", "$s3", "$s4", "$s5", "$s6", "$s7"})
    counts = Counter()
    first = 0
    for last_offset, identifier in offsets:
        counts[identifier] += 1
        # The window uses byte starts, with both bounds inclusive.
        while last_offset - offsets[first][0] >= 4096:
            _, dropped = offsets[first]
            counts[dropped] -= 1
            if not counts[dropped]:
                del counts[dropped]
            first += 1
        if len(counts) >= 6:
            return {"first_offset": offsets[first][0], "last_offset": last_offset,
                    "pattern_ids": sorted(counts)}
    return None


def yara_evidence(match, platform):
    identity = (match.get("rule"), match.get("source_sha256"))
    if platform == "windows" and identity == COBALT_RULE:
        window = cobalt_window(match.get("strings", []))
        if window:
            return {"role": "supports_malicious", "window": window,
                    "reason": "Six distinct Cobalt Strike patterns start within one 4096-byte window."}
        return {"role": "reference_only", "reason": "No group of six distinct patterns within 4096 bytes."}
    if platform == "windows" and identity == REVIL_RULE:
        return {"role": "review_candidate", "reason": "The REvil opcode cluster merits checking its source and execution context."}
    if platform == "windows" and identity[0] in RANSOMWARE_RULES and identity[1] == RANSOMWARE_RULE_SOURCE:
        return {"role": "reference_only", "reason": "Ransomware text and names require corroboration from Windows file objects."}
    return {"role": "reference_only", "reason": "This rule and source hash are not approved for a decision on this OS."}


def run_memprocfs(dump: Path) -> dict[str, Any]:
    started = time.perf_counter()
    vmm = None
    try:
        import memprocfs

        vmm = memprocfs.Vmm(["-device", str(dump)])
        processes = []
        for process in vmm.process_list():
            try:
                processes.append(
                    {
                        "pid": int(process.pid),
                        "ppid": int(process.ppid),
                        "name": str(process.name),
                    }
                )
            except Exception:
                continue
        return {
            "status": "success",
            "seconds": round(time.perf_counter() - started, 2),
            "process_count": len(processes),
            "processes": processes,
        }
    except Exception as error:
        return {
            "status": "error",
            "seconds": round(time.perf_counter() - started, 2),
            "error": f"{type(error).__name__}: {error}",
            "processes": [],
        }
    finally:
        if vmm is not None:
            try:
                vmm.close()
            except Exception:
                pass


def rule_files_for(path: Path) -> list[Path]:
    if path.is_file():
        return [path]
    return sorted(file for file in path.rglob("*") if file.is_file() and file.suffix.lower() in {".yar", ".yara"})


def compile_yara(rules_path: Path) -> tuple[Any, dict[str, Any]]:
    started = time.perf_counter()
    details: dict[str, Any] = {"engine": "YARA-X", "version": None, "rule_count": None, "rule_sources": []}
    try:
        import yara_x

        details["version"] = version("yara-x")
        compiler = yara_x.Compiler()
        compiler.enable_includes(False)  # Every compiled source must have a recorded hash.
        for index, path in enumerate(rule_files_for(rules_path)):
            source = path.read_bytes()
            namespace = f"rules_{index}"
            details["rule_sources"].append({
                "path": display_path(path),
                "sha256": hashlib.sha256(source).hexdigest(),
                "namespace": namespace,
            })
            compiler.new_namespace(namespace)
            compiler.add_source(source.decode("utf-8-sig"), origin=str(path))
        rules = compiler.build()
        details["rule_count"] = sum(1 for _ in rules)
        if not details["rule_count"]:
            raise ValueError(f"No rules found under {rules_path}")
    except Exception as error:
        details["error"] = f"{type(error).__name__}: {error}"
        rules = None
    details["compile_seconds"] = round(time.perf_counter() - started, 2)
    return rules, details


def yara_matches(dump: Path, rules_path: Path, compiled=None) -> dict[str, Any]:
    rules, details = compiled if compiled is not None else compile_yara(rules_path)
    started = time.perf_counter()
    output = []
    scan = {**details, "status": "error", "matches": output, "scan_count": 0}
    if rules is not None:
        try:
            import yara_x

            if isinstance(rules, bytes):
                rules = yara_x.Rules.deserialize_from(io.BytesIO(rules))
            scanner = yara_x.Scanner(rules)
            scanner.set_timeout(900)
            sources = {entry["namespace"]: entry for entry in details["rule_sources"]}
            scan["scan_count"] = 1
            output.extend({
                "rule": match.identifier,
                "namespace": match.namespace,
                "source": sources[match.namespace]["path"],
                "source_sha256": sources[match.namespace]["sha256"],
                "tags": list(match.tags),
                "meta": {str(key): str(value) for key, value in match.metadata},
                "strings": [
                    {"identifier": pattern.identifier, "offset": hit.offset, "length": hit.length}
                    for pattern in match.patterns for hit in pattern.matches
                ],
            } for match in scanner.scan_file(str(dump)).matching_rules)
            scan["status"] = "success" if output else "no_match"
        except Exception as error:
            output.clear()
            scan["error"] = f"{type(error).__name__}: {error}"
    scan["seconds"] = round(time.perf_counter() - started, 2)
    return scan


def detect_platform(
    vol: Path,
    dump: Path,
    raw_dir: Path,
    requested: str = "auto",
) -> tuple[str, dict[str, Any] | None, str]:
    if requested != "auto":
        return requested, None, "command_line_override"

    windows_probe = run_volatility(vol, dump, "windows.info.Info", raw_dir, timeout_seconds=120)
    windows_fields = {
        str(row_value(row, "Variable")).lower()
        for row in windows_probe.get("rows", [])
        if row_value(row, "Variable") is not None
    }
    if windows_probe["status"] == "success" and windows_fields.intersection(
        {"kernel base", "ntsystemroot", "major/minor"}
    ):
        return "windows", windows_probe, "windows.info.Info"
    if re.search(r"This kernel is described by windows/[\w.-]+\.pdb/[0-9a-f]{32}-[0-9]+",
                 windows_probe.get("error", ""), re.IGNORECASE):
        return "windows", windows_probe, "windows.kernel_symbol"

    linux_probe = run_volatility(vol, dump, "banners.Banners", raw_dir, timeout_seconds=120)
    has_linux_banner = any(
        re.match(r"^Linux version\s+\S+", str(row_value(row, "Banner") or ""), re.IGNORECASE)
        for row in linux_probe.get("rows", [])
    )
    if linux_probe["status"] == "success" and has_linux_banner:
        return "linux", linux_probe, "banners.Banners"

    windows_error = windows_probe.get("error", windows_probe["status"])
    linux_error = linux_probe.get("error", linux_probe["status"])
    raise ValueError(
        "Unable to identify this dump as Windows or Linux from its contents. "
        "Pass --platform windows or --platform linux if its OS is known. "
        f"windows.info: {windows_error}; banners: {linux_error}"
    )


def html_table(headers: list[str], rows: list[list[Any]], table_class: str = "") -> str:
    head = "".join(f'<th scope="col">{html.escape(value)}</th>' for value in headers)
    body = "".join(
        "<tr>" + "".join(f"<td>{html.escape(str(value if value is not None else ''))}</td>" for value in row) + "</tr>"
        for row in rows
    )
    if not body:
        body = f'<tr><td colspan="{len(headers)}" class="empty">No entries</td></tr>'
    return f'<div class="table-scroll"><table class="{table_class}"><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>'


def render_yara(yara, platform):
    status = yara.get("status")
    if status == "no_match":
        return "<p>No rules matched.</p>"
    if status != "success":
        error = html.escape(str(yara.get("error") or "No scan results."))
        return f"<p>Scan incomplete. {error}</p>"

    evidence, other = [], []
    for match in yara.get("matches", []):
        meta = match.get("meta", {})
        evidence_role = match.get("decision") or yara_evidence(match, platform)
        role = evidence_role["role"]
        hits = match.get("strings", [])
        offsets = ", ".join(hex(hit["offset"]) for hit in hits[:8] if isinstance(hit.get("offset"), int))
        description = html.escape(str(meta.get("description") or "No description."))
        severity = html.escape(str(meta.get("severity") or "Unrated").capitalize())
        identifier = html.escape(str(match.get("rule", "")))
        decision = html.escape(evidence_role["reason"])
        window = evidence_role.get("window")
        if window:
            decision += f" [{window['first_offset']:,}–{window['last_offset']:,}]"
        details = html_table(
            ["Field", "Value"],
            [["Tags", ", ".join(match.get("tags", []))],
             *((key.replace("_", " ").capitalize(), value) for key, value in sorted(meta.items()))],
        )
        row = f"""<tr><th scope="row"><code>{identifier}</code><p class="description">{description}</p>
<details><summary>Metadata and offsets</summary>
<p>First 8 offsets: <code>{offsets or "None"}</code></p>
{details}</details></th><td>{severity}</td><td class="number">{len(hits):,}</td><td>{decision}</td></tr>"""
        (other if role == "reference_only" else evidence).append(row)

    def table(rows):
        return f"""<div class="table-scroll"><table class="yara-table"><thead><tr>
<th scope="col">Rule</th><th scope="col">Severity</th>
<th scope="col">Locations</th><th scope="col">Role in verdict</th>
</tr></thead><tbody>{''.join(rows)}</tbody></table></div>"""

    result = f"""<p><strong>Matched rules: {len(evidence) + len(other)}</strong> · Decision signals: {len(evidence)}</p>
<p class="muted">Locations are byte offsets in the dump. <a href="report.json">Full JSON report</a>.</p>"""
    if evidence:
        result += table(evidence)
    if other:
        opened = " open" if not evidence else ""
        result += f'<details class="other-rules"{opened}><summary>Other matches ({len(other)})</summary>{table(other)}</details>'
    return result


BASELINE_LABELS = {
    "rated_yara_must_be_zero": "YARA evidence supporting Malicious",
    "review_yara_must_be_zero": "YARA evidence requiring context",
    "correlated_psscan_only_malfind_must_be_zero": "PsScan-only processes flagged by Malfind",
    "structural_process_must_be_zero": "Processes with correlated memory and network evidence",
    "network_scan_required": "NetScan completed",
    "malfind_regions_upper_bound": "Memory regions flagged by Malfind",
    "pass": "Pass",
    "fail": "Fail",
    "inconclusive": "Incomplete",
    "not_applicable": "Not applicable",
    "no_baseline": "No baseline",
}

METRIC_LABELS = {
    "pslist_processes": "Processes listed by PsList",
    "psscan_processes": "Processes found by PsScan",
    "psscan_only_count": "Processes found only by PsScan",
    "network_records": "Network records",
    "network_plugin": "Network plugin",
    "malfind_records": "Memory regions flagged by Malfind",
    "memprocfs_processes": "Processes listed by MemProcFS",
    "volatility_memprocfs_pid_delta": "Process IDs found by only one tool",
    "volatility_memprocfs_reference": "Volatility source for comparison",
}


def render_metrics(metrics: dict[str, Any]) -> str:
    rows = []
    for key, label in METRIC_LABELS.items():
        if key not in metrics:
            continue
        value = metrics[key]
        if key == "network_plugin" and value:
            value = value.rsplit(".", 1)[-1]
        if isinstance(value, int):
            value = f"{value:,}"
        rows.append([label, value if value is not None else "Unavailable"])

    details = []
    scan_only = metrics.get("psscan_only")
    if scan_only:
        table = html_table(
            ["Process", "PID", "Parent PID"],
            [[entry.get("name"), entry.get("pid"), entry.get("ppid")] for entry in scan_only],
            "metrics-table",
        )
        details.append(f"<details><summary>PsScan-only processes ({len(scan_only)})</summary>{table}</details>")
    for key, label in (
        ("volatility_memprocfs_delta_pids", "Process IDs found by only one tool"),
        ("correlated_psscan_only_malfind_pids", "Process IDs flagged by both PsScan and Malfind"),
        ("structural_process_pids", "Process IDs with correlated memory and network evidence"),
    ):
        pids = metrics.get(key)
        if pids:
            items = ", ".join(html.escape(str(pid)) for pid in pids)
            details.append(f"<details><summary>{label} ({len(pids)})</summary><p>{items}</p></details>")
    return html_table(["Metric", "Value"], rows, "metrics-table") + "".join(details)


def render_report_html(report: dict[str, Any]) -> str:
    verdict = report.get("verdict", "Review")
    verdict_class = verdict.lower()
    plugin_rows = [
        [name, result.get("status"), result.get("row_count"), result.get("error")]
        for name, result in report.get("volatility", {}).items()
    ]
    finding_labels = {
        "process_list_disagreement": "Process found only by PsScan",
        "potential_executable_memory_region": "Memory region flagged by Malfind",
    }
    finding_details = {
        "process_list_disagreement": "May be a recently ended process.",
        "potential_executable_memory_region": "Review the region for signs of injection.",
    }
    findings = [
        [finding_labels.get(kind, kind.replace("_", " ").capitalize()),
         item.get("pid"), item.get("process"), finding_details.get(kind, item.get("reason"))]
        for item in report.get("findings", [])
        if (kind := item.get("type", "")) != "yara_signature_match"
    ]
    metrics_section = render_metrics(report.get("baseline_metrics", {}))
    cmp_data = report.get("baseline_comparison", {})
    cmp_rows = [
        [
            BASELINE_LABELS.get(c.get("rule"), str(c.get("rule", "")).replace("_", " ").capitalize()),
            c.get("actual"),
            "Unavailable" if c.get("pass") is None else ("Pass" if c["pass"] else "Fail"),
            c.get("detail", ""),
        ]
        for c in cmp_data.get("checks", [])
    ]
    ref = cmp_data.get("reference_only") or {}
    ref_rows = [[ref.get("actual", "n/a"),
                 f"{ref['range'][0]} .. {ref['range'][1]}" if ref.get("range") else "n/a",
                 "in range" if ref.get("inside") else "outside range"]] if ref else []
    cmp_status = BASELINE_LABELS.get(cmp_data.get("status", "no_baseline"), "Unknown")
    source = html.escape(str(cmp_data.get("source") or ""))
    cmp_note = html.escape(str(cmp_data["reason"])) if cmp_data.get("reason") else (
        f"{source} ({html.escape(str(cmp_data.get('samples','?')))} samples)." if source else ""
    )
    yara = report.get("yara", {})
    source_rows = [[item.get("path"), item.get("sha256")] for item in yara.get("rule_sources", [])]
    review = report.get("human_review", {})
    review_status = html.escape(str(review.get("status", "")))
    review_items = review.get("checks", []) + review.get("rules", []) + [
        f"PID {pid}" for pid in review.get("pids", [])
    ]
    review_details = html.escape(", ".join(str(item) for item in review_items))
    sample = html.escape(str(report.get("sample", "")))
    reason = html.escape(str(report.get("verdict_reason", "")))
    digest = html.escape(str(report.get("sha256", "")))
    platform = html.escape(str(report.get("platform", "")))
    yara_section = render_yara(yara, report.get("platform", "unknown"))
    engine = html.escape(" ".join(str(yara[key]) for key in ("engine", "version") if yara.get(key)) or "YARA")
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Memory Analysis Report</title>
<style>
body{{font:15px/1.5 Segoe UI,Arial,sans-serif;max-width:1180px;margin:32px auto;padding:0 20px;color:#172b3a;background:#f6f8fa}}
h1,h2{{margin:0 0 12px}}h2{{font-size:21px}}.card{{background:white;border:1px solid #d7e0e8;border-radius:12px;padding:24px;margin:18px 0;overflow-wrap:anywhere}}
.badge{{display:inline-block;padding:5px 12px;border-radius:20px;font-weight:700}}.malicious{{background:#ffe2e0;color:#9c1c14}}.safe{{background:#dcf5e5;color:#17663a}}.review{{background:#fff0cc;color:#7b5600}}
.table-scroll{{overflow-x:auto}}table{{border-collapse:collapse;width:100%;background:#fff}}th,td{{border-bottom:1px solid #d7e0e8;padding:11px 12px;text-align:left;vertical-align:top;overflow-wrap:anywhere}}thead th{{background:#eaf1f7}}tbody tr:nth-child(even){{background:#f7fafc}}.empty{{text-align:center;color:#526779}}
.muted{{color:#526779}}code{{overflow-wrap:anywhere}}.reason{{font-size:17px;margin-top:12px}}
.findings-table{{min-width:660px}}.findings-table th,.findings-table td{{overflow-wrap:normal;word-break:normal}}.findings-table th:nth-child(3),.findings-table td:nth-child(3){{white-space:nowrap}}.findings-table th:first-child{{width:30%}}
.metrics-table{{margin-top:10px}}.metrics-table th,.metrics-table td{{overflow-wrap:normal;word-break:normal}}.metrics-table th:first-child{{width:65%}}.metrics-table td:not(:first-child){{font-variant-numeric:tabular-nums}}.metrics-table+details,.metrics-table details,.metrics-panel>details{{margin-top:12px}}
.yara-table{{min-width:620px;table-layout:fixed}}.yara-table th:first-child{{width:48%}}.yara-table th:last-child{{width:25%}}.description{{font-weight:400;margin:4px 0 10px}}.number{{font-variant-numeric:tabular-nums}}summary{{cursor:pointer;font-weight:600;color:#174e76}}a{{color:#174e76;text-underline-offset:3px}}:focus-visible{{outline:2px solid #174e76;outline-offset:3px}}.other-rules{{margin-top:18px}}.other-rules[open]>summary{{margin-bottom:10px}}
@media(max-width:620px){{body{{padding:0 12px}}.card{{padding:14px}}.yara-table{{min-width:0;table-layout:auto}}.yara-table>thead{{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%)}}.yara-table>tbody>tr,.yara-table>tbody>tr>*{{display:block;width:auto;padding:7px 10px}}.yara-table>tbody>tr{{border-bottom:1px solid #a8bdcd;padding:5px 0}}.yara-table>tbody>tr>*{{border:0}}.yara-table>tbody>tr>td:nth-child(2)::before{{content:"Severity: "}}.yara-table>tbody>tr>td:nth-child(3)::before{{content:"Locations: "}}}}
</style></head><body>
<h1>Memory Analysis Report</h1>
<div class="card"><span class="badge {verdict_class}">{html.escape(str(verdict))}</span><p class="reason">{reason}</p>
<div><b>Sample:</b> {sample}</div><div><b>Platform:</b> {platform}</div>
<div><b>SHA-256:</b> <code>{digest}</code></div>
{f'<div><b>Human review:</b> {review_status} {review_details}</div>' if review_status else ''}</div>
<section class="card" id="yara"><h2>{engine} Results</h2>{yara_section}
<details><summary>Rule sources</summary>{html_table(["File", "SHA-256"], source_rows)}</details></section>
<section class="card"><h2>Baseline Comparison</h2><p><b>{cmp_status}</b> {cmp_note}</p>{html_table(["Check", "Value", "Result", "Details"], cmp_rows)}
{html_table(["Process count", "Observed range", "Comparison"], ref_rows) if ref_rows else ""}</section>
<section class="card"><details><summary>Structural Findings ({len(findings)})</summary>{html_table(["Finding", "PID", "Process", "Details"], findings, "findings-table")}</details></section>
<section class="card"><details class="metrics-panel"><summary>Metrics</summary>{metrics_section}</details></section>
<section class="card"><details><summary>Plugin Status</summary>
{html_table(["Plugin", "Status", "Rows", "Details"], plugin_rows)}</details></section>
<p class="muted">Safe means the completed checks found no evidence that met the detection criteria.</p>
</body></html>"""


def render_summary_html(report_paths: list[Path]) -> str:
    rows = []
    for path in report_paths:
        report = json.loads(path.read_text(encoding="utf-8"))
        verdict = report.get("verdict", "Review")
        link = f"{html.escape(path.parent.name)}/report.html"
        badge = f'<span class="badge {html.escape(str(verdict).lower())}">{html.escape(str(verdict))}</span>'
        sample_name = str(report.get("sample", "")).replace("\\", "/").rsplit("/", 1)[-1] or path.parent.name
        yara = report.get("yara", {})
        matches = yara.get("matches", [])
        yara_status = yara.get("status")
        yara_label = str(len(matches)) if yara_status in {"success", "no_match"} else "Incomplete"
        rows.append([
            f'<a href="{link}">{html.escape(sample_name)}</a>',
            badge,
            html.escape(str(report.get("platform", ""))),
            yara_label,
            html.escape(str(report.get("human_review", {}).get("status", ""))),
            BASELINE_LABELS.get(report.get("baseline_comparison", {}).get("status", "no_baseline"), "Unknown"),
        ])
    head = "".join(f'<th scope="col">{label}</th>' for label in ["Sample", "Verdict", "Platform", "YARA matches", "Human review", "Baseline"])
    body = "".join("<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>" for row in rows)
    if not body:
        body = '<tr><td colspan="6" class="empty">No reports</td></tr>'
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Memory Analysis Summary</title><style>
body{{font:15px/1.5 Segoe UI,Arial,sans-serif;max-width:1100px;margin:32px auto;padding:0 20px;color:#172b3a;background:#f6f8fa}}
h1{{margin-bottom:20px}}table{{border-collapse:collapse;width:100%;background:#fff}}th,td{{border-bottom:1px solid #d7e0e8;padding:12px;text-align:left;vertical-align:top;overflow-wrap:anywhere}}th{{background:#eaf1f7}}tbody tr:nth-child(even){{background:#f7fafc}}.empty{{text-align:center;color:#526779}}
a{{color:#174e76;text-underline-offset:3px}}:focus-visible{{outline:2px solid #174e76;outline-offset:3px}}.table-scroll{{overflow-x:auto}}table{{min-width:540px}}
.badge{{display:inline-block;padding:3px 10px;border-radius:18px;font-weight:700}}.malicious{{background:#ffe2e0;color:#9c1c14}}.safe{{background:#dcf5e5;color:#17663a}}.review{{background:#fff0cc;color:#7b5600}}
</style></head><body><h1>Memory Analysis Summary</h1><div class="table-scroll"><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>
</body></html>"""


def analyze_dump(
    dump: Path,
    output_root: Path,
    vol: Path,
    rules_path: Path,
    requested_platform: str = "auto",
    memprocfs_enabled: bool = False,
    baseline_path: Path | None = None,
    compiled_yara=None,
) -> dict[str, Any]:
    sample_name = re.sub(r"[^A-Za-z0-9_.-]+", "_", dump.stem)
    sample_dir = output_root / sample_name
    old_report = sample_dir / "report.json"
    if old_report.is_file() and json.loads(old_report.read_text(encoding="utf-8")).get("sample") != display_path(dump):
        sample_name = re.sub(r"[^A-Za-z0-9_.-]+", "_", f"{dump.parent.name}_{dump.stem}")
        sample_dir = output_root / sample_name
    raw_dir = sample_dir / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)
    print(f"[{dump.name}] platform detection ({requested_platform})", flush=True)
    platform, info_probe, detection_method = detect_platform(vol, dump, raw_dir, requested_platform)
    plugins = PLATFORM_PLUGINS[platform]
    print(f"[{dump.name}] hashing {dump.stat().st_size:,} bytes", flush=True)
    digest = sha256_file(dump)

    scan_rules = compiled_yara
    if compiled_yara is not None and compiled_yara[0] is not None:
        rules, details = compiled_yara
        with io.BytesIO() as buffer:
            rules.serialize_into(buffer)
            scan_rules = (buffer.getvalue(), details)

    volatility: dict[str, Any] = {}
    # YARA-X 1.25.0 holds the Python GIL during scan_file.
    with ProcessPoolExecutor(max_workers=1, mp_context=multiprocessing.get_context("spawn")) as executor:
        print(f"[{dump.name}] YARA-X", flush=True)
        yara_future = executor.submit(yara_matches, dump, rules_path, scan_rules)
        for name, plugin in plugins.items():
            print(f"[{dump.name}] Volatility {name}", flush=True)
            result = (
                info_probe if name == "info" and info_probe is not None
                else run_volatility(vol, dump, plugin, raw_dir)
            )
            volatility[name] = {key: value for key, value in result.items() if key != "rows"}
            volatility[name]["_rows"] = result.get("rows", [])

        if memprocfs_enabled:
            print(f"[{dump.name}] MemProcFS", flush=True)
            memproc = run_memprocfs(dump)
        else:
            memproc = {"status": "skipped", "reason": "Enable with --memprocfs", "processes": []}
        yara = yara_future.result()
    artifact_evidence = []
    if platform == "windows" and has_ransomware_rule_pair(yara):
        print(f"[{dump.name}] Volatility filescan for ransomware artifacts", flush=True)
        filescan = run_volatility(vol, dump, "windows.filescan.FileScan", raw_dir, persist=False)
        rows = filescan.pop("rows")
        volatility["filescan"] = filescan
        if filescan["status"] == "success":
            artifact_evidence = ransomware_file_artifacts(rows)

    info_rows = volatility["info"].pop("_rows")
    kernel_symbol_id = windows_kernel_symbol_id(info_rows) if platform == "windows" else None
    processes = {name: normalize_processes(volatility[name].pop("_rows")) for name in ("pslist", "psscan")}
    pslist = {record["pid"]: record for record in processes["pslist"]}
    psscan = {record["pid"]: record for record in processes["psscan"]}
    malfind_rows = volatility["malfind"].pop("_rows")
    connections = normalize_network(volatility["network"].pop("_rows"))
    memproc_pids = {int(item["pid"]) for item in memproc.get("processes", [])}
    pslist_pids = set(pslist)
    pslist_comparable = volatility["pslist"]["status"] == "success" and bool(pslist)
    psscan_only = sorted(set(psscan) - pslist_pids) if pslist_comparable else []
    if memproc["status"] == "success" and pslist_comparable:
        cross_tool_reference = "Volatility pslist"
        cross_tool_delta = sorted(memproc_pids.symmetric_difference(pslist_pids))
    elif memproc["status"] == "success" and psscan:
        cross_tool_reference = "Volatility psscan"
        cross_tool_delta = sorted(memproc_pids.symmetric_difference(set(psscan)))
    else:
        cross_tool_reference = None
        cross_tool_delta = []

    findings = []
    for pid in psscan_only:
        findings.append(
            {
                "rule_id": "V3_PSSCAN_ONLY",
                "type": "process_list_disagreement",
                "severity": "review",
                "pid": pid,
                "process": psscan[pid].get("name"),
                "reason": "PID appears in psscan but not pslist; may be a terminated process or residual artifact.",
                "source": [plugins["psscan"], plugins["pslist"]],
            }
        )
    for row in malfind_rows:
        findings.append(
            {
                "rule_id": "V3_MALFIND_REGION",
                "type": "potential_executable_memory_region",
                "severity": "review",
                "pid": row_value(row, "PID", "ProcessId"),
                "process": row_value(row, "Process", "ProcessName"),
                "address": row_value(row, "Start VPN", "Start", "Address"),
                "reason": "Volatility malfind marked a memory region for review; this alone does not prove injection or malware.",
                "source": [plugins["malfind"]],
            }
        )
    for match in yara.get("matches", []):
        findings.append(
            {
                "rule_id": match["rule"],
                "type": "yara_signature_match",
                "severity": match.get("meta", {}).get("severity", "review"),
                "offsets": [item["offset"] for item in match.get("strings", [])],
                "reason": match.get("meta", {}).get("description", "YARA rule matched the raw dump."),
                "source": [match["source"]],
            }
        )

    yara_hit = any(item.get("type") == "yara_signature_match" for item in findings)
    correlated_pids = correlate_pids(psscan_only, psscan, malfind_rows)
    if yara_hit and correlated_pids:
        assessment = "YARA_AND_STRUCTURAL_INDICATORS"
    elif yara_hit:
        assessment = "YARA_RULE_MATCH"
    elif correlated_pids:
        assessment = "CORRELATED_STRUCTURAL_INDICATORS"
    elif psscan_only or malfind_rows:
        assessment = "STRUCTURAL_INDICATORS"
    elif (
        yara["status"] == "error"
        or not pslist_comparable
        or volatility["psscan"]["status"] != "success"
        or volatility["malfind"]["status"] != "success"
    ):
        assessment = "INCOMPLETE_ANALYSIS"
    else:
        assessment = "NO_CONFIGURED_INDICATOR_MATCHED"

    report = {
        "sample": display_path(dump),
        "platform": platform,
        "kernel_symbol_id": kernel_symbol_id,
        "platform_detection": {
            "requested": requested_platform,
            "method": detection_method,
        },
        "context": "Chưa xác nhận nhãn tham chiếu; tên tệp không được dùng làm nhãn",
        "size_bytes": dump.stat().st_size,
        "sha256": digest,
        "analysis_time_utc": datetime.now(timezone.utc).isoformat(),
        "tools": {
            "volatility_compatible_engine": str(vol),
            "volatility_engine_sha256": sha256_file(vol),
            "memprocfs_api": "Python API" if memprocfs_enabled else "not requested",
            "yara_rules": display_path(rules_path),
        },
        "volatility": volatility,
        "memprocfs": {key: value for key, value in memproc.items() if key != "processes"},
        "yara": yara,
        "processes": processes,
        "connections": connections,
        "ransomware_file_artifacts": artifact_evidence,
        "baseline_metrics": {
            "pslist_processes": len(pslist) if volatility["pslist"]["status"] == "success" else None,
            "psscan_processes": len(psscan) if volatility["psscan"]["status"] == "success" else None,
            "psscan_only_count": len(psscan_only) if pslist_comparable else None,
            "psscan_only": [psscan[pid] for pid in psscan_only],
            "network_records": len(connections) if volatility["network"]["status"] == "success" else None,
            "network_plugin": plugins["network"],
            "malfind_records": len(malfind_rows) if volatility["malfind"]["status"] == "success" else None,
            "memprocfs_processes": len(memproc_pids) if memproc["status"] == "success" else None,
            "volatility_memprocfs_pid_delta": len(cross_tool_delta) if memproc["status"] == "success" else None,
            "volatility_memprocfs_reference": cross_tool_reference,
            "volatility_memprocfs_delta_pids": cross_tool_delta,
            "correlated_psscan_only_malfind_pids": correlated_pids,
        },
        "assessment": assessment,
        "findings": findings,
        "interpretation_limit": "Safe means required checks completed without a configured high-confidence combination. Isolated low-specificity findings remain visible in the report. It is not proof of absolute cleanliness. Validate thresholds against clean dumps from the same OS/build.",
    }
    apply_baseline_and_verdict(report, load_baseline(baseline_path) if baseline_path else None)
    (sample_dir / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    (sample_dir / "report.html").write_text(render_report_html(report), encoding="utf-8")
    print(f"[{dump.name}] {report['verdict']} | {sample_dir / 'report.html'}", flush=True)
    return report


def evidence_timestamp(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        timestamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return timestamp if timestamp.tzinfo is not None else None


def redline_indicators(report: dict[str, Any]) -> list[dict[str, Any]]:
    plugins = report["volatility"]
    if report["platform"] != "windows" or any(
        plugins.get(name, {}).get("status") != "success" for name in ("pslist", "malfind", "network")
    ):
        return []

    # Indicators from the CyberDefenders RedLine scenario, corroborated by three plugins.
    process_name = "oneetx.exe"
    processes = report.get("processes", {}).get("pslist", [])
    flagged_pids = {
        row.get("pid") for row in report.get("findings", [])
        if row.get("type") == "potential_executable_memory_region"
        and (row.get("process") or "").casefold() == process_name
    }
    indicators = []
    for process in processes:
        pid = process["pid"]
        if pid not in flagged_pids or (process.get("name") or "").casefold() != process_name or process.get("exited_utc"):
            continue
        started = evidence_timestamp(process.get("created_utc"))
        if started is None:
            continue
        if not any(
            child.get("ppid") == pid and (child.get("name") or "").casefold() == "rundll32.exe"
            and (child_started := evidence_timestamp(child.get("created_utc"))) is not None
            and child_started >= started
            for child in processes
        ):
            continue
        if any(
            connection.get("pid") == pid and (connection.get("owner") or "").casefold() == process_name
            and connection.get("protocol") == "tcp" and connection.get("remote_address") == "77.91.124.20"
            and connection.get("remote_port") == 80
            and (connected := evidence_timestamp(connection.get("created_utc"))) is not None
            and connected >= started
            for connection in report.get("connections", [])
        ):
            indicators.append({"id": REDLINE_INDICATOR, "pid": pid})
    return indicators


def public_remote_address(value: str | None) -> bool:
    if not value:
        return False
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    return address.is_global and not (address.is_multicast or address.is_reserved)


def structural_process_pids(report: dict[str, Any]) -> list[int]:
    processes = report.get("processes", {})
    listed = processes.get("pslist", [])
    listed_pids = {row["pid"] for row in listed}
    identities = {}
    for row in listed + processes.get("psscan", []):
        identities.setdefault(row["pid"], set()).add((
            (row.get("name") or "").casefold(), evidence_timestamp(row.get("created_utc")),
            bool(row.get("exited_utc")), row.get("ppid"),
        ))
    unambiguous = {pid: next(iter(rows)) for pid, rows in identities.items() if len(rows) == 1}
    children = {}
    for pid in listed_pids:
        name, started, _, parent = unambiguous.get(pid, (None, None, None, None))
        if pid != parent and name in SCRIPT_OR_LOADER_PROCESSES and started is not None:
            children.setdefault(parent, []).append(started)

    flagged = {
        (optional_integer(row.get("pid")), (row.get("process") or "").casefold())
        for row in report.get("findings", []) if row.get("type") == "potential_executable_memory_region"
    }
    matched = set()
    for connection in report.get("connections", []):
        pid = connection.get("pid")
        if pid not in unambiguous or pid in matched:
            continue
        name, started, exited, _ = unambiguous[pid]
        if not name or started is None or exited or (pid, name) not in flagged:
            continue
        if pid in listed_pids and not any(child_started >= started for child_started in children.get(pid, [])):
            continue
        if (connection.get("owner") or "").casefold() != name or connection.get("protocol") != "tcp":
            continue
        if (connection.get("state") or "").casefold() != "established" or not 0 < (connection.get("remote_port") or 0) <= 65535:
            continue
        connected = evidence_timestamp(connection.get("created_utc"))
        if connected is not None and connected >= started and public_remote_address(connection.get("remote_address")):
            matched.add(pid)
    return sorted(matched)


def apply_baseline_and_verdict(report, profile):
    metrics = report["baseline_metrics"]
    yara = report["yara"]
    platform = report["platform"]
    use_structural = platform == "windows"
    required_plugins = ("info", "pslist", "psscan", "malfind", "network") if use_structural else (
        "info", "pslist", "psscan", "malfind",
    )
    plugins = report["volatility"]
    missing = [name for name in required_plugins if plugins.get(name, {}).get("status") != "success"]
    if not metrics["pslist_processes"] and "pslist" not in missing:
        missing.append("pslist")
    yara_complete = yara["status"] in {"success", "no_match"}
    if not yara_complete:
        missing.append("yara")
    artifact_candidate = platform == "windows" and has_ransomware_rule_pair(yara)
    artifacts = []
    if artifact_candidate:
        if report["volatility"].get("filescan", {}).get("status") == "success":
            artifacts = report.get("ransomware_file_artifacts", [])
        else:
            missing.append("filescan")
    pids = metrics["correlated_psscan_only_malfind_pids"]
    correlated = None if set(missing) & {"pslist", "psscan", "malfind"} else len(pids)
    structural = None
    if use_structural:
        if not set(missing) & {"pslist", "psscan", "malfind", "network"}:
            structural = structural_process_pids(report)
        metrics["structural_process_pids"] = structural
    supporting, review_rules = set(), set()
    if yara_complete:
        for match in yara.get("matches", []):
            match["decision"] = yara_evidence(match, platform)
            if artifacts and match["rule"] in RANSOMWARE_RULES and match.get("source_sha256") == RANSOMWARE_RULE_SOURCE:
                match["decision"] = {"role": "supports_malicious", "reason": "FileScan corroborated repeated note and renamed-document evidence."}
            if match["decision"]["role"] == "supports_malicious":
                supporting.add(match["rule"])
            elif match["decision"]["role"] == "review_candidate":
                review_rules.add(match["rule"])
    comparison = compare_baseline(
        {"pslist": metrics["pslist_processes"], "malfind_regions": metrics["malfind_records"],
         "rated_yara": len(supporting) if yara_complete else None,
         "review_yara": len(review_rules) if yara_complete else None, "correlated": correlated,
         "structural": len(structural) if structural is not None else None,
         "network_complete": "network" not in missing if use_structural else None},
        profile, platform=platform, rule_sources=yara.get("rule_sources", ()),
        yara_engine_version=yara.get("version"), yara_complete=yara_complete, complete=not missing,
        decision_policy=DECISION_POLICY, kernel_symbol_id=report.get("kernel_symbol_id"),
        volatility_engine_sha256=report.get("tools", {}).get("volatility_engine_sha256"),
    )
    redline = redline_indicators(report)
    indicators = redline + [{"id": RANSOMWARE_FILE_INDICATOR, **artifact} for artifact in artifacts]
    indicators.extend({"id": STRUCTURAL_INDICATOR, "pid": pid} for pid in structural or [])
    review = {"status": "not_required"}
    if COBALT_RULE[0] in supporting:
        verdict = "Malicious"
        reason = "A verified Cobalt Strike rule met the six-pattern proximity threshold."
    elif artifacts:
        verdict = "Malicious"
        reason = "YARA-X ransom-note and filename matches were corroborated by repeated note objects and renamed documents in FileScan."
    elif redline:
        verdict = "Malicious"
        pid_list = ", ".join(str(item["pid"]) for item in redline)
        reason = (f"RedLine scenario indicators aligned for PID {pid_list}. PsList identified oneetx.exe with a "
                  "rundll32.exe child, Malfind flagged the same process, and NetScan attributed the known TCP endpoint "
                  "to that process after it started.")
    elif missing:
        verdict = "Review"
        reason = "Required checks are incomplete: " + ", ".join(missing) + "."
        review = {"status": "technical_block", "checks": missing}
    elif review_rules or pids or structural:
        verdict = "Review"
        reason = ("Process, Malfind and NetScan evidence aligned for the listed structural PIDs. Review the execution context."
                  if structural else "The listed rule or process findings require evidence about their execution context.")
        review = {"status": "required", "case_key": f"{report['sha256']}:evidence_review",
                  "rules": sorted(review_rules), "pids": sorted(set(pids) | set(structural or []))}
    elif (profile and profile.get("kernel_symbol_id") and platform == profile.get("platform")
          and comparison["status"] != "pass"):
        verdict = "Review"
        reason = comparison.get("reason", "No calibrated clean profile applies to this result.")
        review = {"status": "coverage_gap"}
    else:
        verdict = "Safe"
        reason = "Required checks completed. None of the configured malware indicators met the decision thresholds."
    report["verdict"] = verdict
    report["verdict_reason"] = reason
    report["decision_evidence"] = {
        "policy_version": DECISION_POLICY, "missing_checks": missing,
        "supporting_rules": sorted(supporting), "supporting_indicators": indicators,
        "review_rules": sorted(review_rules), "correlated_pids": pids if correlated is not None else None,
    }
    if use_structural:
        report["decision_evidence"]["structural_process_pids"] = structural
    report["human_review"] = review
    report["baseline_comparison"] = comparison


def write_failure_report(dump: Path, output_root: Path, vol: Path, error: Exception, baseline_path: Path | None = None) -> dict[str, Any]:
    sample_name = re.sub(r"[^A-Za-z0-9_.-]+", "_", dump.stem)
    sample_dir = output_root / sample_name
    old_report = sample_dir / "report.json"
    if old_report.is_file() and json.loads(old_report.read_text(encoding="utf-8")).get("sample") != display_path(dump):
        sample_name = re.sub(r"[^A-Za-z0-9_.-]+", "_", f"{dump.parent.name}_{dump.stem}")
        sample_dir = output_root / sample_name
    sample_dir.mkdir(parents=True, exist_ok=True)
    try:
        digest = sha256_file(dump)
    except OSError:
        digest = None
    try:
        size_bytes = dump.stat().st_size
    except OSError:
        size_bytes = None
    report = {
        "sample": display_path(dump),
        "platform": "unknown",
        "context": "Nhãn tham chiếu chưa được xác nhận",
        "size_bytes": size_bytes,
        "sha256": digest,
        "analysis_time_utc": datetime.now(timezone.utc).isoformat(),
        "tools": {"volatility_compatible_engine": str(vol), "memprocfs_api": "not run", "yara_rules": None},
        "volatility": {
            name: {"status": "error", "error": str(error)}
            for name in ("info", "pslist", "psscan", "network", "malfind")
        },
        "memprocfs": {"status": "not_run"},
        "yara": {"engine": "YARA-X", "status": "not_run", "scan_count": 0, "matches": [], "rule_sources": []},
        "processes": {"pslist": [], "psscan": []},
        "connections": [],
        "human_review": {"status": "technical_block", "checks": ["analysis"]},
        "baseline_metrics": {
            "pslist_processes": None,
            "psscan_processes": None,
            "psscan_only_count": None,
            "psscan_only": [],
            "network_records": None,
            "network_plugin": None,
            "malfind_records": None,
            "memprocfs_processes": None,
            "volatility_memprocfs_pid_delta": None,
            "volatility_memprocfs_reference": None,
            "volatility_memprocfs_delta_pids": [],
            "correlated_psscan_only_malfind_pids": [],
        },
        "assessment": "INCOMPLETE_ANALYSIS",
        "verdict": "Review",
        "verdict_reason": f"Analysis stopped before required checks completed: {type(error).__name__}: {error}",
        "findings": [],
        "interpretation_limit": "No analysis output is available to support a Safe verdict.",
        "fatal_error": f"{type(error).__name__}: {error}",
        "baseline_comparison": compare_baseline(
            {}, load_baseline(baseline_path) if baseline_path else None, complete=False
        ),
    }
    (sample_dir / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    (sample_dir / "report.html").write_text(render_report_html(report), encoding="utf-8")
    print(f"[{dump.name}] {report['verdict']} | {sample_dir / 'report.html'}", flush=True)
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description="Analyze one memory dump or a folder of dumps using Volatility plugins and YARA-X.")
    parser.add_argument(
        "-f", "--input", dest="input", type=Path, required=True,
        help="A memory dump file (any extension), or a folder containing common memory dump extensions",
    )
    parser.add_argument("--output", type=Path, default=ROOT / "output")
    parser.add_argument("--yara", "--rules", dest="rules_path", type=Path, default=DEFAULT_RULES,
                        help="YARA rule file or folder; defaults to the curated memory rules")
    default_engine = REFERENCE_VOLATILITY if REFERENCE_VOLATILITY.is_file() else DEFAULT_VOLATILITY
    parser.add_argument("--volatility", type=Path, default=default_engine,
                        help="Volatility-compatible executable; defaults to the local reference build when installed")
    parser.add_argument("--memprocfs", action="store_true",
                        help="Use MemProcFS as an optional process-list cross-check")
    parser.add_argument(
        "--platform",
        choices=("auto", "windows", "linux"),
        default="auto",
        help="Detect Windows/Linux from the dump by default, or choose a platform when detection is unavailable",
    )
    parser.add_argument(
        "--baseline",
        type=Path,
        default=DEFAULT_BASELINE,
        help="Clean baseline profile (JSON) to compare metrics against; pass none to skip",
    )
    args = parser.parse_args()

    source = args.input.resolve()
    output_root = args.output.resolve()
    rules_path = args.rules_path.resolve()
    vol = args.volatility.resolve()
    baseline_path = args.baseline.resolve() if args.baseline and str(args.baseline).lower() != "none" else None
    if not source.exists():
        parser.error(f"Input path does not exist: {source}")
    if not rules_path.exists() or not (rules_path.is_file() or rules_path.is_dir()):
        parser.error(f"YARA rule path does not exist: {rules_path}")
    if not rule_files_for(rules_path):
        parser.error(f"No .yar or .yara files under: {rules_path}")
    if not vol.is_file():
        parser.error(f"Volatility executable not found: {vol}; pass --volatility")
    if baseline_path and not (load_baseline(baseline_path) or {}).get("rules"):
        parser.error(f"Baseline profile is missing or invalid: {baseline_path}")
    dumps = [source] if source.is_file() else sorted(
        path for path in source.rglob("*") if path.is_file() and path.suffix.lower() in SUPPORTED_SUFFIXES
    )
    if not dumps:
        parser.error(f"No supported dump files under: {source}")

    output_root.mkdir(parents=True, exist_ok=True)
    reports = []
    compiled_yara = compile_yara(rules_path)
    for dump in dumps:
        try:
            reports.append(analyze_dump(dump, output_root, vol, rules_path, args.platform, args.memprocfs, baseline_path, compiled_yara))
        except Exception as error:
            print(f"[{dump.name}] fatal analysis error: {type(error).__name__}: {error}", file=sys.stderr, flush=True)
            reports.append(write_failure_report(dump, output_root, vol, error, baseline_path))

    if len(dumps) == 1:
        return 1 if reports[0].get("fatal_error") else 0

    summary_fields = [
        "sample", "platform", "context", "size_bytes", "sha256", "verdict", "verdict_reason", "assessment", "pslist_processes",
        "psscan_processes", "psscan_only_count", "network_records", "malfind_records",
        "memprocfs_processes", "volatility_memprocfs_pid_delta", "yara_status", "yara_rules",
        "info_status", "pslist_status", "psscan_status", "network_status", "malfind_status", "memprocfs_status",
        "baseline_status", "human_review_status", "human_review_case_key",
    ]
    summary_reports = [
        json.loads(path.read_text(encoding="utf-8"))
        for path in sorted(output_root.glob("*/report.json"))
    ]
    with (output_root / "summary.csv").open("w", newline="", encoding="utf-8-sig") as stream:
        writer = csv.DictWriter(stream, fieldnames=summary_fields)
        writer.writeheader()
        for report in summary_reports:
            metrics = report["baseline_metrics"]
            writer.writerow(
                {
                    "sample": report["sample"],
                    "platform": report["platform"],
                    "context": report["context"],
                    "size_bytes": report["size_bytes"],
                    "sha256": report["sha256"],
                    "verdict": report.get("verdict", "Review"),
                    "verdict_reason": report.get("verdict_reason", "Legacy report has no verdict field."),
                    "assessment": report["assessment"],
                    "pslist_processes": metrics["pslist_processes"],
                    "psscan_processes": metrics["psscan_processes"],
                    "psscan_only_count": metrics["psscan_only_count"],
                    "network_records": metrics["network_records"],
                    "malfind_records": metrics["malfind_records"],
                    "memprocfs_processes": metrics["memprocfs_processes"],
                    "volatility_memprocfs_pid_delta": metrics["volatility_memprocfs_pid_delta"],
                    "yara_status": report["yara"]["status"],
                    "yara_rules": ",".join(match["rule"] for match in report["yara"].get("matches", [])),
                    "info_status": report["volatility"]["info"]["status"],
                    "pslist_status": report["volatility"]["pslist"]["status"],
                    "psscan_status": report["volatility"]["psscan"]["status"],
                    "network_status": report["volatility"]["network"]["status"],
                    "malfind_status": report["volatility"]["malfind"]["status"],
                    "memprocfs_status": report["memprocfs"]["status"],
                    "baseline_status": report.get("baseline_comparison", {}).get("status", "no_baseline"),
                    "human_review_status": report.get("human_review", {}).get("status"),
                    "human_review_case_key": report.get("human_review", {}).get("case_key"),
                }
            )
    report_paths = sorted(output_root.glob("*/report.json"))
    (output_root / "summary.html").write_text(render_summary_html(report_paths), encoding="utf-8")
    print(
        f"Finished {len(reports)}/{len(dumps)} dumps; wrote {output_root / 'summary.html'} and {output_root / 'summary.csv'}",
        flush=True,
    )
    return 0 if reports else 1


if __name__ == "__main__":
    raise SystemExit(main())
