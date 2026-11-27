#!/usr/bin/env python3
from __future__ import annotations

import argparse
import csv
import hashlib
import html
import json
import os
import re
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parent
DEFAULT_RULES = ROOT / "rules" / "yara-forge-core-20261122.yar"
DEFAULT_VOLATILITY = ROOT / "tools" / "vol-rs.exe"
DEFAULT_BASELINE = ROOT / "baseline" / "clean_windows_profile.json"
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
) -> dict[str, Any]:
    raw_dir.mkdir(parents=True, exist_ok=True)
    safe_name = plugin.replace(".", "_")
    started = time.perf_counter()
    command = [str(vol), "-q", "-f", str(dump), "-r", "json", plugin]
    try:
        if sys.platform == "win32" and vol == DEFAULT_VOLATILITY:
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
                "error": (result.stderr or output)[-2500:],
                "rows": [],
            }
        rows = flatten_rows(parsed)
        (raw_dir / f"{safe_name}.json").write_text(
            json.dumps(parsed, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        return {
            "status": "success",
            "plugin": plugin,
            "seconds": elapsed,
            "row_count": len(rows),
            "raw_json": f"raw/{safe_name}.json",
            "rows": rows,
        }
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


def process_map(rows: list[dict[str, Any]]) -> dict[int, dict[str, Any]]:
    result: dict[int, dict[str, Any]] = {}
    for row in rows:
        pid = row_value(row, "PID", "ProcessId")
        try:
            if pid is not None:
                result[int(pid)] = {
                    "pid": int(pid),
                    "ppid": row_value(row, "PPID", "ParentProcessId"),
                    "name": row_value(row, "ImageFileName", "Process", "Name", "COMM", "Command"),
                }
        except (TypeError, ValueError):
            continue
    return result


def load_baseline(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def compare_baseline(values: dict[str, Any], profile: dict[str, Any] | None, *,
                     platform: str = "unknown", rule_sources=(), complete: bool = True) -> dict[str, Any]:
    if not profile or not profile.get("rules"):
        return {"status": "no_baseline", "checks": [], "violations": []}

    rules = profile["rules"]
    checks, violations = [], []
    expected_hash = profile.get("yara_rules_sha256")
    if platform != "unknown" and profile.get("platform", platform) != platform:
        return {"status": "not_applicable", "reason": "Profile OS differs from the dump OS.",
                "checks": [], "violations": []}
    if expected_hash and rule_sources and (
        len(rule_sources) != 1 or rule_sources[0].get("sha256") != expected_hash
    ):
        return {"status": "not_applicable", "reason": "YARA rule pack differs from the profile.",
                "checks": [], "violations": []}

    def judge(rule_name: str, actual, ok: bool | None, detail: str):
        checks.append({"rule": rule_name, "actual": actual, "pass": ok, "detail": detail})
        if ok is False:
            violations.append(rule_name)

    for rule_name, metric in (
        ("rated_yara_must_be_zero", "rated_yara"),
        ("correlated_psscan_only_malfind_must_be_zero", "correlated"),
    ):
        if rule_name in rules:
            actual = values.get(metric)
            judge(rule_name, actual, None if actual is None else actual == 0, rules[rule_name]["why"])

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

    if violations:
        status = "fail"
    elif not complete or not checks or any(check["pass"] is None for check in checks) or (
        expected_hash and not rule_sources
    ):
        status = "inconclusive"
    else:
        status = "pass"
    return {
        "status": status,
        "checks": checks,
        "violations": violations,
        "reference_only": reference,
        "source": profile.get("source"),
        "samples": profile.get("samples"),
        "design": profile.get("design"),
    }


def yara_verdict_exclusions(meta, platform):
    operating_systems = {part.strip() for part in str(meta.get("os", "")).lower().split(",")}
    contexts = {part.strip() for part in str(meta.get("scan_context", "")).lower().split(",")}
    compatible_os = {"win", "windows"} if platform == "windows" else {platform}
    reasons = []
    if str(meta.get("severity", "")).lower() not in {"high", "critical"}:
        reasons.append("Severity below High or unspecified")
    if str(meta.get("purpose", "")).lower() == "reference_only":
        reasons.append("Reference only")
    if "memory" not in contexts:
        reasons.append("Memory scanning not declared")
    if not operating_systems & (compatible_os | {"all", "any", ""}):
        reasons.append("Rule targets a different OS")
    return reasons


def classify_evidence(yara, volatility, metrics, platform):
    yara_complete = yara["status"] in {"success", "no_match"}
    core_complete = all(volatility[name]["status"] == "success" for name in
                        ("info", "pslist", "psscan", "network", "malfind"))
    comparable = bool(metrics["pslist_processes"]) and all(
        volatility[name]["status"] == "success" for name in ("pslist", "psscan", "malfind")
    )
    correlated = len(metrics["correlated_psscan_only_malfind_pids"]) if comparable else None
    eligible = []
    for match in yara.get("matches", []):
        meta = match.get("meta", {})
        if not yara_verdict_exclusions(meta, platform):
            eligible.append(match["rule"])
    complete = yara_complete and core_complete and comparable
    if yara_complete and eligible:
        verdict, reason = "Malicious", "High or critical memory rule matched: " + ", ".join(eligible)
    elif correlated:
        verdict, reason = "Malicious", "A PID found only by psscan also has a malfind region."
    elif complete:
        verdict, reason = "Safe", "Required checks completed without a qualifying YARA match or PID correlation."
    else:
        verdict, reason = "Review", "One or more required checks are incomplete."
    return verdict, reason, complete, len(eligible) if yara_complete else None, correlated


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


def yara_matches(dump: Path, rules_path: Path) -> dict[str, Any]:
    started = time.perf_counter()
    rule_files = (
        [rules_path]
        if rules_path.is_file()
        else sorted(
            path for path in rules_path.rglob("*")
            if path.is_file() and path.suffix.lower() in {".yar", ".yara"}
        )
    )
    rule_sources = [
        {"path": display_path(path), "sha256": sha256_file(path)}
        for path in rule_files
    ]
    try:
        import yara

        if rules_path.is_file():
            rules = yara.compile(filepath=str(rules_path))
        else:
            if not rule_files:
                raise ValueError(f"No .yar or .yara files found under {rules_path}")
            rules = yara.compile(
                filepaths={f"rules_{index}": str(path) for index, path in enumerate(rule_files)}
            )
        matches = rules.match(filepath=str(dump), timeout=900)
        output = []
        for match in matches:
            strings = []
            for string_match in getattr(match, "strings", []):
                for instance in getattr(string_match, "instances", []):
                    strings.append(
                        {
                            "identifier": string_match.identifier,
                            "offset": int(instance.offset),
                            "matched_data_hex": bytes(instance.matched_data)[:80].hex(),
                        }
                    )
            meta = {str(key): str(value) for key, value in getattr(match, "meta", {}).items()}
            output.append({
                "rule": match.rule,
                "tags": list(getattr(match, "tags", [])),
                "meta": meta,
                "strings": strings,
            })
        return {
            "status": "success" if output else "no_match",
            "seconds": round(time.perf_counter() - started, 2),
            "rule_sources": rule_sources,
            "matches": output,
        }
    except Exception as error:
        return {
            "status": "error",
            "seconds": round(time.perf_counter() - started, 2),
            "error": f"{type(error).__name__}: {error}",
            "rule_sources": rule_sources,
            "matches": [],
        }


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
        reasons = yara_verdict_exclusions(meta, platform)
        hits = match.get("strings", [])
        offsets = ", ".join(hex(hit["offset"]) for hit in hits[:8] if isinstance(hit.get("offset"), int))
        description = html.escape(str(meta.get("description") or "No description."))
        severity = html.escape(str(meta.get("severity") or "Unrated").capitalize())
        identifier = html.escape(str(match.get("rule", "")))
        decision = html.escape(". ".join(reasons)) if reasons else "Supports Malicious"
        details = html_table(
            ["Field", "Value"],
            [["Tags", ", ".join(match.get("tags", []))],
             *((key.replace("_", " ").capitalize(), value) for key, value in sorted(meta.items()))],
        )
        row = f"""<tr><th scope="row"><code>{identifier}</code><p class="description">{description}</p>
<details><summary>Metadata and offsets</summary>
<p>First 8 offsets: <code>{offsets or "None"}</code></p>
{details}</details></th><td>{severity}</td><td class="number">{len(hits):,}</td><td>{decision}</td></tr>"""
        (other if reasons else evidence).append(row)

    def table(rows):
        return f"""<div class="table-scroll"><table class="yara-table"><thead><tr>
<th scope="col">Rule</th><th scope="col">Severity</th>
<th scope="col">Locations</th><th scope="col">Role in verdict</th>
</tr></thead><tbody>{''.join(rows)}</tbody></table></div>"""

    result = f"""<p><strong>Matched rules: {len(evidence) + len(other)}</strong> · Supports verdict: {len(evidence)}</p>
<p class="muted">Locations are byte offsets in the dump. <a href="report.json">Full JSON report</a>.</p>"""
    if evidence:
        result += table(evidence)
    if other:
        opened = " open" if not evidence else ""
        result += f'<details class="other-rules"{opened}><summary>Other matches ({len(other)})</summary>{table(other)}</details>'
    return result


BASELINE_LABELS = {
    "rated_yara_must_be_zero": "YARA rules that support a verdict",
    "correlated_psscan_only_malfind_must_be_zero": "Processes flagged by both checks",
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
    source_rows = [[item.get("path"), item.get("sha256")] for item in report.get("yara", {}).get("rule_sources", [])]
    sample = html.escape(str(report.get("sample", "")))
    raw_reason = str(report.get("verdict_reason", ""))
    reason = (
        'YARA matched rules that support this verdict. <a href="#yara">View matches</a>.'
        if raw_reason.startswith("High or critical memory rule matched: ")
        else html.escape(raw_reason)
    )
    digest = html.escape(str(report.get("sha256", "")))
    platform = html.escape(str(report.get("platform", "")))
    yara_section = render_yara(report.get("yara", {}), report.get("platform", "unknown"))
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
<div><b>SHA-256:</b> <code>{digest}</code></div></div>
<section class="card" id="yara"><h2>YARA Results</h2>{yara_section}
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
            BASELINE_LABELS.get(report.get("baseline_comparison", {}).get("status", "no_baseline"), "Unknown"),
        ])
    head = "".join(f'<th scope="col">{label}</th>' for label in ["Sample", "Verdict", "Platform", "YARA matches", "Baseline"])
    body = "".join("<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>" for row in rows)
    if not body:
        body = '<tr><td colspan="5" class="empty">No reports</td></tr>'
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

    volatility: dict[str, Any] = {}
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
    print(f"[{dump.name}] YARA", flush=True)
    yara = yara_matches(dump, rules_path)

    pslist = process_map(volatility["pslist"].pop("_rows", []))
    psscan = process_map(volatility["psscan"].pop("_rows", []))
    malfind_rows = volatility["malfind"].pop("_rows", [])
    network_rows = volatility["network"].pop("_rows", [])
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
                "source": ["YARA raw dump scan"],
            }
        )

    yara_hit = any(item.get("type") == "yara_signature_match" for item in findings)
    malfind_pids = set(process_map(malfind_rows))
    correlated_pids = sorted(set(psscan_only) & malfind_pids)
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
        "baseline_metrics": {
            "pslist_processes": len(pslist) if volatility["pslist"]["status"] == "success" else None,
            "psscan_processes": len(psscan) if volatility["psscan"]["status"] == "success" else None,
            "psscan_only_count": len(psscan_only) if pslist_comparable else None,
            "psscan_only": [psscan[pid] for pid in psscan_only],
            "network_records": len(network_rows) if volatility["network"]["status"] == "success" else None,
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


def apply_baseline_and_verdict(report, profile):
    metrics = report["baseline_metrics"]
    yara = report["yara"]
    platform = report["platform"]
    verdict, reason, complete, rated, correlated = classify_evidence(
        yara, report["volatility"], metrics, platform
    )
    report["verdict"] = verdict
    report["verdict_reason"] = reason
    report["baseline_comparison"] = compare_baseline(
        {"pslist": metrics["pslist_processes"], "malfind_regions": metrics["malfind_records"],
         "rated_yara": rated, "correlated": correlated},
        profile, platform=platform, rule_sources=yara.get("rule_sources", ()), complete=complete,
    )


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
        "yara": {"status": "not_run", "matches": [], "rule_sources": []},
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
    parser = argparse.ArgumentParser(description="Analyze one memory dump or a folder of dumps using plugins and public YARA rules.")
    parser.add_argument(
        "-f", "--input", dest="input", type=Path, required=True,
        help="A memory dump file (any extension), or a folder containing common memory dump extensions",
    )
    parser.add_argument("--output", type=Path, default=ROOT / "output")
    parser.add_argument("--yara", "--rules", dest="rules_path", type=Path, default=DEFAULT_RULES,
                        help="YARA rule file or folder; defaults to the bundled YARA Forge Core set")
    parser.add_argument("--volatility", type=Path, default=DEFAULT_VOLATILITY,
                        help="Volatility-compatible executable; defaults to the bundled vol-rs binary")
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
    if rules_path.is_dir() and not any(
        path.is_file() and path.suffix.lower() in {".yar", ".yara"}
        for path in rules_path.rglob("*")
    ):
        parser.error(f"No .yar or .yara files under: {rules_path}")
    if not vol.is_file():
        parser.error(f"Volatility executable not found: {vol}; pass --volatility")
    dumps = [source] if source.is_file() else sorted(
        path for path in source.rglob("*") if path.is_file() and path.suffix.lower() in SUPPORTED_SUFFIXES
    )
    if not dumps:
        parser.error(f"No supported dump files under: {source}")

    output_root.mkdir(parents=True, exist_ok=True)
    reports = []
    for dump in dumps:
        try:
            reports.append(analyze_dump(dump, output_root, vol, rules_path, args.platform, args.memprocfs, baseline_path))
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
        "baseline_status",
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
