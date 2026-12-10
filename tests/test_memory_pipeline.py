import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from final import poc_memory_rules as poc
from final.poc_memory_rules import yara_matches


def wait_for_test_marker(marker, message):
    deadline = time.monotonic() + 5
    while not marker.exists() and time.monotonic() < deadline:
        time.sleep(0.01)
    if not marker.exists():
        raise AssertionError(message)


def scan_while_plugin_is_running(dump, rules_path, compiled=None):
    wait_for_test_marker(dump.with_suffix(".plugin-started"), "vol-rs did not start while YARA-X was active")
    dump.with_suffix(".scanner-pid").write_text(str(os.getpid()), encoding="ascii")
    return yara_matches(dump, rules_path, compiled)


class MemoryPipelineTests(unittest.TestCase):
    def test_analyze_dump_scans_yara_in_a_separate_process_during_plugin_collection(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            dump = folder / "sample.mem"
            dump.write_bytes(b"fixture_byte_marker")
            engine = folder / "fixture-engine.exe"
            engine.write_bytes(b"fixture")
            rules = folder / "fixture.yar"
            rules.write_text('rule Fixture { strings: $s = "fixture_byte_marker" condition: $s }', encoding="utf-8")
            compiled = poc.compile_yara(rules)
            self.assertIsNotNone(compiled[0], compiled[1].get("error"))

            def run_plugin(vol, image, plugin, raw_dir):
                if plugin == "windows.info.Info":
                    image.with_suffix(".plugin-started").touch()
                    wait_for_test_marker(image.with_suffix(".scanner-pid"), "YARA-X did not start while vol-rs was collecting plugins")
                rows = [{"PID": 42, "ImageFileName": "fixture.exe"}] if plugin == "windows.pslist.PsList" else []
                return {"status": "success", "plugin": plugin, "seconds": 0, "row_count": len(rows), "rows": rows}

            with (patch.object(poc, "run_volatility", side_effect=run_plugin),
                  patch.object(poc, "yara_matches", new=scan_while_plugin_is_running)):
                report = poc.analyze_dump(dump, folder / "reports", engine, rules, "windows", compiled_yara=compiled)

            self.assertNotEqual(int(dump.with_suffix(".scanner-pid").read_text(encoding="ascii")), os.getpid())
            self.assertEqual(report["baseline_metrics"]["pslist_processes"], 1)
            self.assertEqual(report["yara"]["status"], "success", report["yara"].get("error"))
            self.assertEqual([match["rule"] for match in report["yara"]["matches"]], ["Fixture"])

    def test_yara_x_records_rule_origin_and_byte_location(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            dump = folder / "sample.bin"
            dump.write_bytes(b"\xff\x00fixture_byte_marker\x00")
            for name in ("external.yar", "local.yara"):
                (folder / name).write_text(
                    'rule SameName { meta: severity = "info" strings: $s = "fixture_byte_marker" condition: $s }',
                    encoding="utf-8",
                )
            result = poc.yara_matches(dump, folder)
            self.assertEqual(result["status"], "success")
            self.assertEqual(result.get("engine"), "YARA-X")
            self.assertEqual({Path(match["source"]).name for match in result["matches"]}, {"external.yar", "local.yara"})
            self.assertEqual(result["matches"][0]["strings"], [{"identifier": "$s", "offset": 2, "length": 19}])
            self.assertEqual(result["matches"][0]["source_sha256"], result["rule_sources"][0]["sha256"])
            self.assertEqual(result["scan_count"], 1)
            (folder / "local.yara").write_text("rule missing_condition { }", encoding="utf-8")
            self.assertEqual(poc.yara_matches(dump, folder)["status"], "error")

    def test_local_revil_rule_requires_four_distinct_patterns_in_one_window(self):
        patterns = [bytes.fromhex(op) for op in (
            "0f 8c 74 ff ff ff 33 c0 5f 5e 5b 8b e5 5d c3 8b",
            "8d 85 68 ff ff ff 50 e8 2a fe ff ff 8d 85 68 ff",
            "89 4d f4 8b 4e 0c 33 4e 34 33 4e 5c 33 8e 84",
            "8d 85 68 ff ff ff 50 e8 05 06 00 00 8d 85 68 ff",
        )]
        with tempfile.TemporaryDirectory() as directory:
            dump = Path(directory) / "sample.bin"
            for gap, expected in ((b"\x00", {"PROJECT_REvil_Opcode_Cluster"}), (b"\x00" * 4096, set())):
                dump.write_bytes(gap.join(reversed(patterns)))
                scan = poc.yara_matches(dump, poc.DEFAULT_RULES)
                self.assertIn(scan["status"], {"success", "no_match"}, scan.get("error"))
                self.assertEqual({match["rule"] for match in scan["matches"]}, expected)
                for match in scan["matches"]:
                    self.assertEqual(poc.yara_evidence(match, "windows")["role"], "review_candidate")

    def test_miner_requires_nearby_identity_protocol_and_statistics(self):
        with tempfile.TemporaryDirectory() as directory:
            dump = Path(directory) / "sample.bin"
            for gap, expected in ((b"\x00", True), (b"\x00" * 65536, False)):
                dump.write_bytes(gap.join((b"XMRig 6", b"stratum+tcp://", b"shares_good", b"diff_current", b"hashes_total")))
                scan = poc.yara_matches(dump, poc.DEFAULT_RULES)
                self.assertIn(scan["status"], {"success", "no_match"}, scan.get("error"))
                matches = [match for match in scan["matches"] if match["rule"] == "PROJECT_XMRig_Runtime_Cluster"]
                self.assertEqual(bool(matches), expected)
                for match in matches:
                    self.assertEqual(poc.yara_evidence(match, "linux")["role"], "reference_only")

    def test_normalizes_processes_and_windows_and_linux_connections(self):
        process = poc.normalize_processes([{"ProcessId": "42", "PPID": "4", "ImageFileName": "job.exe"}])[0]
        self.assertEqual((process["pid"], process["ppid"], process["name"], process["exited_utc"]), (42, 4, "job.exe", None))
        windows, linux = poc.normalize_network([
            {"PID": "42", "Owner": "job.exe", "Proto": "TCPv4", "LocalPort": "443", "ForeignAddr": "127.0.0.1", "ForeignPort": "0"},
            {"PID": "43", "Process Name": "python", "Proto": "TCP", "Source Addr": "::1", "Source Port": "8080", "Destination Port": "-"},
        ])
        self.assertEqual((windows["protocol"], windows["local_port"], windows["remote_address"], windows["remote_port"]), ("tcp", 443, "127.0.0.1", 0))
        self.assertEqual((linux["owner"], linux["local_address"], linux["local_port"], linux["remote_port"]), ("python", "::1", 8080, None))

    def test_baseline_rejects_a_different_yara_x_version_or_rule_hash(self):
        profile = {"yara_engine_version": "1.25.0", "yara_rule_sha256s": ["hash-a", "hash-b"],
                   "rules": {"rated_yara_must_be_zero": {"why": "test"}}}
        for version, hashes, status in (
            ("1.25.0", ["hash-b", "hash-a"], "pass"),
            ("1.24.0", ["hash-a", "hash-b"], "not_applicable"),
            ("1.25.0", ["hash-a", "other"], "not_applicable"),
        ):
            actual = poc.compare_baseline({"rated_yara": 0}, profile, rule_sources=[{"sha256": h} for h in hashes],
                                          yara_engine_version=version)
            self.assertEqual(actual["status"], status)

    def test_terminated_process_does_not_raise_a_case(self):
        active = {10: {"exited_utc": None}, 11: {"exited_utc": "2026-12-09T08:00:00+00:00"}}
        self.assertEqual(poc.correlate_pids([10, 11, 12], active, [{"PID": 10}, {"PID": 11}, {"PID": 99}]), [10])

    def test_baseline_requires_matching_provenance_and_complete_checks(self):
        profile = {"platform": "windows", "decision_policy": 2, "yara_engine_version": "1.25.0",
                   "yara_rule_sha256s": ["a"], "rules": {"review_yara_must_be_zero": {"why": "test"}}}
        for platform, policy, version, complete, count, expected in (
            ("windows", 2, "1.25.0", True, 0, "pass"),
            ("windows", 2, "1.25.0", True, 1, "fail"),
            ("linux", 2, "1.25.0", True, 0, "not_applicable"),
            ("windows", 1, "1.25.0", True, 0, "not_applicable"),
            ("windows", 2, None, True, 0, "inconclusive"),
            ("windows", 2, "1.25.0", False, 1, "inconclusive"),
        ):
            with self.subTest(expected=expected):
                result = poc.compare_baseline(
                    {"review_yara": count}, profile, platform=platform, decision_policy=policy,
                    yara_engine_version=version, rule_sources=[{"sha256": "a"}], complete=complete,
                )
                self.assertEqual(result["status"], expected)

    def test_only_ambiguous_evidence_enters_human_queue(self):
        cobalt = {"rule": "VOLEXITY_Malware_Win_Cobaltstrike_D",
                  "source_sha256": "a73cbb018c94f42e10c708a8aa84e59fe42e49d06090719e5d5ae2c16a2cedfb",
                  "meta": {"severity": "critical", "scan_context": "file,memory", "os": "win"},
                  "strings": [{"identifier": f"$s{i}", "offset": 100 + i * 10} for i in range(1, 7)]}
        revil = {"rule": "PROJECT_REvil_Opcode_Cluster",
                 "source_sha256": "e5f7ddb879cd9cef58c06a5418c6e8844e36c05daf0dfbe3aba5404a4b1e95ab"}
        for status, match, pids, expected in (
            ("success", [], [], ("Safe", "not_required")),
            ("success", [], [42], ("Review", "required")),
            ("error", [], [42], ("Review", "technical_block")),
            ("success", [dict(cobalt, source_sha256="unvetted")], [], ("Safe", "not_required")),
            ("success", [dict(cobalt, strings=[{"identifier": f"$s{i}", "offset": i * 5000} for i in range(1, 7)])], [], ("Safe", "not_required")),
            ("success", [dict(cobalt, strings=[{"identifier": "$s1", "offset": i} for i in range(6)])], [], ("Safe", "not_required")),
            ("success", [revil], [42], ("Review", "required")),
            ("success", [revil], [], ("Review", "required")),
            ("success", [dict(cobalt), revil], [42], ("Malicious", "not_required")),
        ):
            with self.subTest(expected=expected, pids=pids):
                report = {
                    "platform": "windows", "sha256": "fixture-hash",
                    "yara": {"status": status, "matches": match},
                    "volatility": {name: {"status": "success"} for name in ("info", "pslist", "psscan", "network", "malfind")},
                    "baseline_metrics": {"pslist_processes": 1, "malfind_records": 1, "correlated_psscan_only_malfind_pids": pids},
                }
                poc.apply_baseline_and_verdict(report, None)
                self.assertEqual((report["verdict"], report.get("human_review", {}).get("status")), expected)
                if expected[1] == "required":
                    self.assertEqual(report["human_review"]["case_key"], "fixture-hash:evidence_review")
                    self.assertEqual(report["human_review"]["pids"], pids)
                    self.assertEqual(report["human_review"]["rules"], [revil["rule"]] if revil in match else [])

    def test_redline_requires_process_memory_network_and_timing_agreement(self):
        parent = {"pid": 12, "name": "oneetx.exe", "created_utc": "2023-01-01T00:00:00+00:00", "exited_utc": None}
        child = {"pid": 15, "ppid": 12, "name": "rundll32.exe", "created_utc": "2023-01-01T00:00:01+00:00", "exited_utc": None}
        region = {"type": "potential_executable_memory_region", "pid": 12, "process": "oneetx.exe"}
        connection = {"pid": 12, "owner": "oneetx.exe", "protocol": "tcp", "remote_address": "77.91.124.20",
                      "remote_port": 80, "created_utc": "2023-01-01T00:00:30+00:00"}
        for processes, findings, connections, statuses, expected in (
            ([parent, child], [region], [connection], {}, "Malicious"),
            ([parent, child], [region], [dict(connection, pid=13)], {}, "Safe"),
            ([parent, child], [region], [dict(connection, remote_address="192.0.2.4")], {}, "Safe"),
            ([parent, child], [region], [dict(connection, created_utc="2022-12-31T23:59:59+00:00")], {}, "Safe"),
            ([parent, child], [region], [dict(connection, owner="other.exe")], {}, "Safe"),
            ([parent, child], [region], [dict(connection, created_utc=None)], {}, "Safe"),
            ([parent, dict(child, created_utc="2022-12-31T23:59:59+00:00")], [region], [connection], {}, "Safe"),
            ([dict(parent, exited_utc="2023-01-01T00:00:15+00:00"), child], [region], [connection], {}, "Safe"),
            ([parent], [region], [connection], {}, "Safe"),
            ([parent, child], [dict(region, pid=13)], [connection], {}, "Safe"),
            ([parent, child], [region], [connection], {"network": "error"}, "Review"),
            ([parent, child], [region], [connection], {"malfind": "error"}, "Review"),
        ):
            with self.subTest(processes=processes, findings=findings, connections=connections, statuses=statuses):
                report = {
                    "platform": "windows", "sha256": "fixture", "yara": {"status": "no_match"},
                    "volatility": {name: {"status": statuses.get(name, "success")}
                                   for name in ("info", "network", "pslist", "psscan", "malfind")},
                    "baseline_metrics": {"pslist_processes": 2, "malfind_records": 1,
                                         "correlated_psscan_only_malfind_pids": []},
                    "processes": {"pslist": processes}, "findings": findings, "connections": connections,
                }
                poc.apply_baseline_and_verdict(report, None)
                self.assertEqual(report["verdict"], expected)
                self.assertEqual(report["decision_evidence"]["supporting_indicators"],
                                 [{"id": "REDLINE_PROCESS_MEMORY_NETWORK", "pid": 12}] if expected == "Malicious" else [])

    def test_policy_six_correlates_process_memory_and_public_tcp_without_yara(self):
        start = "2026-01-01T00:00:00+00:00"
        later = "2026-01-01T00:00:10+00:00"
        parent = {"pid": 20, "ppid": 4, "name": "worker.exe", "created_utc": start}
        child = {"pid": 22, "ppid": 20, "name": "PowerShell.exe", "created_utc": later}
        system = {"pid": 4, "name": "System", "created_utc": start}
        region = {"type": "potential_executable_memory_region", "pid": "20", "process": "WORKER.exe"}
        connection = {"pid": 20, "owner": "worker.exe", "protocol": "tcp", "state": "ESTABLISHED",
                      "remote_address": "93.184.216.34", "remote_port": 443, "created_utc": later}
        profile = {"decision_policy": 6, "rules": {"structural_process_must_be_zero": {"why": "test"},
                                                  "network_scan_required": {"why": "test"}}}

        def verdict(*, listed=(system, parent, child), scanned=(system, parent, child),
                    findings=(region,), connections=(connection, connection), network="success",
                    selected_profile=profile, expected=("Review", "required"), pids=(20,)):
            report = {
                "platform": "windows", "sha256": "fixture", "yara": {"status": "no_match"},
                "volatility": {name: {"status": "success"} for name in ("info", "pslist", "psscan", "malfind")},
                "baseline_metrics": {"pslist_processes": len(listed), "malfind_records": len(findings),
                                     "correlated_psscan_only_malfind_pids": []},
                "processes": {"pslist": list(listed), "psscan": list(scanned)}, "findings": findings,
                "connections": connections,
            }
            report["volatility"]["network"] = {"status": network}
            poc.apply_baseline_and_verdict(report, selected_profile)
            self.assertEqual((report["verdict"], report["human_review"]["status"]), expected)
            self.assertEqual(report["decision_evidence"].get("structural_process_pids"),
                             None if pids is None else list(pids))
            if expected[1] == "required":
                self.assertEqual(report["human_review"]["case_key"], "fixture:evidence_review")
                self.assertEqual(report["human_review"]["pids"], list(pids))
                self.assertEqual(report["baseline_comparison"]["violations"], ["structural_process_must_be_zero"])
            if expected[1] == "technical_block":
                self.assertEqual(report["human_review"]["checks"], ["network"])

        verdict()
        verdict(listed=(system,), scanned=(system, parent))
        verdict(network="error", expected=("Review", "technical_block"), pids=None)
        verdict(selected_profile=None, network="error", expected=("Review", "technical_block"), pids=None)
        safe = {"expected": ("Safe", "not_required"), "pids": ()}
        verdict(listed=(system, parent), **safe)
        verdict(listed=(system, parent, dict(child, created_utc="2025-12-31T23:59:59+00:00")),
                scanned=(system, parent), **safe)
        verdict(scanned=(system, parent, dict(parent, name="other.exe"), child), **safe)
        verdict(scanned=(system, dict(parent, exited_utc=later), child), **safe)
        verdict(findings=(dict(region, process="other.exe"),), **safe)
        verdict(findings=(), **safe)
        for overrides in ({"remote_address": "203.0.113.9"}, {"remote_address": "10.0.0.5"},
                          {"remote_address": "ff02::1"}, {"remote_port": 0}, {"state": "CLOSE_WAIT"},
                          {"created_utc": None}, {"created_utc": "2025-12-31T23:59:59+00:00"},
                          {"owner": "other.exe"}, {"protocol": "udp"}):
            with self.subTest(connection=overrides):
                verdict(connections=(dict(connection, **overrides),), **safe)
        verdict(connections=(), **safe)

    def test_expanded_rules_match_profile_and_remain_reference_only(self):
        profile = poc.load_baseline(poc.DEFAULT_BASELINE)
        rules, details = poc.compile_yara(poc.DEFAULT_RULES)
        self.assertIsNotNone(rules, details.get("error"))
        self.assertEqual(details["rule_count"], profile["yara_rule_count"])
        self.assertCountEqual([source["sha256"] for source in details["rule_sources"]], profile["yara_rule_sha256s"])
        expansion = poc.DEFAULT_RULES / "forge-memory-expansion.yar"
        rules, details = poc.compile_yara(expansion)
        self.assertIsNotNone(rules, details.get("error"))
        for rule in rules:
            match = {"rule": rule.identifier, "source_sha256": details["rule_sources"][0]["sha256"]}
            self.assertEqual(poc.yara_evidence(match, "windows")["role"], "reference_only")

    def test_ransomware_file_evidence_requires_repeated_notes_and_renamed_files(self):
        notes = [r"\Users\case\Docs\HOW_TO_DECRYPT.txt", r"\Users\case\Photos\HOW_TO_DECRYPT.txt"]
        documents = [r"\Users\case\Docs\budget.pdf.Q9CRYPT", r"\Users\case\Docs\letter.docx.q9crypt",
                     r"\Users\case\Photos\image.jpg.q9crypt"]
        for paths, expected in (
            (notes + documents, True),
            (notes[:1] + notes[:1] + documents, False),
            (notes + documents[:1] * 3, False),
            (notes + [path.replace("q9crypt", "bak").replace("Q9CRYPT", "BAK") for path in documents], False),
            (notes + documents[:2] + [r"\Users\case\Docs\extra.jpg.q9crypt"], False),
            (notes + documents[:2] + [r"\Users\case\Photos\image.jpg.other"], False),
        ):
            with self.subTest(paths=paths):
                evidence = poc.ransomware_file_artifacts([{"Name": path} for path in paths])
                self.assertEqual(bool(evidence), expected)
                if expected:
                    self.assertEqual(evidence, [{"suffix": ".q9crypt", "notes": 2, "note_directories": 2,
                                                 "renamed_files": 3, "renamed_directories": 2, "original_extensions": 3}])

    def test_ransomware_yara_gate_rejects_unverified_rule_and_uncorroborated_match(self):
        rule_file = poc.DEFAULT_RULES / "project-ransomware.yar"
        with tempfile.TemporaryDirectory() as directory:
            dump = Path(directory) / "sample.bin"
            text = ("HOW_TO_DECRYPT.txt\x00budget.pdf.q9crypt\x00report.docx.q9crypt\x00pic.jpg.q9crypt\x00"
                    "Your files have been encrypted. Contact us to decrypt your files.")
            dump.write_bytes(text.encode("utf-16le"))
            scan = poc.yara_matches(dump, rule_file)
            self.assertEqual(scan["status"], "success", scan.get("error"))
            self.assertEqual({match["rule"] for match in scan["matches"]}, poc.RANSOMWARE_RULES)
            dump.write_bytes(text.replace("Contact us", "\x00" * 4096 + "Contact us").encode("utf-16le"))
            scattered = poc.yara_matches(dump, rule_file)
            self.assertEqual({match["rule"] for match in scattered["matches"]}, {"PROJECT_Ransomware_File_Artifacts"})
        artifact = {"suffix": ".q9crypt", "notes": 2, "note_directories": 2, "renamed_files": 3,
                    "renamed_directories": 2, "original_extensions": 3}
        for source_override, filescan_status, corroboration, expected in (
            (None, "success", [artifact], "Malicious"),
            ("unvetted", "success", [artifact], "Safe"),
            (None, "error", [artifact], "Review"),
            (None, "success", [], "Safe"),
        ):
            with self.subTest(source_override=source_override, filescan_status=filescan_status, evidence=bool(corroboration)):
                matches = [dict(match) for match in scan["matches"]]
                if source_override:
                    matches[0]["source_sha256"] = source_override
                report = {
                    "platform": "windows", "sha256": "fixture", "yara": dict(scan, matches=matches),
                    "volatility": {name: {"status": "success"}
                                   for name in ("info", "pslist", "psscan", "malfind", "network")},
                    "baseline_metrics": {"pslist_processes": 1, "malfind_records": 0,
                                         "correlated_psscan_only_malfind_pids": []},
                    "ransomware_file_artifacts": corroboration,
                }
                report["volatility"]["filescan"] = {"status": filescan_status}
                poc.apply_baseline_and_verdict(report, None)
                self.assertEqual(report["verdict"], expected)

    def test_safe_requires_the_calibrated_kernel_engine_and_rules(self):
        kernel = "F57E740B088E5056E8AF0772F1CC5BEB-1"
        profile = {
            "platform": "windows", "decision_policy": poc.DECISION_POLICY,
            "kernel_symbol_id": kernel, "volatility_engine_sha256": "engine-a",
            "yara_engine_version": "1.25.0", "yara_rule_sha256s": ["rule-a"],
            "rules": {"rated_yara_must_be_zero": {"why": "fixture"}},
        }
        for kernel_id, engine_hash, rule_hash, expected in (
            (kernel, "engine-a", "rule-a", ("Safe", "not_required", "pass")),
            (kernel, "engine-b", "rule-a", ("Review", "coverage_gap", "not_applicable")),
            (kernel, "engine-a", "rule-b", ("Review", "coverage_gap", "not_applicable")),
            ("other", "engine-a", "rule-a", ("Review", "coverage_gap", "not_applicable")),
            (None, "engine-a", "rule-a", ("Review", "coverage_gap", "inconclusive")),
        ):
            with self.subTest(kernel_id=kernel_id, engine_hash=engine_hash, rule_hash=rule_hash):
                report = {
                    "platform": "windows", "sha256": "fixture-hash", "kernel_symbol_id": kernel_id,
                    "tools": {"volatility_engine_sha256": engine_hash},
                    "yara": {"status": "no_match", "version": "1.25.0", "rule_sources": [{"sha256": rule_hash}]},
                    "volatility": {name: {"status": "success"} for name in ("info", "pslist", "psscan", "malfind")},
                    "baseline_metrics": {"pslist_processes": 110, "malfind_records": 2,
                                         "correlated_psscan_only_malfind_pids": []},
                }
                report["volatility"]["network"] = {"status": "success", "records": 0}
                poc.apply_baseline_and_verdict(report, profile)
                self.assertEqual((report["verdict"], report["human_review"]["status"],
                                  report["baseline_comparison"]["status"]), expected)
                self.assertNotIn("case_key", report["human_review"])

    def test_unreadable_image_is_a_technical_block_not_a_human_case(self):
        for engine, plugins in (
            ("Windows", {name: {"status": "error", "error": "This version of Windows is not supported: 5.1 2600"}
                         for name in ("info", "pslist", "psscan", "network", "malfind")}),
            ("Windows", {"info": {"status": "error"}, "pslist": {"status": "error"},
                         "psscan": {"status": "error"}, "network": {"status": "success"},
                         "malfind": {"status": "error", "error": "This kernel is described by ntkrnlmp.pdb/X, which is not installed"}}),
            ("Linux", {name: {"status": "error", "error": "No symbol table found for kernel 6.8.0"}
                       for name in ("info", "pslist", "psscan", "network", "malfind")}),
        ):
            with self.subTest(engine=engine, plugin_errors=[v.get("error") for v in plugins.values()]):
                report = {
                    "platform": engine.lower(), "sha256": "fixture-hash",
                    "yara": {"status": "success", "matches": []},
                    "volatility": plugins,
                    "baseline_metrics": {"pslist_processes": None, "malfind_records": None,
                                         "correlated_psscan_only_malfind_pids": []},
                }
                poc.apply_baseline_and_verdict(report, None)
                self.assertEqual((report["verdict"], report["human_review"]["status"]), ("Review", "technical_block"))
                self.assertNotIn("case_key", report["human_review"])

    def test_missing_windows_symbols_preserve_platform_and_yara_path(self):
        probe = {"status": "error", "rows": [], "error": "This kernel is described by "
                 "windows/ntkrnlmp.pdb/F57E740B088E5056E8AF0772F1CC5BEB-1, which is not installed"}
        with patch.object(poc, "run_volatility", return_value=probe) as run:
            platform, info, method = poc.detect_platform(Path("vol-rs.exe"), Path("sample.mem"), Path("raw"))
        self.assertEqual((platform, info, method), ("windows", probe, "windows.kernel_symbol"))
        run.assert_called_once()

    def test_malfind_persists_metadata_without_memory_bytes(self):
        plugin = "windows.malware.malfind.Malfind"
        output = '[{"PID":42,"Hexdump":"ram-bytes","Disasm":"ram-instructions"}]'
        completed = poc.subprocess.CompletedProcess([], 0, output, "")
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            with patch.object(poc.subprocess, "run", return_value=completed):
                result = poc.run_volatility(folder / "fixture-engine.exe", folder / "sample.mem", plugin, folder)
            self.assertEqual(result["rows"], [{"PID": 42}])
            for file in folder.iterdir():
                self.assertNotIn("ram-bytes", file.read_text(encoding="utf-8"))
                self.assertNotIn("ram-instructions", file.read_text(encoding="utf-8"))

    def test_filescan_can_use_paths_without_persisting_them(self):
        plugin = "windows.filescan.FileScan"
        completed = poc.subprocess.CompletedProcess([], 0, '[{"Name":"private-file-name.pdf.ryk"}]', "")
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            with patch.object(poc.subprocess, "run", return_value=completed):
                result = poc.run_volatility(folder / "fixture-engine.exe", folder / "sample.mem", plugin, folder, persist=False)
            self.assertEqual(result["rows"], [{"Name": "private-file-name.pdf.ryk"}])
            self.assertEqual(list(folder.iterdir()), [])

    def test_external_vol_rs_uses_local_symbols_and_offline_mode(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            symbols = folder / ".local" / "share" / "vol-rs" / "symbols"
            symbols.mkdir(parents=True)
            engine = folder / "another-build" / "vol-rs.exe"
            with (patch.object(poc.Path, "home", return_value=folder),
                  patch.object(poc.sys, "platform", "win32"),
                  patch.dict(poc.os.environ, {"LOCALAPPDATA": str(folder)}),
                  patch.object(poc.subprocess, "run", return_value=poc.subprocess.CompletedProcess([], 0, "[]", "")) as run):
                result = poc.run_volatility(engine, folder / "sample.mem", "windows.info.Info", folder / "raw")
            self.assertEqual(result["status"], "success")
            command = run.call_args.args[0]
            self.assertIn("--offline", command)
            self.assertEqual(command[command.index("--symbol-dirs") + 1], str(symbols))
            self.assertEqual(command[command.index("--cache-path") + 1], str(folder / "vol-rs"))


if __name__ == "__main__":
    unittest.main()
