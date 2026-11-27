"""Check OS selection without opening dumps or invoking forensic tools."""

import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "final"))
import poc_memory_rules as poc


class PlatformDetectionTests(unittest.TestCase):
    def detect(self, name, requested="auto"):
        return poc.detect_platform(Path("vol.exe"), Path(name), Path("raw"), requested)

    @patch.object(poc, "run_volatility")
    def test_windows_ignores_linux_filename(self, run):
        run.return_value = {
            "status": "success", "rows": [{"Variable": "Kernel Base", "Value": "0x1234"}],
        }
        platform, probe, method = self.detect("linux-sample/arbitrary.raw")
        self.assertEqual(platform, "windows")
        self.assertIs(probe, run.return_value)
        self.assertEqual(method, "windows.info.Info")
        run.assert_called_once()

    @patch.object(poc, "run_volatility")
    def test_linux_ignores_windows_filename(self, run):
        run.side_effect = [
            {"status": "error", "error": "No Windows symbols", "rows": []},
            {"status": "success", "rows": [{"Banner": "Linux version 6.8.0 example"}]},
        ]
        platform, _, method = self.detect("windows.dmp")
        self.assertEqual((platform, method), ("linux", "banners.Banners"))

    @patch.object(poc, "run_volatility")
    def test_empty_outputs_do_not_default_to_windows(self, run):
        run.return_value = {"status": "success", "rows": []}
        with self.assertRaisesRegex(ValueError, "Unable to identify"):
            self.detect("unknown.capture")

    @patch.object(poc, "run_volatility")
    def test_override_skips_probes(self, run):
        self.assertEqual(self.detect("unknown.capture", "linux"), ("linux", None, "command_line_override"))
        run.assert_not_called()


class VerdictTests(unittest.TestCase):
    def classify(self, matches=(), *, platform="windows", failed=(), pids=()):
        yara = {"status": "error" if "yara" in failed else "success", "matches": matches}
        plugins = {
            name: {"status": "error" if name in failed else "success"}
            for name in ("info", "pslist", "psscan", "network", "malfind")
        }
        metrics = {"pslist_processes": 10, "correlated_psscan_only_malfind_pids": pids}
        return poc.classify_evidence(yara, plugins, metrics, platform)

    def test_only_compatible_memory_rule_counts(self):
        matches = [
            {"rule": "mac", "meta": {"severity": "critical", "os": "darwin", "scan_context": "file,memory"}},
            {"rule": "file", "meta": {"severity": "critical", "os": "win", "scan_context": "file"}},
            {"rule": "reference", "meta": {"severity": "high", "scan_context": "memory", "purpose": "reference_only"}},
            {"rule": "win", "meta": {"severity": "high", "os": "win", "scan_context": "file,memory"}},
        ]
        self.assertEqual(self.classify(matches[:-1])[0], "Safe")
        verdict, reason, _, rated, _ = self.classify(matches)
        self.assertEqual((verdict, rated), ("Malicious", 1))
        self.assertTrue(reason.endswith(": win"))

    def test_incomplete_yara_and_correlation_have_no_zero_counts(self):
        verdict, _, complete, rated, correlated = self.classify(failed=("yara", "psscan"), pids=(123,))
        self.assertEqual((verdict, complete, rated, correlated), ("Review", False, None, None))

    def test_known_correlation_can_classify_while_network_failed(self):
        self.assertEqual(self.classify(failed=("network",), pids=(123,))[0], "Malicious")


class BaselineCompareTests(unittest.TestCase):
    """Rules must transfer across machines; absolute counts must not gate a verdict."""

    PROFILE = {
        "samples": 6,
        "source": "unit",
        "rules": {
            "rated_yara_must_be_zero": {"why": "signature hit"},
            "correlated_psscan_only_malfind_must_be_zero": {"why": "hidden injected process"},
            "malfind_regions_upper_bound": {"value": 8, "why": "clean differs, infected is 16"},
        },
        "tolerance_interval": {"metric": "pslist", "lo": 96.0, "hi": 130.0,
                               "used_for_decision": False},
    }

    def clean(self, **kw):
        v = {"pslist": 113, "rated_yara": 0, "correlated": 0, "malfind_regions": 2}
        v.update(kw)
        return poc.compare_baseline(v, self.PROFILE)

    def test_clean_machine_passes(self):
        self.assertEqual(self.clean()["status"], "pass")

    def test_another_clean_machine_with_different_malfind_still_passes(self):
        # observed on a second clean machine: 6 regions, not 2
        self.assertEqual(self.clean(malfind_regions=6)["status"], "pass")

    def test_rated_rule_fails(self):
        out = self.clean(rated_yara=7)
        self.assertEqual(out["status"], "fail")
        self.assertIn("rated_yara_must_be_zero", out["violations"])

    def test_correlated_process_fails(self):
        self.assertIn("correlated_psscan_only_malfind_must_be_zero",
                      self.clean(correlated=1)["violations"])

    def test_above_malfind_bound_fails(self):
        self.assertEqual(self.clean(malfind_regions=16)["status"], "fail")

    def test_process_count_does_not_gate(self):
        # a CI runner has far more processes; that must not fail the baseline
        out = self.clean(pslist=400)
        self.assertEqual(out["status"], "pass")
        self.assertFalse(out["reference_only"]["used_for_decision"])

    def test_missing_baseline_is_reported(self):
        self.assertEqual(poc.compare_baseline({"pslist": 1}, None)["status"], "no_baseline")

    def test_missing_check_cannot_pass(self):
        result = self.clean(rated_yara=None)
        self.assertEqual(result["status"], "inconclusive")
        self.assertIsNone(result["checks"][0]["pass"])
        self.assertEqual(self.clean(rated_yara=None, correlated=1)["status"], "fail")

    def test_incomplete_analysis_cannot_pass(self):
        self.assertEqual(poc.compare_baseline(
            {"rated_yara": 0, "correlated": 0, "malfind_regions": 2},
            self.PROFILE, complete=False
        )["status"], "inconclusive")

    def test_profile_scope(self):
        profile = {**self.PROFILE, "platform": "windows", "yara_rules_sha256": "expected"}
        self.assertEqual(poc.compare_baseline({}, profile, platform="linux")["status"], "not_applicable")
        self.assertEqual(poc.compare_baseline(
            {}, profile, platform="windows", rule_sources=[{"sha256": "other"}]
        )["status"], "not_applicable")


if __name__ == "__main__":
    unittest.main()
