"""Check OS selection without opening dumps or invoking forensic tools."""

import unittest
from pathlib import Path
from unittest.mock import patch

from final import poc_memory_rules as poc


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


if __name__ == "__main__":
    unittest.main()
