import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from pmu_verify import counters, resolve_perf_binary, tool_identity


class PmuAdmissionTest(unittest.TestCase):
    rows = "1000,,cycles:u,100000,100.00\n2000,,instructions:u,100000,100.00\n100,,branches:u,100000,100.00\n1,,branch-misses:u,100000,100.00\n"

    def test_accepts_process_counter_group(self):
        self.assertEqual(counters(self.rows)["cycles"]["value"], 1000)

    def test_rejects_nonfinite_and_multiplexed_values(self):
        for invalid in (self.rows.replace("1000,,", "nan,,"), self.rows.replace("100.00", "98.99"),
                        self.rows.replace("100.00", "nan")):
            with self.assertRaises(ValueError):
                counters(invalid)

    def test_requires_complete_unique_group(self):
        for invalid in (self.rows.splitlines()[0], self.rows + self.rows):
            with self.assertRaises(ValueError):
                counters(invalid)

    # 校验 perf 通过环境变量或 PATH 解析并记录工具二进制身份。
    def test_resolves_perf_and_identity(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_perf = Path(tmp) / "perf"
            fake_perf.write_text("#!/bin/sh\necho 'perf version 6.8.0'\n")
            fake_perf.chmod(0o755)

            with mock.patch.dict(os.environ, {"PERF_BIN": str(fake_perf)}, clear=True):
                self.assertEqual(resolve_perf_binary(None), fake_perf.resolve())

            with mock.patch.dict(os.environ, {}, clear=True), mock.patch("shutil.which", return_value=str(fake_perf)):
                self.assertEqual(resolve_perf_binary(None), fake_perf.resolve())

            with mock.patch.dict(os.environ, {}, clear=True), mock.patch("shutil.which", return_value=None):
                with self.assertRaises(FileNotFoundError):
                    resolve_perf_binary(None)

            ident = tool_identity(fake_perf)
            self.assertEqual(ident["path"], str(fake_perf.resolve()))
            self.assertEqual(ident["sha256"], hashlib.sha256(fake_perf.read_bytes()).hexdigest())
            self.assertEqual(ident["version"], "perf version 6.8.0")


if __name__ == "__main__":
    unittest.main()
