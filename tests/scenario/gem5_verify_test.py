import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import gem5_verify
from gem5_verify import ALIASES, metrics, parse_stats, resolve_gem5_binary, resolve_gem5_config, roi_stats, tool_identity


class Gem5AdmissionTest(unittest.TestCase):
    def sample(self, cycles=1000):
        return dict(cycles=cycles, idle=0, instructions=3 * cycles, ops=4 * cycles,
                    renamed=4.2 * cycles, rename_idle=0.1 * cycles, squash=0.01 * cycles,
                    branch_misses=0, memory_violations=0)

    def test_named_rename_slot_accounting(self):
        report = metrics([self.sample(1000), self.sample(2000), self.sample(3000)], 8)
        self.assertAlmostEqual(report["retiring_pct"], 50)
        self.assertAlmostEqual(report["bad_speculation_pct"], 3.5)
        self.assertAlmostEqual(report["frontend_bound_pct"], 10)
        self.assertAlmostEqual(report["backend_bound_pct"], 36.5)

    def test_rejects_phase_drift_and_ordering_failures(self):
        with self.assertRaises(ValueError):
            metrics([self.sample(1000), self.sample(2000), self.sample(4000)], 8)
        samples = [self.sample(1000), self.sample(2000), self.sample(3000)]
        samples[2]["memory_violations"] = 1
        with self.assertRaises(ValueError):
            metrics(samples, 8)

    def test_requires_complete_finite_epoch(self):
        rows = [f"system.cpu.{ALIASES[name][0]} {value}" for name, value in self.sample().items()]
        text = "Begin Simulation Statistics\n" + "\n".join(rows) + "\nEnd Simulation Statistics\n"
        self.assertEqual(parse_stats(text)["cycles"], 1000)
        self.assertEqual(roi_stats(text + text)["cycles"], 1000)
        for invalid_roi in (text, text + text + text):
            with self.assertRaises(ValueError):
                roi_stats(invalid_roi)
        for invalid in (text + text, text.replace("numCycles 1000", "numCycles nan"), text.replace(rows[3], "")):
            with self.assertRaises(ValueError):
                parse_stats(invalid)

    # 校验 gem5/config 解析不硬编码宿主路径并记录工具二进制身份。
    def test_resolves_tools_without_host_paths(self):
        source = Path(gem5_verify.__file__).read_text()
        self.assertNotIn("/root/uarch", source)
        self.assertNotIn("/opt/gem5", source)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_gem5 = root / "gem5.opt"
            fake_gem5.write_bytes(b"fake-gem5-binary")
            fake_gem5.chmod(0o755)
            fake_cfg = root / "uarch_repo" / "scripts" / "gem5" / "o3_sim.py"
            fake_cfg.parent.mkdir(parents=True)
            fake_cfg.write_text("# config\n")

            with mock.patch.dict(os.environ, {"GEM5_BIN": str(fake_gem5), "UARCH_ROOT": str(root / "uarch_repo")}, clear=True):
                self.assertEqual(resolve_gem5_binary(None, root), fake_gem5.resolve())
                self.assertEqual(resolve_gem5_config(None, root), fake_cfg.resolve())

            with mock.patch.dict(os.environ, {}, clear=True), mock.patch("shutil.which", return_value=str(fake_gem5)):
                self.assertEqual(resolve_gem5_binary(None, root), fake_gem5.resolve())

            with mock.patch.dict(os.environ, {}, clear=True), mock.patch("shutil.which", return_value=None):
                with self.assertRaises(FileNotFoundError):
                    resolve_gem5_binary(None, root)
                with self.assertRaises(FileNotFoundError):
                    resolve_gem5_config(None, root)

            ident = tool_identity(fake_gem5)
            self.assertEqual(ident["path"], str(fake_gem5.resolve()))
            self.assertEqual(ident["sha256"], hashlib.sha256(b"fake-gem5-binary").hexdigest())


if __name__ == "__main__":
    unittest.main()
