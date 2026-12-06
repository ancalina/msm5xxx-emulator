"""DiskOnChip Millennium Plus register and persistence contract, synthetic data."""
import subprocess
import tempfile
import unittest
from pathlib import Path


class TestMDocPlus(unittest.TestCase):
    def test_register_window_and_staged_persistence(self):
        root = Path(__file__).resolve().parents[1]
        core = root / "native/qemu/msm5xxx-mdocplus.c"
        fixture = root / "tests/fixtures/mdocplus-core.c"
        with tempfile.TemporaryDirectory(prefix="msm5xxx-mdocplus-test-") as tmp:
            binary = Path(tmp) / "mdocplus-core"
            subprocess.run([
                "cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-pedantic",
                "-fsanitize=undefined", "-fno-sanitize-recover=undefined", "-O1",
                "-I", str(core.parent), str(core), str(fixture), "-o", str(binary),
            ], check=True, capture_output=True, text=True, timeout=60)
            result = subprocess.run([str(binary)], check=True, capture_output=True,
                                    text=True, timeout=60)
            self.assertIn("PASS:", result.stdout)
            self.assertEqual(result.stderr, "")
