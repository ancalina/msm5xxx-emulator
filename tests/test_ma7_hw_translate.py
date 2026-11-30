"""Library-free MA5-to-MA7 framing, voice and scheduling contract tests."""
from pathlib import Path
import subprocess
import tempfile
import unittest


class MA7HardwareTranslationTests(unittest.TestCase):
    def test_translator_contract(self):
        root = Path(__file__).resolve().parents[1]
        native = root / "native" / "qemu"
        with tempfile.TemporaryDirectory(prefix="ma7-translate-test-") as directory:
            binary = Path(directory) / "test"
            subprocess.run([
                "cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                "-fsanitize=undefined", "-fno-sanitize-recover=all",
                "-I", str(native), str(root / "tests/native/ma7_translate_test.c"),
                str(native / "msm5xxx-ma7-hw-translate.c"), "-o", str(binary),
            ], check=True, timeout=60)
            result = subprocess.run([str(binary)], capture_output=True, text=True,
                                    check=True, timeout=30)
            self.assertIn("15 translator test groups passed", result.stdout)


if __name__ == "__main__":
    unittest.main()
