"""DLL-free golden byte sequences for the production legacy audio adapters."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


class MAHardwareTranslationTests(unittest.TestCase):
    def check(self, fixture, sources):
        tests = Path(__file__).resolve().parent
        native = tests.parent / "native" / "qemu"
        with tempfile.TemporaryDirectory(prefix="ma-translate-test-") as directory:
            binary = Path(directory) / "test"
            subprocess.run([
                "cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                "-fsanitize=undefined", "-fno-sanitize-recover=all",
                "-I", str(native), str(tests / "native" / fixture),
                str(native / "msm5xxx-ma-hw-translate.c"),
                *[str(native / name) for name in sources],
                "-lm", "-o", str(binary),
            ], check=True, timeout=60)
            subprocess.run([str(binary)], check=True, timeout=30)

    def test_common_target_framing_and_bounds(self):
        self.check("ma5_translate_test.c", [])

    def test_ma2_voice_note_direct_and_adpcm(self):
        self.check("ma2_translate_test.c", ["msm5xxx-ma2-audio.c", "msm5xxx-ma2-hw-translate.c"])

    def test_ma3_voice_note_banks_and_adpcm(self):
        self.check("ma3_translate_test.c", ["msm5xxx-ma3-audio.c", "msm5xxx-ma3-hw-translate.c",
                                           "msm5xxx-ma5-audio.c"])

    def test_actual_qemu_audio_hooks(self):
        script = Path(__file__).resolve().parent / "native" / "qemu_translation_hooks_test.py"
        subprocess.run([sys.executable, str(script)], check=True, timeout=60)


if __name__ == "__main__":
    unittest.main()
