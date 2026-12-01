"""QEMU staging pins external patches and hashes local sources at staging time."""
import hashlib
import re
import unittest
from pathlib import Path

NATIVE = Path(__file__).resolve().parents[1] / "native/qemu"


class BuildPinTests(unittest.TestCase):
    def test_staged_sources_match_pins(self) -> None:
        pins = dict(re.findall(r"^(\w+)='?([0-9a-f]{64})'?$",
                               (NATIVE / "qemu_build_inputs.env").read_text(), re.M))
        stage = (NATIVE / "stage_qemu_source.sh").read_text()
        paths = {name: (NATIVE / rel).resolve()
                 for name, rel in re.findall(r'^(\w+)="\$ROOT/([^"]+)"$', stage, re.M)}
        checks = re.findall(r'^check_sha256 "\$(\w+)" "\$(\w+)"$', stage, re.M)
        checked = [(pin, var) for pin, var in checks if var in paths]  # the archive is external
        self.assertGreater(len(checked), 10)
        for pin, var in checked:
            with self.subTest(pin=pin):
                if var.endswith("PATCH"):
                    actual = hashlib.sha256(paths[var].read_bytes()).hexdigest()
                    self.assertEqual(pins[pin], actual, f"refresh {pin} in qemu_build_inputs.env")
                else:
                    self.assertNotIn(pin, pins)
                    self.assertIn(f'{pin}=$(sha256 "${var}")', stage)
                    if var.startswith('RF_SYNTH_'):
                        self.assertIn(f'{pin}=${pin}', stage)

    def test_ios_patch_pin(self) -> None:
        pins = (NATIVE / "qemu_build_inputs.env").read_text()
        actual = hashlib.sha256((NATIVE / "qemu-10.2.1-ios-host.patch").read_bytes()).hexdigest()
        self.assertIn(f"MSM5XXX_IOS_PATCH_SHA256={actual}", pins)

    def test_ios_interpreter_buffer_skips_map_jit(self) -> None:
        # Without the JIT entitlement iOS rejects MAP_JIT; TCI never executes the buffer.
        patch = (NATIVE / "qemu-10.2.1-ios-host.patch").read_text()
        self.assertIn("+#if defined(CONFIG_DARWIN) && !defined(CONFIG_TCG_INTERPRETER)", patch)


if __name__ == "__main__":
    unittest.main()
