"""Contributor regression tool: comparison logic, synthetic data only."""
import importlib.util
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("profile_diff", ROOT / "dev-tools/profile_diff.py")
profile_diff = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(profile_diff)


class ProfileDiffTests(unittest.TestCase):
    def test_machine_hides_ports_and_temporary_paths(self):
        argv = ["qemu", "-M", "msm5xxx-poc,mdocplus=1800000",
                "-device", "loader,file=/tmp/a1/primary.raw,addr=0x0",
                "-chardev", "socket,id=lcd,host=127.0.0.1,port=59889"]
        self.assertEqual(profile_diff._machine(argv), [
            "-M", "msm5xxx-poc,mdocplus=1800000", "-device", "loader,file=primary.raw,addr=0x0",
            "-chardev", "socket,id=lcd,host=127.0.0.1,port=*"])

    def test_changed_keys(self):
        base = {"config": {"lcd": 1, "notes": ["a"]}, "machine": ["-M", "x"]}
        self.assertEqual(profile_diff.changed_keys(base, {"config": {"lcd": 1, "notes": ["b"]},
                                                          "machine": ["-M", "x"]}), [])
        self.assertEqual(profile_diff.changed_keys(base, {"config": {"lcd": 2}, "machine": ["-M", "y"]}),
                         ["lcd", "qemu-machine"])
        self.assertEqual(profile_diff.changed_keys(base, {"error": "ValueError: x"}), ["error"])

    def test_results_never_go_into_the_repository(self):
        with self.assertRaises(SystemExit):
            profile_diff.main(["--base", ".", "--candidate", ".", "--out", str(ROOT / "x"), str(ROOT)])

    def test_firmware_files_dedupe_by_content(self):
        with tempfile.TemporaryDirectory() as folder:
            for name in ("a.bin", "b.BIN", "c.txt"):
                (Path(folder) / name).write_bytes(b"\x00" * 16)
            self.assertEqual([p.name for p in profile_diff.firmware_files([Path(folder)]).values()], ["a.bin"])


if __name__ == "__main__":
    unittest.main()
