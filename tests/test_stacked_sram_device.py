"""Optional real-QEMU check of the stacked SRAM die (MSM5XXX_TEST_QEMU selects the binary)."""
from __future__ import annotations

import os
from pathlib import Path
import socket
import subprocess
import tempfile
import unittest

from msm5xxx_emulator.qemu.gdb_remote import Remote

FLASH = "intel-adjacent-nv=800000:600000:10000:b0:b6"


@unittest.skipUnless(os.environ.get("MSM5XXX_TEST_QEMU"), "native QEMU not selected")
class StackedSramDeviceTests(unittest.TestCase):
    def launch(self, root, sram, action=None):
        native = Path(os.environ["MSM5XXX_TEST_QEMU"]).resolve()
        backing = root / "flash.raw"
        backing.write_bytes(b"\xff" * 0x600000)
        machine = f"msm5xxx-poc,memory-profile=800000:1000000:1007ffc,{FLASH},stacked-sram={sram}"
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            listener.settimeout(15)
            process = subprocess.Popen(
                [str(native), "-machine", machine, "-cpu", "ti925t", "-m", "8M", "-display", "none",
                 "-serial", "none", "-monitor", "none", "-S",
                 "-drive", f"file={backing},if=pflash,format=raw,unit=0",
                 "-chardev", f"socket,id=gdb,host=127.0.0.1,port={listener.getsockname()[1]},server=off",
                 "-gdb", "chardev:gdb"],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            try:
                if action is None:
                    output, _ = process.communicate(timeout=30)
                    return process.returncode, output.decode(errors="replace")
                connection, _ = listener.accept()
                connection.settimeout(15)
                try:
                    remote = Remote(connection)
                    remote.command("qSupported:qXfer:features:read+")
                    action(remote)
                finally:
                    connection.close()
            finally:
                if process.poll() is None:
                    process.terminate()
                process.communicate(timeout=30)
        return None

    def test_sram_reads_back_and_sits_beside_the_flash(self):
        def check(remote):
            for address in (0xE00000, 0xFFFFFC):
                remote.write_memory(address, bytes.fromhex("78563412"))
                self.assertEqual(remote.command(f"m{address:x},4"), "78563412")
            # The flash die below still answers as flash (erased).
            self.assertEqual(remote.command("m810000,4"), "ffffffff")
        with tempfile.TemporaryDirectory(prefix="stacked-sram-") as directory:
            self.launch(Path(directory), "e00000:200000", check)

    def test_invalid_windows_are_refused(self):
        for sram, message in (("c00000:400000", "between the flash"), ("e00000:400000", "between the flash"),
                              ("e01000:1ff000", "64 KiB"), ("e00000:0", "64 KiB")):
            with self.subTest(sram=sram), tempfile.TemporaryDirectory(prefix="stacked-sram-") as directory:
                status, output = self.launch(Path(directory), sram)
                self.assertNotEqual(status, 0)
                self.assertIn(message, output)


if __name__ == "__main__":
    unittest.main()
