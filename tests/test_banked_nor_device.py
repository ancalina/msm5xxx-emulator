"""Optional real-QEMU check of the banked NOR and sub-LCD blocks (MSM5XXX_TEST_QEMU selects the binary)."""
from __future__ import annotations

import os
import re
from pathlib import Path
import socket
import subprocess
import tempfile
import unittest

from msm5xxx_emulator.qemu.gdb_remote import Remote

CHIPS = "0:1000000:7b0000:0:0+1000000:800000:0:0:0+2000000:800000:0:98:84"
SHARP_CHIPS = ("0:800000:200000:b0:b1:u+800000:800000:0:b0:b1:u"
               "+1000000:800000:0:b0:b1:b+2800000:800000:0:b0:b1:t")
SCRATCH = 0x1900000


def store(remote, address, value):
    """Let the CPU execute strh r1, [r0]: debugger writes would bypass the flash commands."""
    remote.write_memory(SCRATCH, (0xE1C010B0).to_bytes(4, "little"))
    for register, number in ((0, address), (1, value), (15, SCRATCH)):
        remote.command(f"P{register:x}={number.to_bytes(4, 'little').hex()}")
    remote.command("s")


@unittest.skipUnless(os.environ.get("MSM5XXX_TEST_QEMU"), "native QEMU not selected")
class BankedNorDeviceTests(unittest.TestCase):
    def launch(self, options, action=None, ram="1800000:1fffffc"):
        native = Path(os.environ["MSM5XXX_TEST_QEMU"]).resolve()
        with tempfile.TemporaryDirectory(prefix="banked-nor-") as directory, socket.socket() as listener:
            drives = []
            sizes = [int(size, 16) for size in re.findall(r"[0-9a-f]+:([0-9a-f]+):[0-9a-f]+:", options)]
            if "banked-nor=" in options:
                for unit, size in enumerate(sizes[:4]):
                    backing = Path(directory) / f"{unit}.raw"
                    backing.write_bytes(b"\xff" * size)
                    drives += ["-drive", f"file={backing},if=pflash,format=raw,unit={unit}"]
            code = Path(directory) / "code.raw"
            code.write_bytes(b"\xfe\xff\xff\xea" * 0x1000)
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            listener.settimeout(15)
            process = subprocess.Popen(
                [str(native), "-machine", f"msm5xxx-poc,memory-profile=800000:{ram},{options}",
                 "-cpu", "ti925t", "-m", "8M", "-display", "none", "-serial", "none", "-monitor", "none", "-S",
                 "-device", f"loader,file={code},addr=0,force-raw=on", *drives,
                 "-chardev", f"socket,id=gdb,host=127.0.0.1,port={listener.getsockname()[1]},server=off",
                 "-gdb", "chardev:gdb"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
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
                    for unit in range(len(drives) // 2):
                        self.assertEqual((Path(directory) / f"{unit}.raw").stat().st_size, sizes[unit])
                finally:
                    connection.close()
            finally:
                if process.poll() is None:
                    process.terminate()
                process.communicate(timeout=30)
        return None

    def test_unlock_cycles_in_the_code_area_program_the_data_area(self):
        def check(remote):
            # Bank 0x200000 holds both code and the first data sector.
            for address, bank, word in ((0x7C0000, 0x200000, 0x5555), (0xCD0000, 0x800000, 0x1234),
                                        (0x1010000, 0x1000000, 0x4321), (0x2600000, 0x2600000, 0x0F0F)):
                self.assertEqual(remote.command(f"m{address:x},2"), "ffff")
                store(remote, bank + 0xAAA, 0xAA)
                store(remote, bank + 0x554, 0x55)
                store(remote, bank + 0xAAA, 0xA0)
                store(remote, address, word)
                self.assertEqual(remote.command("m0,4"), "feffffea")
                store(remote, address, 0xF0)
                self.assertEqual(remote.command(f"m{address:x},2"), word.to_bytes(2, "little").hex())
            # Code never changes, even when a program command targets it.
            store(remote, 0xAAA, 0xAA)
            store(remote, 0x554, 0x55)
            store(remote, 0xAAA, 0xA0)
            store(remote, 0x100, 0)
            store(remote, 0x7C0000, 0xF0)
            self.assertEqual(remote.command("m100,4"), "feffffea")
        self.launch(f"banked-nor={CHIPS}", check)

    def test_four_sharp_chips_erase_and_program_their_parameter_blocks(self):
        def check(remote):
            self.assertEqual(remote.command("m0,4"), "feffffea")
            # The erased block is 8 KiB at the bottom, 8 KiB at the top and 64 KiB elsewhere.
            for block, beyond in ((0x900000, 0x90FFFE), (0x1002000, 0x1000000), (0x1010000, 0x101FFFE),
                                  (0x2FFE000, 0x2FFC000)):
                for address in (block, beyond):
                    for command, value in ((0x60, 0xD0), (0x40, 0x1234)):
                        store(remote, address, command)
                        store(remote, address, value)
                    store(remote, address, 0xFF)
                    self.assertEqual(remote.command(f"m{address:x},2"), "3412")
                for value in (0x20, 0xD0, 0x70, 0xFF):
                    store(remote, block, value)
                self.assertEqual(remote.command(f"m{block:x},2"), "ffff")
                same = block & 0xFFFF == 0
                self.assertEqual(remote.command(f"m{beyond:x},2"), "ffff" if same else "3412")
            store(remote, 0x2800000, 0x90)
            self.assertEqual(remote.command("m2800000,2") + remote.command("m2800002,2"), "b000b100")
        self.launch(f"banked-nor={SHARP_CHIPS}", check)

    def test_boot_sectors_erase_alone(self):
        def check(remote):
            for address in (0xFE0000, 0xFF0000, 0xFF2000):
                for target, value in ((0xAAA, 0xAA), (0x554, 0x55), (0xAAA, 0xA0), (address, 0x1234)):
                    store(remote, target, value)
            for address, value in ((0xAAA, 0xAA), (0x554, 0x55), (0xAAA, 0x80), (0xAAA, 0xAA), (0x554, 0x55), (0xFF0000, 0x30)):
                store(remote, address, value)
            for _ in range(20000):
                if remote.command("mff0000,2") == "ffff":
                    break
                remote.command("s")
            self.assertEqual([remote.command(f"m{address:x},2") for address in (0xFE0000, 0xFF0000, 0xFF2000)],
                             ["3412", "ffff", "3412"])
        self.launch("banked-nor=0:1000000:c00000:98:74:8", check)

    def test_filesystem_chip_answers_with_its_identity(self):
        def check(remote):
            for address, value in ((0x2000AAA, 0xAA), (0x2000554, 0x55), (0x2000AAA, 0x90)):
                store(remote, address, value)
            self.assertEqual(remote.command("m2000000,2"), "9800")
            self.assertEqual(remote.command("m2000002,2"), "8400")
        self.launch(f"banked-nor={CHIPS}", check)

    def test_suspended_erase_reports_ready_on_dq7(self):
        def check(remote):
            for address, value in ((0x2000AAA, 0xAA), (0x2000554, 0x55), (0x2000AAA, 0x80),
                                   (0x2000AAA, 0xAA), (0x2000554, 0x55), (0x2600000, 0x30)):
                store(remote, address, value)
            self.assertFalse(int(remote.command("m2600000,1"), 16) & 0x80)
            store(remote, 0x2600000, 0xB0)
            self.assertTrue(int(remote.command("m2600000,1"), 16) & 0x80)
        self.launch(f"banked-nor={CHIPS}", check)

    def test_sub_lcd_port_accepts_bytes(self):
        def check(remote):
            remote.write_memory(0x2A00080, b"\x5a")
            self.assertEqual(remote.command("m2a00080,1"), "5a")
        self.launch(f"banked-nor={CHIPS},sub-lcd=2a00000", check)

    def test_serial_panel_pins_still_reach_the_ports(self):
        def check(remote):
            for address, value in ((0x3000728, 0x021F), (0x3000720, 0x0402), (0x3000728, 0x001F), (0x3000720, 0x0400)):
                store(remote, address, value)
                self.assertEqual(remote.command(f"m{address:x},2"), value.to_bytes(2, "little").hex())
        self.launch("gpio-serial-raster=200:2:400", check)

    def test_two_lcd_ports_keep_separate_halfwords(self):
        def check(remote):
            store(remote, 0x2B00014, 0x1234)
            store(remote, 0x2D00014, 0x5678)
            self.assertEqual(remote.command("m2b00014,2"), "3412")
            self.assertEqual(remote.command("m2d00014,2"), "7856")
        self.launch(f"banked-nor={CHIPS},sub-lcd=2b00000+2d00000", check)

    def test_invalid_options_are_refused(self):
        cases = (("banked-nor=0:1000000:7b0000:0", "BASE:SIZE:DATA"), ("banked-nor=0:900000:0:0:0", "BASE:SIZE:DATA"),
                 ("banked-nor=0:1000000:7b0100:0:0", "BASE:SIZE:DATA"),
                 ("banked-nor=0:1000000:7b0000:0:0:x", "BASE:SIZE:DATA"),
                 *((f"banked-nor=0:1000000:7b0000:0:0:{boot}", "BASE:SIZE:DATA") for boot in (0, 1, 3, 20)),
                 ("banked-nor=" + "+".join(["0:10000:0:0:0"] * 5), "one to four"),
                 ("gpio-serial-raster=200:2", "three pin masks"), ("gpio-serial-raster=200:3:400", "three pin masks"),
                 ("gpio-serial-raster=200:2:2", "share a pin"),
                 ("banked-nor=1000000:800000:0:0:0+0:1000000:0:0:0", "ascending"),
                 ("sub-lcd=2a00010", "4 KiB aligned"), ("sub-lcd=1000000", "4 KiB aligned"),
                 ("sub-lcd=2b00000+2b00000", "overlaps"), ("sub-lcd=2b00000+2c00000+2d00000", "one or two ports"))
        for options, message in cases:
            with self.subTest(options=options):
                status, output = self.launch(options)
                self.assertNotEqual(status, 0)
                self.assertIn(message, output)
        status, output = self.launch(f"banked-nor={CHIPS}", ram="1000000:17ffffc")
        self.assertNotEqual(status, 0)
        self.assertIn("overlaps board RAM", output)


if __name__ == "__main__":
    unittest.main()
