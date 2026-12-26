"""Synthetic closure tests for file-system chips whose addresses come from a RAM table."""
from pathlib import Path
import struct
import tempfile
from types import SimpleNamespace
import unittest

from msm5xxx_emulator.detection.devices.storage.banked_nor import prepare
from msm5xxx_emulator.detection.devices.storage.device_bank_nor import find_device_bank_nor

TABLE = 0x01001000  # two chip addresses
SIZE, INSIDE, OUTSIDE = 0x200000, 0x100000, 0x01800000
ERASE, PROGRAM = (0xAA, 0x55, 0x80, 0xAA, 0x55, 0x30), (0xAA, 0x55, 0x20, 0xA0)


def half(*values):
    return struct.pack(f"<{len(values)}H", *values)


def callback(commands, entry):
    """ldr r2, =entry; then every command as movs r0 / strh r0, [r2]."""
    code = half(0xB500, 0x4A00) + b"".join(half(0x2000 | value, 0x8010) for value in commands) + half(0xBD00)
    code += bytes(-len(code) % 4)
    code = bytearray(code + struct.pack("<I", entry))
    code[2] = (len(code) - 4 - 4) // 4
    return bytes(code)


def setup(stores):
    """The device layer: str =value, [=entry] for every device."""
    code = half(0xB500)
    pool = 2 + 6 * len(stores) + 2
    pool += -pool % 4
    literals = [word for entry, value in stores for word in (entry, value)]
    for index in range(len(stores)):
        for register, slot in ((0, 2 * index), (1, 2 * index + 1)):
            code += half(0x4800 | register << 8 | (pool + 4 * slot - ((len(code) + 4) & ~3)) // 4)
        code += half(0x6001)
    code += half(0xBD00)
    return code + bytes(pool - len(code)) + struct.pack(f"<{len(literals)}I", *literals)


def firmware(*, stores=((TABLE, INSIDE), (TABLE + 4, OUTSIDE)), erase=ERASE, inside=(0x80000, 0x80000), outside=0x100000,
             size=SIZE, identities=(0x227E0001, 0x00580098)):
    image = bytearray(b"\xff" * size)
    def put(at, data):
        image[at:at + len(data)] = data
    put(0x800, setup(stores))
    for index, (identity, (offset, length)) in enumerate(zip(identities, (inside, (0, outside)))):
        base = 0x1000 + index * 0x400
        put(base, callback(PROGRAM, TABLE + 4 * index))
        put(base + 0x100, callback(erase, TABLE + 4 * index))
        pointers = [base | 1, base | 1, base | 1, base + 0x100 | 1, base | 1, base | 1, base | 1]
        put(0x3000 + index * 0x40, struct.pack("<12I", identity, 0, 1, offset // 2, length // 2, *pointers))
    return bytes(image)


CHIPS = ((INSIDE, 0x100000, 0x80000, 0x0001, 0x227E), (OUTSIDE, 0x100000, 0, 0x0098, 0x0058))


class DeviceBankNorTests(unittest.TestCase):
    def test_both_chips_come_from_descriptors_and_the_address_table(self):
        self.assertEqual(find_device_bank_nor(firmware()), CHIPS)

    def test_descriptor_geometry_is_independent_of_dump_extent(self):
        data = bytearray(firmware(size=0x4000))
        self.assertEqual(find_device_bank_nor(bytes(data)), CHIPS)
        # A second valid identity for the same window is ambiguous even
        # when one partition ends at the exact end of the input.
        data[0x3080:0x30b0] = data[0x3000:0x3030]
        struct.pack_into("<I", data, 0x3080, 0x12340001)
        self.assertIsNone(find_device_bank_nor(bytes(data).ljust(SIZE, b"\xff")))
        # A part that cannot be aligned at the stored base is not a candidate.
        struct.pack_into("<I", data, 0x3090, 0xc0000)
        self.assertEqual(find_device_bank_nor(bytes(data)), CHIPS)

    def test_linked_reset_copy_excludes_a_smaller_boot_array(self):
        from test_startup_word_copy import fixture
        base = 0x200000
        data = bytearray(firmware(stores=((TABLE, base), (TABLE + 4, OUTSIDE)), size=0x400000))
        data[0x3080:0x30b0] = data[0x3000:0x3030]
        struct.pack_into("<5I", data, 0x3080, 0x12340001, 0, 1, 0xc0000, 0x40000)
        self.assertIsNone(find_device_bank_nor(bytes(data)))
        copy = fixture([(0x5000, base + 0x90000, 0x03800000, 0x100)])
        data[0x2000:0x2100] = copy[0x1000:0x1100]
        data[0x5000:0x500c] = copy[0x5000:0x500c]
        expected = ((base, 0x200000, 0x180000, 1, 0x1234), CHIPS[1])
        self.assertEqual(find_device_bank_nor(bytes(data)), expected)
        self.assertEqual(find_device_bank_nor(bytes(data[:0x300000])), expected)

    def test_rejects_open_evidence(self):
        for image in (firmware(stores=((TABLE, INSIDE),)), firmware(erase=ERASE[:5] + (0x10,)),
                      firmware(outside=0x140000), firmware(inside=(0x80000, 0x40000)),
                      firmware(stores=((TABLE, INSIDE), (TABLE + 4, OUTSIDE), (TABLE + 4, 0x01400000))),
                      firmware()[:0x3040], firmware()[:0x3010], b""):
            self.assertIsNone(find_device_bank_nor(image))

    def test_prepare_backs_both_chips_and_keeps_ram_apart(self):
        image = firmware()
        def config(**changes):
            return SimpleNamespace(**{**dict(load_address=0, flash_size=len(image), ram_base=0x01000000, ram_size=0x800000,
                                             nand_image=None, secondary_flash_address=None, upper_flash_address=None,
                                             detection_notes=[]), **changes})
        with tempfile.TemporaryDirectory() as folder:
            machine, _, data = prepare(config(), image, image, Path(folder), False, 0)
            self.assertEqual(machine, ",banked-nor=100000:100000:80000:1:227e+1800000:100000:0:98:58")
            self.assertEqual(data, INSIDE + 0x80000)
            self.assertEqual(prepare(config(ram_size=0x01000000), image, image, Path(folder), False, 0), ("", (), None))


if __name__ == "__main__":
    unittest.main()
