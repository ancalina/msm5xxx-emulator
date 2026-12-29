"""Synthetic closure tests for the banked AMD x16 NOR map."""
from pathlib import Path
import struct
import tempfile
from types import SimpleNamespace
import unittest

from msm5xxx_emulator.detection.registry import device_domain
from msm5xxx_emulator.detection.devices.storage import banked_nor, selection
from msm5xxx_emulator.detection.devices.storage.banked_nor import find_banked_nor, prepare
from msm5xxx_emulator.detection.devices.storage.upper_nor import _UPPER_X16_ERASE_COMMAND
from test_device_bank_nor import ERASE, PROGRAM, TABLE, callback, setup

capture_layout = device_domain('memory.capture').capture_layout
MAPPER, ERASER, DESCRIPTOR = 0x1000, 0x2000, 0x3000
BANKS = ((1, 25), (9, 21), (1, 24), (7, 21), (1, 23), (1, 21))


def half(*values):
    return struct.pack(f"<{len(values)}H", *values)


def call():
    return half(0xF000, 0xF800)


def firmware(*, literal=True, store=(0x13, 21, 1, 21), banks=BANKS, ident=0x00840098):
    """Lay out the mapper, bank eraser and filesystem descriptor as compiled code."""
    image = bytearray(b"\xff" * 0x10000)
    code = bytes.fromhex("80b50b4f02203968") + call()
    if literal:
        # 0x7b0000 + 0x1050000, the size comes from a literal pool.
        pool = MAPPER + 0x40
        code += half(0x207B, 0x0400)
        code += half(0x4900 | (pool - ((MAPPER + len(code) + 4) & ~3)) // 4, 0x687A)
        image[pool:pool + 4] = struct.pack("<I", 0x1050000)
    else:
        # 0x880000 + 0xf80000, all immediates.
        code += half(0x211F, 0x04C9, 0x2011, 0x04C0, 0x687A)
    base, shift, size, size_shift = store
    code += call() + half(0x2100 | size, size_shift << 6 | 9, 0x2000 | base, shift << 6, 0x687A) + call()
    code += bytes.fromhex("80bc08bc01201847")
    image[MAPPER:MAPPER + len(code)] = code
    arms = b"".join(half(0x2300 | value, shift << 6 | 0x1B, 0x429F, 0xD301, 0x1C1C, 0xE000)
                    for value, shift in banks)
    image[ERASER:ERASER + len(arms) + len(_UPPER_X16_ERASE_COMMAND)] = arms + _UPPER_X16_ERASE_COMMAND
    image[DESCRIPTOR:DESCRIPTOR + 20] = struct.pack("<5I", ident, 0, 1, 0x1000000, 0x178000)
    return bytes(image)


def split_firmware(*, ident=0x00840098, words=0x700000, check=0x1002, erase=True):
    """Lay out the filesystem range check, the NV eraser and the NV descriptor."""
    image = bytearray(b"\xff" * 0x4000)
    image[check:check + len(banked_nor._RANGE_CHECK)] = banked_nor._RANGE_CHECK
    image[ERASER:ERASER + len(banked_nor._NV_RANGE)] = banked_nor._NV_RANGE
    if erase:
        image[ERASER + 0x26:ERASER + 0x26 + len(banked_nor._NV_ERASE)] = banked_nor._NV_ERASE
    image[DESCRIPTOR:DESCRIPTOR + 20] = struct.pack("<5I", ident, 0, 1, words, 0x200000)
    return bytes(image)


def gap_firmware(*, chip=0x800000, offset=0x600000, sectors=(0x10000,) * 31 + (0x2000,) * 8, store=8, erase=ERASE,
                 ident=0x00740098, second=False):
    """Lay out the three-range mapper and the partition driver that fills the gap at 0xE00000."""
    image = bytearray(b"\xff" * 0x4000)
    code = b"".join((half(0x210C, 0x6820, 0x0509, 0x1840, 0x2101, 0x0549), call(),    # 0xC00000 + 0x200000
                     half(0x2101, 0x6820, 0x0609, 0x1840, 0x2101, 0x05C9), call(),    # 0x1000000 + 0x800000
                     half(0x2001, 0x0640, 0x2100 | store, 0x0509), call(),            # 0x2000000 + 0x800000
                     bytes.fromhex("90bc08bc01201847")))
    image[MAPPER:MAPPER + len(code)] = code
    for at, data in ((0x800, setup(((TABLE, chip),))), (0x1800, callback(erase, TABLE)), (0x1900, callback(PROGRAM, TABLE))):
        image[at:at + len(data)] = data
    for at in (DESCRIPTOR, DESCRIPTOR + 0x200)[:1 + second]:
        array = struct.pack(f"<{len(sectors) + 3}I", len(sectors), *sectors, 0, 0)
        image[at - len(array):at] = array
        image[at:at + 40] = struct.pack("<10I", ident, 0, 1, offset // 2, 0x100000, *[0x1901] * 3, 0x1801, 0x1901)
    return bytes(image)


def config(**changes):
    return SimpleNamespace(**{**dict(load_address=0, flash_size=0x800000, ram_base=0x1800000, ram_size=0x800000, nand_image=None,
                                     secondary_flash_address=None, upper_flash_address=None, detection_notes=[]),
                              **changes})


class BankedNorTests(unittest.TestCase):
    def test_both_compiler_forms_give_the_chip_map(self):
        for literal, store, data in ((True, (0x13, 21, 1, 21), 0x7B0000), (False, (1, 25, 3, 21), 0x880000)):
            with self.subTest(literal=literal):
                chips = find_banked_nor(firmware(literal=literal, store=store))
                self.assertEqual([tuple(chip.values()) for chip in chips],
                                 [(0, 0x1000000, data, 0, 0), (0x1000000, 0x800000, 0, 0, 0),
                                  (0x2000000, 0x800000, 0, 0x98, 0x84)])

    def test_conflicting_or_truncated_evidence_is_rejected(self):
        image = firmware()
        self.assertIsNone(find_banked_nor(b""))
        for end in (MAPPER + 0x10, ERASER + 0x20, DESCRIPTOR + 8):
            self.assertIsNone(find_banked_nor(image[:end]), hex(end))
        self.assertIsNone(find_banked_nor(firmware(banks=BANKS[1:])))
        self.assertIsNone(find_banked_nor(firmware(banks=((5, 23), *BANKS[1:]))))
        self.assertIsNone(find_banked_nor(firmware(store=(5, 23, 1, 23))))
        self.assertIsNone(find_banked_nor(firmware(ident=0xFFFF0098)))
        self.assertIsNone(find_banked_nor(image + image))

    def test_split_drivers_identify_the_first_chip(self):
        chips = find_banked_nor(split_firmware())
        self.assertEqual([tuple(chip.values()) for chip in chips],
                         [(0, 0x1000000, 0xE00000, 0x98, 0x84), (0x1000000, 0x800000, 0, 0, 0),
                          (0x2000000, 0x800000, 0, 0, 0)])
        image = split_firmware()
        for rejected in (image[:ERASER + 0x30], image[:DESCRIPTOR + 8], image + image, split_firmware(erase=False),
                         split_firmware(check=0x1000), split_firmware(ident=0xFFFF0098),
                         split_firmware(words=0x600000)):
            self.assertIsNone(find_banked_nor(rejected))

    def test_partition_closes_the_gap_between_registered_ranges(self):
        for second in (False, True):  # a second listed part does not replace the first
            chips = find_banked_nor(gap_firmware(second=second))
            self.assertEqual([tuple(chip.values()) for chip in chips],
                             [(0, 0x1000000, 0xC00000, 0x98, 0x74, 8), (0x1000000, 0x800000, 0, 0, 0),
                              (0x2000000, 0x800000, 0, 0, 0)])
        self.assertNotIn("boot", find_banked_nor(gap_firmware(sectors=(0x10000,) * 32))[0])

    def test_partition_gap_rejects_open_evidence(self):
        image = gap_firmware()
        middle = (0x10000,) * 3 + (0x2000,) * 8 + (0x10000,) * 28
        for rejected in (image[:MAPPER + 0x20], image[:DESCRIPTOR + 0x20], image[:0x800] + bytes(0x100) + image[0x900:],
                         gap_firmware(chip=0x900000), gap_firmware(offset=0x500000), gap_firmware(store=4),
                         gap_firmware(erase=PROGRAM), gap_firmware(ident=0x98), gap_firmware(sectors=middle),
                         gap_firmware(sectors=(0x10000,) * 31), gap_firmware(sectors=(0x10000,) * 31 + (0x3000,) * 5 + (0x1000,)),
                         image + image[MAPPER:MAPPER + 0x100]):
            self.assertIsNone(find_banked_nor(rejected))

    def test_split_boot_sector_reaches_the_machine_option(self):
        image = gap_firmware()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.assertEqual(prepare(config(), image, image, root, root, 0)[0],
                             ",banked-nor=0:1000000:c00000:98:74:8+1000000:800000:0:0:0+2000000:800000:0:0:0")

    def test_primary_profile_yields_only_to_the_same_chip(self):
        for profile, kept in (((0xE00000, 0x400000, (), 0x98, 0x84), False), ((0xC00000, 0x400000, (), 0x98, 0x84), True),
                              ((0xE00000, 0x400000, (), 0x01, 0x84), True)):
            with self.subTest(profile):
                self.assertEqual(selection.yield_to_banked_nor(profile, split_firmware()) is not None, kept)
        self.assertIsNotNone(selection.yield_to_banked_nor((0xE00000, 0x400000, (), 0x98, 0x84), b""))
        self.assertIsNone(selection.yield_to_banked_nor(None, split_firmware()))

    def test_ram_starts_where_the_mapped_nor_ends(self):
        notes = []
        base, size, _, _ = capture_layout(firmware(), None, "MSM5000", 0, None, None, "firmware", notes)
        self.assertEqual((base, size), (0x1800000, 0x800000))
        base, _, _, _ = capture_layout(firmware(), None, "MSM5000", 0, 0x1000000, None, "firmware", notes)
        self.assertEqual(base, 0x1000000)

    def test_admitted_banks_already_own_the_upper_chip(self):
        upper = (0x02000000, 0x800000, 0x10000)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            image = split_firmware()
            _, drives, data = prepare(config(), image, image, root, root, 0)
            self.assertEqual(len(drives), 6)
            self.assertIsNone(banked_nor.standalone_upper(upper, data))
            self.assertEqual(banked_nor.standalone_upper(upper, None), upper)
            with self.assertRaises(ValueError):
                banked_nor.standalone_upper((0x02800000, *upper[1:]), data)

    def test_state_seeds_user_data_only_and_persists(self):
        image = firmware()
        loaded = image.ljust(0x7B0000, b"\x11") + b"\x22" * 0x50000
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fragment, arguments, data = prepare(config(), image, loaded, root, root, 0)
            self.assertEqual(fragment, ",banked-nor=0:1000000:7b0000:0:0+1000000:800000:0:0:0"
                                       "+2000000:800000:0:98:84")
            self.assertEqual((len(arguments), data), (6, 0x7B0000))
            first = root / "banked-nor-0.raw"
            stored = first.read_bytes()
            self.assertEqual(len(stored), 0x1000000)
            self.assertEqual(stored.count(b"\xff"), 0x1000000 - 0x50000)
            self.assertEqual(stored[0x7B0000:0x800000], b"\x22" * 0x50000)
            self.assertEqual((root / "banked-nor-2.raw").read_bytes(), b"\xff" * 0x800000)
            with first.open("r+b") as stream:
                stream.write(b"kept")
            self.assertEqual(prepare(config(), image, loaded, root, root, 0)[0], fragment)
            self.assertEqual(first.read_bytes()[:4], b"kept")
            first.write_bytes(b"short")
            with self.assertRaisesRegex(ValueError, "size mismatch"):
                prepare(config(), image, loaded, root, root, 0)
            self.assertEqual(first.read_bytes(), b"short")

    def test_other_owners_keep_the_fallback(self):
        image = firmware()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for changes, unit in (({"ram_base": 0x1000000}, 0), ({"upper_flash_address": 0x2800000}, 0), ({}, 1)):
                self.assertEqual(prepare(config(**changes), image, image, root, root, unit), ("", (), None))
            self.assertEqual(prepare(config(), image, image[:0x100], root, root, 0), ("", (), None))
            self.assertEqual(list(root.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
