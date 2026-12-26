"""Synthetic autoselect probe, part records and flash command writers."""
import struct
import unittest
from types import SimpleNamespace

from msm5xxx_emulator.detection.devices.storage import amd_bank as nor
from msm5xxx_emulator.detection.devices.storage.transport_projection import qemu_amd_bank_profile
from test_external_devices import _thumb_bl, ldr_literal, put16, put32

PROBE, OWNER, PROGRAM, ERASE = 0x1000, 0x1100, 0x1200, 0x1400
RECORDS, LIST, NAME = (0x2000, 0x2080), 0x2200, 0x2300
BANK_CELL, RECORD_CELL = 0x01000010, 0x01000020
CODES = 0x18  # room for four sector sizes
PROBE_CODE = bytes.fromhex(
    "004890b50049000009684000471800f000f80004000cf0233b80aa22110179184a8155221524a4013c19a28290224a8139887a883b801204"
    "0a43171c002801d100f000f8004807e000318a88c98809041143b94203d0043001680029f4d10068")
OWNER_CODE = bytes.fromhex("004f004c00203860206000f000f820600028")


def fixture(*, base=0x8000, sector=0x1000, codes=((0x98, 0x57), (0x04, 0x227E)), listed=RECORDS, program=nor._AUTOSELECT_PROGRAM_STEPS,
            owner_target=PROBE):
    image = bytearray(b"\xff" * 0x10000)
    image[PROBE:PROBE + len(PROBE_CODE)] = PROBE_CODE
    put16(image, PROBE + 6, 0x6800 | (CODES + 0xC) // 4 << 6)
    image[PROBE + PROBE_CODE.index(b"\x00\x31\x8a\x88")] = CODES - 4
    image[OWNER:OWNER + len(OWNER_CODE)] = OWNER_CODE
    put16(image, OWNER + 10, *_thumb_bl(OWNER + 10, owner_target))
    for slot, (at, register, value) in enumerate((
            (PROBE, 0, RECORDS[0]), (PROBE + 4, 1, BANK_CELL), (PROBE + 0x44, 0, 0x01000040),
            (OWNER, 7, BANK_CELL), (OWNER + 2, 4, RECORD_CELL))):
        put16(image, at, ldr_literal(register, at, 0x1180 + 4 * slot))
        put32(image, 0x1180 + 4 * slot, value)
    for entry, steps, size in ((PROGRAM, program, 0x128), (ERASE, nor._AUTOSELECT_ERASE_STEPS, 0x66)):
        pool = entry + size + 3 & ~3
        put16(image, entry, ldr_literal(0, entry, pool), ldr_literal(1, entry + 2, pool + 4), *steps)
        put32(image, pool, BANK_CELL, RECORD_CELL)
    image[NAME:NAME + 9] = b"PART-A16\0"
    for record, (manufacturer, device) in zip(RECORDS, codes):
        put32(image, record, NAME, 4, *(sector,) * 4)
        struct.pack_into("<2H4I", image, record + CODES, manufacturer, device, 0, 1, base // 2, sector * 2)
        put32(image, record + CODES + 0x1C, PROGRAM | 1, ERASE | 1)
    put32(image, LIST, *listed, 0)
    return bytes(image)


def partition_driver(chip=0x10000, offset=0x4000):
    """A RAM pointer list, one small uniform part and a relocated probe."""
    image = bytearray(0x4000)
    table, row, source, record = 0x01000120, 0x610, 0x900, 0x2400
    loop = (0x42B4, 0xD208, 0xE004, 0x1D28, 0x1C05, 0x1D20, 0x1C04, 0xE7F7, 0x6828, 0x6020, 0xE7F7)
    put16(image, 0x200, 0, 0x6800, 0x0840, 0, 0x6809, 0x1840, 0x1C06, 0, 0x6800, 0x1C05,
          0, 0x6800, 0x1C04, *loop, 0x2001, 0, 0x7008, 0x2000, 0x7008,
          0, 0x6800, 0, 0x6809, 0x1840, 0x1C06, *loop, 0x4770)
    put32(image, row, source, table - 0x20, 0x100)
    put32(image, source + 0x20, record, 0)
    # Initialize the base cell, then call the lookup through a wrapper.
    wrapper = 0x1700
    put16(image, OWNER, 0xB510, 0, 0x46C0, 0, 0, 0x2500, 0x6020, 0x603D,
          *_thumb_bl(OWNER + 16, wrapper), 0x6038, 0xBD10)
    put16(image, wrapper, 0xB500, *_thumb_bl(wrapper + 2, PROBE), 0xBC08, 0x4718)
    # Partition address = *chip + 2 * first. Issue the x16 unlock and query.
    put16(image, PROBE, 0, 0, 0x6940, 0x6809, 0x0040, 0x1840,
          0x22AA, 0x0111, 0x1841, 0xB081, 0x814A, 0x2255, 0x2315, 0x019B, 0x18C3, 0x829A,
          0x2290, 0x814A, 0x8801, 0xAB00, 0x8019, 0x8841, 0x8059, 0x21F0, 0x8001, 0)
    # Compare the saved halfwords and advance to the next RAM entry.
    put16(image, PROBE + 52, 0xE00C, 0xAB00, 0x31FF, 0x3101, 0x881A, 0x890B, 0x429A, 0xD104,
          0xAB00, 0x885A, 0x8949, 0x428A, 0xD003, 0x3004, 0x6801, 0x2900, 0xD1EF, 0x6800, 0xB001, 0x4770)
    put32(image, record, NAME, 2, 0x2000, 0x2000)
    put32(image, record + 0x108, 0x123400AB, 0, 1, offset // 2, 0x2000, 0x1601, PROGRAM | 1, ERASE | 1)
    put16(image, 0x1600, 0x4770)
    for entry, commands in ((PROGRAM, (0xAA, 0x55, 0xA0)), (ERASE, (0xAA, 0x55, 0x80, 0xAA, 0x55, 0x30))):
        put16(image, entry, 0xB500, 0, 0, *(op for value in commands for op in (0x2000 | value, 0x8010)), 0xBD00)
    for pool, refs in (
        (0x300, [(0x200, 0, row + 8), (0x206, 1, row + 4), (0x20E, 0, row), (0x214, 0, row + 4),
                 (0x232, 1, 0x03000100), (0x23A, 0, row + 4), (0x23E, 1, row + 8)]),
        (0x10C0, [(PROBE, 0, record + 0x100), (PROBE + 2, 1, BANK_CELL), (PROBE + 50, 0, table)]),
        (0x1180, [(OWNER + 2, 0, chip), (OWNER + 6, 4, BANK_CELL), (OWNER + 8, 7, RECORD_CELL)]),
        (0x1280, [(PROGRAM + 2, 2, BANK_CELL), (PROGRAM + 4, 1, RECORD_CELL)]),
        (0x1480, [(ERASE + 2, 2, BANK_CELL), (ERASE + 4, 1, RECORD_CELL)]),
    ):
        for at, register, value in refs:
            put16(image, at, ldr_literal(register, at, pool))
            put32(image, pool, value)
            pool += 4
    return bytes(image)


class FsProbeNorTests(unittest.TestCase):
    def test_partition_and_codes_come_from_the_records(self):
        found = nor.find_autoselect_x16_nor_profile(fixture(), 0x10000)
        self.assertEqual([found[key] for key in ("base", "size", "sector_size", "id0", "id1")], [0x8000, 0x4000, 0x1000, 0x98, 0x57])
        found = nor.find_autoselect_x16_nor_profile(fixture(base=0xA000, sector=0x800 * 2, listed=RECORDS[::-1]), 0x10000)
        self.assertEqual([found[key] for key in ("base", "id0", "id1")], [0xA000, 0x04, 0x227E])

    def test_partition_probe_uses_the_chip_base_and_copied_list(self):
        for chip, offset in ((0x10000, 0x4000), (0x8000, 0x2000)):
            image = partition_driver(chip, offset)
            found = nor.find_autoselect_x16_nor_profile(image, 0x18000)
            self.assertEqual([found[k] for k in ('base', 'size', 'sector_size', 'id0', 'id1')],
                             [chip + offset, 0x4000, 0x2000, 0xAB, 0x1234])
        for position in (0x200, 0x246, 0x920, OWNER + 16, PROBE + 32, PROBE + 62,
                         ERASE + 6, 0x2408, 0x2514):
            bad = bytearray(image)
            bad[position] ^= 1
            self.assertIsNone(nor.find_autoselect_x16_nor_profile(bytes(bad), 0x18000), hex(position))
        for end in (0, PROBE + 32, 0x2500, 0x2527):
            self.assertIsNone(nor.find_autoselect_x16_nor_profile(image[:end], 0x18000))
        self.assertIsNone(nor.find_autoselect_x16_nor_profile(image, 0xDFFF))

    def test_rejects_open_evidence(self):
        broken = bytearray(fixture())
        broken[PROBE + 40] ^= 1
        for image in (fixture(base=0xE000), fixture(sector=0x1800), fixture(codes=((0xFFFF, 0x57), (4, 5))), fixture(listed=RECORDS[:1]),
                      fixture(program=nor._AUTOSELECT_PROGRAM_STEPS[::-1]), fixture(owner_target=PROBE + 2), bytes(broken),
                      fixture()[:0x1040], fixture()[:0x2090], bytes(0x10000), b""):
            self.assertIsNone(nor.find_autoselect_x16_nor_profile(image, 0x10000))

    def test_bank_owner_requires_a_free_primary_and_the_loaded_code(self):
        config = SimpleNamespace(load_address=0, flash_size=0x10000, ram_base=0x01000000, ram_size=0x100000)
        image = fixture()
        profile, _ = qemu_amd_bank_profile(image, image, config, nor_claimed=False)
        self.assertEqual(profile["signature"], "driver-record-autoselect-x16-v1")
        for loaded, claimed in ((image, True), (bytes(0x10000), False)):
            profile, _ = qemu_amd_bank_profile(image, loaded, config, nor_claimed=claimed)
            self.assertIsNone(profile)


if __name__ == "__main__":
    unittest.main()
