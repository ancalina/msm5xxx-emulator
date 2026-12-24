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


class FsProbeNorTests(unittest.TestCase):
    def test_partition_and_codes_come_from_the_records(self):
        found = nor.find_autoselect_x16_nor_profile(fixture(), 0x10000)
        self.assertEqual([found[key] for key in ("base", "size", "sector_size", "id0", "id1")], [0x8000, 0x4000, 0x1000, 0x98, 0x57])
        found = nor.find_autoselect_x16_nor_profile(fixture(base=0xA000, sector=0x800 * 2, listed=RECORDS[::-1]), 0x10000)
        self.assertEqual([found[key] for key in ("base", "id0", "id1")], [0xA000, 0x04, 0x227E])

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
