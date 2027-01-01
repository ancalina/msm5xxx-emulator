"""Synthetic checks for copies made by a helper that startup just installed in internal RAM."""
import struct
import unittest

from msm5xxx_emulator.detection.startup_reset_copy import reset_linked_copy
from test_startup_reset_cfg_copy import _branched_copy_fixture

RAM_BASE, RAM_SIZE, FLASH_SIZE = 0x01000000, 0x00800000, 0x2000
OVERLAY, OVERLAY_SOURCE, VENEER = 0x03800000, 0x800, 0x580
SOURCE, TARGET, SIZE = 0xC00, 0x01002000, 0x20
# LDR R3,[R1],#4; STR R3,[R0],#4; SUBS R2,R2,#4; BNE; BX LR
COPY = (0xE4913004, 0xE4803004, 0xE2522004, 0x1AFFFFFB, 0xE12FFF1E)


def fixture(*, orphan=False, clobber=False, body=COPY, source=SOURCE, target=TARGET):
    image = bytearray(_branched_copy_fixture(orphan=orphan))
    image.extend(bytes(FLASH_SIZE - len(image)))
    struct.pack_into("<III", image, 0x300, OVERLAY_SOURCE, OVERLAY, 0x200)
    pc = 0x134
    literals = [(0, target), (1, source), (2, SIZE)]
    if clobber:  # Store over the installed code before calling it.
        literals.insert(0, (3, OVERLAY))
    for index, (register, value) in enumerate(literals):
        pool = 0x350 + index * 4
        struct.pack_into("<H", image, pc, 0x4800 | register << 8 | (pool - ((pc + 4) & ~3)) // 4)
        struct.pack_into("<I", image, pool, value)
        pc += 2
    if clobber:
        struct.pack_into("<H", image, pc, 0x6018)  # STR R0,[R3]
        pc += 2
    delta = VENEER - (pc + 4)
    struct.pack_into("<HHH", image, pc, 0xF000 | delta >> 12 & 0x7FF, 0xF800 | delta >> 1 & 0x7FF, 0x4770)
    struct.pack_into("<HHIII", image, VENEER, 0x4778, 0x46C0, 0xE59FC000, 0xE12FFF1C, OVERLAY + 0x20)
    struct.pack_into(f"<{len(body)}I", image, OVERLAY_SOURCE + 0x20, *body)
    return bytes(image)


def prove(image, target=TARGET):
    return reset_linked_copy(image, ((target, SIZE),), ram_base=RAM_BASE, ram_size=RAM_SIZE, flash_size=FLASH_SIZE)


class InstalledCopyTest(unittest.TestCase):
    def test_installed_helper_copy_is_followed(self):
        copy = prove(fixture())
        self.assertEqual((copy.source, copy.target, copy.size), (SOURCE, TARGET, SIZE))

    def test_unproven_copies_are_rejected(self):
        skipped = (COPY[0], COPY[1] + 4, *COPY[2:])
        for options in ({"orphan": True}, {"clobber": True}, {"body": skipped}, {"source": FLASH_SIZE - 4}):
            with self.subTest(options=options):
                self.assertIsNone(prove(fixture(**options)))
        outside = RAM_BASE + RAM_SIZE - 4
        self.assertIsNone(prove(fixture(target=outside), outside))

    def test_truncated_images_never_raise(self):
        image = fixture()
        for size in (0, 0x80, 0x136, 0x352, 0x582, 0x588, 0x824, 0xC08):
            self.assertIsNone(prove(image[:size]))


if __name__ == "__main__":
    unittest.main()
