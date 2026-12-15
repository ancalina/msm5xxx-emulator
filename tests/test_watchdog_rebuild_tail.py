"""Leaf watchdogs whose rebuild tail pets and then stops feeding from NOR."""
import struct
import unittest

from msm5xxx_emulator.detection.devices.watchdog import leaf
from msm5xxx_emulator.detection.devices.watchdog.rebuild import _PET_LOOP, find_pet_loop_reset_owner
from msm5xxx_emulator.detection.devices.watchdog.rules import _WAIT, find_watchdog_profile

SERVICE, TASK, WAIT, LOOP, RESET, LOCK, UNLOCK = 0x100, 0x200, 0x400, 0x500, 0x600, 0x700, 0x720
TIMER, TABLE, PORT = 0x01000100, 0x800, 0x03001080
# Inhibit byte test, then pulse 1/0 on the port (fact_patterns.INHIBITED_BYTE_PULSE).
SERVICE_WORDS = {2: 0x7800, 4: 0x2800, 6: 0xD104, 10: 0x2001, 12: 0x7008, 14: 0x2000, 16: 0x7008, 18: 0x4770}


def fixture(halt=False):
    image = bytearray(0x1000)
    def half(at, *values):
        struct.pack_into(f"<{len(values)}H", image, at, *values)
    def call(at, target):
        offset = target - at - 4
        half(at, 0xF000 | offset >> 12 & 0x7FF, 0xF800 | offset >> 1 & 0x7FF)
    def literal(at, register, pool, value):
        half(at, 0x4800 | register << 8 | (pool - ((at + 4) & ~3)) // 4)
        struct.pack_into("<I", image, pool, value)
    for offset, word in SERVICE_WORDS.items():
        half(SERVICE + offset, word)
    literal(SERVICE, 0, SERVICE + 0x18, 0x01000000)
    literal(SERVICE + 8, 1, SERVICE + 0x1C, PORT)
    for offset, word in leaf._STRIKE_TASK.items():
        half(TASK + offset, word)
    for index, (offset, register, value) in enumerate(((0x08, 6, 0x01000200), (0x12, 1, TIMER), (0x36, 0, 0x01000300), (0x46, 5, TIMER),
                                                       (0x60, 3, TABLE), (0x76, 1, 0x01000400), (0x80, 1, TABLE))):
        literal(TASK + offset, register, TASK + 0xA4 + index * 4, value)
    for offset, target in ((0x04, 0xA00), (0x14, WAIT), (0x1A, SERVICE), (0x22, 0xA00), (0x2E, 0xA00), (0x38, 0xA00), (0x88, 0xA00)):
        call(TASK + offset, target)
    for offset, word in _WAIT.items():
        half(WAIT + offset, word)
    call(WAIT + 8, 0xA10)
    call(WAIT + 14, 0xA20)
    for offset, word in _PET_LOOP.items():
        half(LOOP + offset, word)
    call(LOOP, SERVICE)
    literal(LOOP + 4, 3, LOOP + 0x1C, 100000)
    half(LOOP + 0xC, 0x9803)
    call(LOOP + 0x12, UNLOCK)
    call(LOOP + 0x16, RESET)
    if halt:
        half(RESET, 0xB500)
        call(RESET + 2, LOCK)
        half(RESET + 6, 0xE7FF, 0xE7FE)
    else:
        literal(RESET, 0, RESET + 0x1C, 0x01000500)
        half(RESET + 2, 0xB500, 0x7800, 0x2800, 0xD004, 0x2001)
        call(RESET + 0xC, 0xA00)
        half(RESET + 0x10, 0xBC08, 0x4718)
        call(RESET + 0x14, LOCK)
        half(RESET + 0x18, 0xE7FF, 0xE7FE)
    for at, word in ((LOCK, 0xE38010C0), (UNLOCK, 0xE3C010C0)):
        struct.pack_into("<2H5I", image, at, 0x4778, 0, 0xE10F0000, word, 0xE121F001, 0xE20000C0, 0xE12FFF1E)
    return image


class RebuildTailTest(unittest.TestCase):
    def test_both_reset_routines_close_the_owner(self):
        for halt in (False, True):
            image = bytes(fixture(halt))
            self.assertEqual(find_pet_loop_reset_owner(image, SERVICE), {"rebuild_owner": LOOP, "reset_source": RESET})
            profile, _ = find_watchdog_profile(image)
            self.assertEqual((profile["register"], profile["task_address"], profile["wait_argument"]), (PORT, TASK, 50))

    def test_broken_links_are_rejected(self):
        for name, offset, value in (("pet count", LOOP + 0x1C, 1000), ("reset returns", RESET + 0x1A, 0x4770), ("no interrupt lock", LOCK + 8, 0xE3C010C0),
                                    ("timer differs", TASK + 0xB0, TIMER + 4), ("strike limit", TASK + 0x72, 0xF0002C0B)):
            image = fixture()
            struct.pack_into("<I", image, offset, value)
            self.assertIsNone(find_watchdog_profile(bytes(image))[0], name)
        for length in (0, SERVICE + 8, TASK + 0x40, LOOP + 8, RESET + 4, LOCK + 4):
            self.assertIsNone(find_watchdog_profile(bytes(fixture()[:length]))[0], length)


if __name__ == "__main__":
    unittest.main()
