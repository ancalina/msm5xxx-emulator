"""Folder switch, end key and navigation names beside a latch-table keypad."""
import struct
import unittest

from msm5xxx_emulator.detection.devices.input import latch_contacts as contacts

TABLE, COPY, FOLD, SCANNER, PRESENCE = 0x01000100, 0x1800, 0x400, 0x800, 0x880


def fixture(shift=2, offset=0x24, opened=0x5F, closed=0x60, end=0x51):
    image = bytearray(0x2000)
    def half(at, *values):
        struct.pack_into(f"<{len(values)}H", image, at, *values)
    def call(at, target):
        delta = target - at - 4
        half(at, 0xF000 | delta >> 12 & 0x7FF, 0xF800 | delta >> 1 & 0x7FF)
    def literal(at, register, pool):
        half(at, 0x4800 | register << 8 | (pool - ((at + 4) & ~3)) // 4)
        struct.pack_into("<I", image, pool, TABLE)
    # r0 = *table[offset]; carry = the pin; high -> opened, low -> closed.
    half(FOLD, 0xB580)
    literal(FOLD + 2, 0, FOLD + 0x40)
    half(FOLD + 4, 0x6800 | offset // 4 << 6, 0x8800, 0x0800 | shift << 6, 0xD301, 0x2000 | 0x2700 | opened, 0xE000, 0x2700 | closed, 0xBD80)
    # r0 = *table[0x34] & 0x10; low counts up, high counts down.
    half(SCANNER, 0xB5F0)
    call(SCANNER + 2, FOLD)
    literal(SCANNER + 6, 0, SCANNER + 0x60)
    half(SCANNER + 8, 0x6B40, 0x8800, 0x2310, 0x4018, 0xD101, 0x3101, 0xE000, 0x3901, 0x2700 | end, 0x275E, 0xBDF0)
    struct.pack_into("<I", image, COPY + offset, 0x03000728)
    return image


def matrix(**changes):
    return {"grammar": "table-row-halfword-seven-v1", "sense_address": 0x0300072C, "no_key": 15, "descriptor": TABLE, "presence_site": PRESENCE,
            "copy_source": COPY, "copy_target": TABLE, "copy_size": 0x100, "row_ports": [0x03000724, 0], "row_masks": [0x3A13, 0], **changes}


class LatchContactsTest(unittest.TestCase):
    def test_pin_and_port_follow_the_code(self):
        self.assertEqual(contacts.find_latch_contacts(bytes(fixture()), matrix(), None),
                         {"fold": {"address": 0x03000728, "mask": 2, "default": 2}, "end_read_site": SCANNER + 10})
        upper = contacts.find_latch_contacts(bytes(fixture(shift=12, offset=4)), matrix(), None)
        self.assertEqual(upper["fold"], {"address": 0x03000729, "mask": 8, "default": 8})

    def test_unproven_contacts_are_rejected(self):
        for name, image in (("swapped events", fixture(opened=0x60, closed=0x5F)), ("no end event", fixture(end=0x55))):
            self.assertIsNone(contacts.find_latch_contacts(bytes(image), matrix(), None), name)
        for changes in ({"grammar": "other"}, {"auxiliary_status": {}}, {"no_key": 31}, {"copy_size": 0x20},
                        {"row_ports": [0x03000728, 0], "row_masks": [2, 0]}):
            self.assertIsNone(contacts.find_latch_contacts(bytes(fixture()), matrix(**changes), None), changes)
        self.assertIsNone(contacts.find_latch_contacts(bytes(fixture()), None, None))
        self.assertIsNone(contacts.find_latch_contacts(bytes(fixture()[:SCANNER + 8]), matrix(), None))


class NavigationTest(unittest.TestCase):
    digits = list(b"123456789*0#")

    def test_each_numbering_is_recognized_whole(self):
        first = [0, *self.digits, 0x5B, 0x63, 0x65, 0x53, 0x66, 0x55, 0x64, 0x54, 0x50, 0x52, 0x88]
        second = [0, *self.digits, 0x5B, 0x64, 0x66, 0x53, 0x67, 0x63, 0x65, 0x62, 0x50, 0x52, 0x6D]
        self.assertEqual(contacts.navigation_events(first)[1], 0x63)
        self.assertEqual(contacts.navigation_events(second)[1], 0x64)

    def test_partial_or_mixed_tables_stay_unnamed(self):
        first = [0x5B, 0x63, 0x65, 0x53, 0x66, 0x55, 0x64, 0x54, 0x50, 0x52]
        for codes in (None, [], self.digits, first[1:], first + [0x67], first + [0x53], [code for code in first if code != 0x50]):
            self.assertEqual(contacts.navigation_events(codes), {}, codes)


if __name__ == "__main__":
    unittest.main()
