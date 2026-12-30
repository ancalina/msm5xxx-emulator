"""Folder switch, end key and navigation names beside a latch-table keypad."""
import struct
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from msm5xxx_emulator.detection.devices.input import event_projection, latch_contacts as contacts, machine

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

    def test_a_state_byte_beside_the_pin_keeps_its_value(self):
        def image(second=2, between=0x46C0):
            """A closed folder counts as open while a state byte is 2, but is not reported then."""
            code = fixture()
            struct.pack_into("<24H", code, FOLD,
                0xB580, 0x480F, 0x6A41, 0x8808, 0x2304, 0x4018, 0x2800, 0xD103,  # pin set: go to the second read
                0x4A0D, 0x7950, 0x2802, 0xD109,                                  # state != 2: closed
                0x8808, 0x08C0, 0xD204, between,                                 # pin set: opened
                0x4A09, 0x7950, 0x2800 | second, 0xD002,                         # state == 2: no event
                0x275F, 0xE000, 0x2760, 0xBD80)
            struct.pack_into("<3I", code, FOLD + 0x40, TABLE, 0, 0x01000900)
            return bytes(code)
        self.assertEqual(contacts.find_latch_contacts(image(), matrix(), None)["fold"],
                         {"address": 0x03000728, "mask": 4, "default": 4})
        self.assertIsNone(contacts.find_latch_contacts(image(second=3), matrix(), None))
        self.assertIsNone(contacts.find_latch_contacts(image(between=0x7150), matrix(), None))  # STRB r0,[r2,#5]

    def test_unproven_contacts_are_rejected(self):
        for name, image in (("swapped events", fixture(opened=0x60, closed=0x5F)), ("no end event", fixture(end=0x55))):
            self.assertIsNone(contacts.find_latch_contacts(bytes(image), matrix(), None), name)
        for changes in ({"grammar": "other"}, {"auxiliary_status": {}}, {"no_key": 31}, {"copy_size": 0x20},
                        {"row_ports": [0x03000728, 0], "row_masks": [2, 0]}):
            self.assertIsNone(contacts.find_latch_contacts(bytes(fixture()), matrix(**changes), None), changes)
        self.assertIsNone(contacts.find_latch_contacts(bytes(fixture()), None, None))
        self.assertIsNone(contacts.find_latch_contacts(bytes(fixture()[:SCANNER + 8]), matrix(), None))

    def test_proven_contacts_outrank_the_unnamed_ones(self):
        def select(level=None):
            profile = matrix(rows=6, columns=4, event_codes=[0] * 24, row_active_level=0)
            owner = SimpleNamespace(matrix_input_profile=profile, rex_c80_profile=None, rex_w1c_profile=None, rex_stack_w1c_profile=None,
                decoder=SimpleNamespace(direct_input_profile=None),
                config=SimpleNamespace(detection_notes=[], load_address=0, chipset=None, board_status_input=None))
            with patch.object(machine, "released_contact_property", return_value=("matrix-contact-input=unnamed", {})), \
                    patch.object(machine, "qemu_halfword_status_property", return_value=("status=provisional", None)):
                return machine.select_inputs(owner, bytes(fixture()), None, "m", False, False, False, False, level, None)[0]
        self.assertEqual(select(), "m,board-status-input=300072c:10:10,board-status-input-peer=3000728:2:2")
        self.assertEqual(select(level=1), "m,matrix-contact-input=unnamed,status=provisional")


class NavigationTest(unittest.TestCase):
    digits = list(b"123456789*0#")

    def test_each_numbering_is_recognized_whole(self):
        first = [0, *self.digits, 0x5B, 0x63, 0x65, 0x53, 0x66, 0x55, 0x64, 0x54, 0x50, 0x52, 0x88]
        second = [0, *self.digits, 0x5B, 0x64, 0x66, 0x53, 0x67, 0x63, 0x65, 0x62, 0x50, 0x52, 0x6D]
        self.assertEqual(contacts.navigation_events(first)[1], 0x63)
        self.assertEqual(contacts.navigation_events(second)[1], 0x64)

    def test_clear_may_fill_two_cells(self):
        codes = [0x5B, 0x63, 0x65, 0x53, 0x66, 0x55, 0x64, 0x54, 0x50, 0x52, 0x52, 0]
        self.assertEqual(contacts.navigation_events(codes)[1], 0x63)
        profile = {"grammar": "sparse-halfword-six-row-v1", "rows": 6, "event_codes": codes, "no_key": 15}
        owner = SimpleNamespace(matrix_input_profile=profile)
        self.assertIsNone(event_projection._matrix_input_position(owner, 2, None))
        profile["navigation_events"] = contacts.navigation_events(codes)
        self.assertEqual(event_projection._matrix_input_position(owner, 2, None), (0x52, 3, 1))
        self.assertIsNone(event_projection._matrix_input_position(owner, 7, None))

    def test_partial_or_mixed_tables_stay_unnamed(self):
        first = [0x5B, 0x63, 0x65, 0x53, 0x66, 0x55, 0x64, 0x54, 0x50, 0x52]
        for codes in (None, [], self.digits, first[1:], first + [0x67], first + [0x53], [code for code in first if code != 0x50]):
            self.assertEqual(contacts.navigation_events(codes), {}, codes)


if __name__ == "__main__":
    unittest.main()
