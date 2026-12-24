"""Synthetic descending six-row scanners and their fold/accessory contacts."""
from __future__ import annotations

import struct
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from msm5xxx_emulator.detection.devices.input.event_projection import _matrix_input_position
from msm5xxx_emulator.detection.devices.input.five_column_rows import (
    five_column_row_property, five_column_wiring_property)
from msm5xxx_emulator.detection.devices.input.machine import project_five_column_fallback

DESCRIPTOR, SOURCE, SCATTER = 0x01000100, 0x1100, 0x40
COLUMNS, EVENTS, SINK = 0x1800, 0x1900, 0x580
KEYS = bytes((0x12, 0x10, 0x13, 0x11, 0x65, 0x50, 0x52, *b"369#", 0x15, 0x67,
              *b"2580", 0x68, 0x09, *b"147*", 0x6a, 0x0f, 0x0e, 0, 0, 0, 0))


def _assemble(image, start, program):
    """Lay out halfwords, labels, branches, calls and literal loads."""
    labels, at = {}, start
    for item in program:
        if isinstance(item, str):
            labels[item] = at
        else:
            at += 4 if isinstance(item, tuple) and item[0] == "bl" else 2
    pool = (at + 3) & ~3
    at = start
    for item in program:
        if isinstance(item, str):
            continue
        if isinstance(item, int):
            word = item
        elif item[0] == "ldr":
            struct.pack_into("<I", image, pool, item[2])
            word = 0x4800 | item[1] << 8 | (pool - ((at + 4) & ~3)) // 4
            pool += 4
        elif item[0] == "bl":
            delta = item[1] - at - 4
            struct.pack_into("<2H", image, at, 0xf000 | delta >> 12 & 0x7ff, 0xf800 | delta >> 1 & 0x7ff)
            at += 4
            continue
        elif item[0] == "b":
            word = 0xe000 | (labels[item[1]] - at - 4) >> 1 & 0x7ff
        else:
            word = 0xd000 | item[0] << 8 | (labels[item[1]] - at - 4) >> 1 & 0xff
        struct.pack_into("<H", image, at, word)
        at += 2


EQ, NE, HS, PL, GE = 0, 1, 2, 5, 10


def _fixture(*, first_row=5, step=0x3e01, zero_test=0x2e00, end_event=0x2551,
             scatter=True, role=0x03000734, fold=(6, 8), accessory=(0x71, 0x72),
             release=(0x4770,), presence_gap=0x2200, keys=KEYS,
             end_arm=None, fold_gap=(), accessory_code=None):
    image = bytearray(0x5000)
    if scatter:
        struct.pack_into("<5I", image, SCATTER, 0x1000, 0x01000000, 0x400, 0x01000400, 0x100)
    for offset, value in {0: 0x03000720, 4: 0x03000720, 8: 0x0300072c, 0x10: 0x03000724,
                          0x14: 0x03000724, 0x18: 0x03000730, 0x20: 0x03000728,
                          0x28: role, 0x34: 0x0300072c}.items():
        struct.pack_into("<I", image, SOURCE + offset, value)
    for column, sense in enumerate((30, 29, 27, 23, 15)):
        image[COLUMNS + sense] = column
    image[EVENTS:EVENTS + 30] = keys
    _assemble(image, 0x500, release)
    _assemble(image, SINK, (0x4770,))
    _assemble(image, 0x600, (
        0xb5f0, ("ldr", 0, DESCRIPTOR), 0x6b41,
        0x8809, 0x06c9, presence_gap, 0x0ec9, 0x291f, (NE, "rows"), ("b", "out"),
        "rows", 0x2600 | first_row,
        "loop", 0x2e05, (GE, "last"),
        ("ldr", 2, DESCRIPTOR), 0x8d91, 0x0949, 0x0149, 0x2401, 0x40b4, 0x43e4, 0x231f, 0x401c,
        0x4321, 0x8591, 0x6a14, 0x8021, 0x8b91, 0x2301, 0x039b, 0x4319, 0x8391, 0x6914, 0x8021,
        ("b", "sense"),
        "last", ("ldr", 2, DESCRIPTOR), 0x8d91, 0x231f, 0x4319, 0x8591, 0x6a14, 0x8021,
        0x8b91, 0x2301, 0x039b, 0x4399, 0x8391, 0x6914, 0x8021,
        "sense", ("ldr", 0, DESCRIPTOR), 0x6b40, 0x8800, 0x06c0, 0x0ec0, 0x281f, (EQ, "next"),
        ("ldr", 1, COLUMNS), 0x5c08, ("ldr", 1, DESCRIPTOR), 0x6b49, 0x8809, 0x0949,
        (HS, "table"), 0x2e05,
        *(((NE, "table"), end_event, ("b", "out")) if end_arm is None else ((EQ, "end"),)),
        "table", 0x2306, 0x4358, ("ldr", 1, EVENTS), 0x1840, 0x5d85, ("b", "out"),
        *(() if end_arm is None else ("end", end_arm, ("b", "out"))),
        "next", zero_test, (EQ, "out"), step, 0x0636, 0x0e36, (PL, "loop"),
        "out", ("bl", 0x500), 0x1c28, ("bl", SINK), 0xbcf0, 0xbc08, 0x4718))
    _assemble(image, 0x900, (
        0xb510, ("ldr", 3, DESCRIPTOR), 0x685b, 0x881b, 0x07d9, 0x2400, 0x0fc9, 0x2900, *fold_gap, (EQ, "low"),
        0x2000 | fold[0], ("bl", SINK), ("b", "done"),
        "low", 0x2000 | fold[1], ("bl", SINK),
        "done", 0xbc10, 0xbc08, 0x4718))
    _assemble(image, 0xa00, accessory_code or (
        0xb570, ("ldr", 4, DESCRIPTOR), 0x6960, 0x8800, 0x0b00, (HS, "off"), 0x2001, ("b", "poll"),
        "off", 0x2000, "poll", 0x0605, 0x0e2d, 0x2000 | accessory[0], 0x2d00, (NE, "send"),
        0x2000 | accessory[1], "send", ("bl", SINK), 0xbc70, 0xbc08, 0x4718))
    return image


class DescendingRowsTests(unittest.TestCase):
    config = SimpleNamespace(load_address=0, ram_base=0x01000000, ram_size=0x00800000,
                             flash_size=0x5000, board_status_input=None)

    def property(self, **options):
        return five_column_row_property(bytes(_fixture(**options)), self.config)

    def test_rows_events_and_contacts_come_from_code(self):
        value, profile = self.property()
        self.assertTrue(value.startswith("matrix-halfword-five-wires=3000724:"))
        self.assertTrue(value.endswith(",board-status-input=3000720:1:1,board-status-input-peer=3000725:8:8"))
        self.assertEqual((profile["row_ports"], profile["row_masks"], profile["row_wire_order"]),
                         ([0x03000724, 0x03000728], [0x4000, 31], [1, 2, 3, 4, 5, 0]))
        self.assertEqual(profile["event_codes"], list(KEYS))
        self.assertEqual(profile["end_contact"], (5, 4))

    def test_loop_and_descriptor_source_must_close(self):
        for options in ({"first_row": 4}, {"step": 0x3e02}, {"step": 0x3d01}, {"zero_test": 0x2e01},
                        {"scatter": False}, {"role": 0x03000738}, {"presence_gap": 0x2100}):
            with self.subTest(options):
                image = bytes(_fixture(**options))
                self.assertEqual(five_column_row_property(image, self.config), (None, None))
                self.assertEqual(five_column_wiring_property(image, self.config), (None, None))

    def test_release_helper_must_keep_the_event(self):
        self.assertEqual(self.property(release=(0x2500, 0x4770)), (None, None))

    def test_unproved_contacts_are_left_out(self):
        for options, expected in (({"fold": (8, 6)}, [(0x03000725, 8, 8)]),
                                  ({"accessory": (0x72, 0x71)}, [(0x03000720, 1, 1)])):
            with self.subTest(options):
                self.assertEqual(self.property(**options)[1]["released_inputs"], expected)
        self.assertIsNone(self.property(end_event=0x2552)[1]["end_contact"])

    def test_swapped_end_arms_and_inverted_accessory(self):
        def accessory(clear=0x2000, events=(0x2070, 0x2071)):
            return (0xb570, ("ldr", 4, DESCRIPTOR), 0x2001, 0x6961, 0x8809, 0x09c9, (3, "keep"), clear,
                    "keep", 0x0605, 0x0e2d, events[0], 0x2d00, (NE, "send"), events[1],
                    "send", ("bl", SINK), 0xbc70, 0xbc08, 0x4718)
        options = {"end_arm": 0x2551, "fold_gap": (("ldr", 5, SOURCE),), "accessory_code": accessory()}
        profile = self.property(**options)[1]
        self.assertEqual(profile["end_contact"], (5, 4))
        self.assertEqual(profile["released_inputs"], [(0x03000720, 1, 1), (0x03000724, 0x40, 0x40)])
        self.assertIsNone(self.property(**{**options, "end_arm": 0x2552})[1]["end_contact"])
        for changes in ({"clear": 0x2002}, {"events": (0x2071, 0x2070)}):
            with self.subTest(changes):
                rejected = {**options, "accessory_code": accessory(**changes)}
                self.assertEqual(self.property(**rejected)[1]["released_inputs"], [(0x03000720, 1, 1)])

    def test_truncated_images_do_not_raise(self):
        image = bytes(_fixture())
        for size in (0, 0x602, 0x640, 0x6a0, 0x904, 0xa08, SOURCE + 8, EVENTS + 4):
            with self.subTest(size):
                value, profile = five_column_row_property(image[:size], self.config)
                self.assertTrue(value is None or size > 0xa00)

    def test_end_contact_reaches_the_key_table(self):
        value, profile = self.property()
        direct = dict(profile, descriptor_pointer=DESCRIPTOR, register=0x0300072c)
        owner = SimpleNamespace(matrix_input_profile=None, decoder=SimpleNamespace(direct_input_profile=direct),
                                config=SimpleNamespace(detection_notes=[]))
        with patch("msm5xxx_emulator.detection.devices.input.row_fallback_projection.five_column_row_property",
                   return_value=(value, profile)):
            self.assertEqual(project_five_column_fallback(owner, "machine", b""), "machine," + value)
        self.assertEqual(owner.matrix_input_profile["event_codes"][29], 0x51)
        self.assertEqual(profile["event_codes"][29], 0)
        for bit, cell in ((0, (9, 0, 3)), (5, (0x15, 5, 1)), (7, (0x51, 5, 4)), (9, (0x12, 0, 0)),
                          (11, (0x31, 1, 3))):
            self.assertEqual(_matrix_input_position(owner, bit, None), cell)

    def test_partial_event_set_names_no_navigation_key(self):
        keys = KEYS.replace(bytes((0x15,)), bytes((0x14,)))
        profile = self.property(keys=keys)[1]
        self.assertEqual(profile["event_codes"], list(keys))
        self.assertEqual(profile["navigation_events"], {})

    def test_second_event_set_names_its_navigation_keys(self):
        keys = bytes((0x84, 0x85, 0x86, 0x8c, 0x83, 0x50, *b"369#", 0x52, 0x0a, *b"2580", 0x88, 0x8b,
                      *b"147*", 0x87, 0x09, 0x89, 0, 0, 0, 0x8a, 0))
        self.assertEqual(self.property(keys=keys)[1]["navigation_events"],
                         {0: 0x09, 1: 0x83, 4: 0x85, 5: 0x8b, 6: 0x86, 8: 0x8a, 9: 0x84, 10: 0x89})


if __name__ == "__main__":
    unittest.main()
