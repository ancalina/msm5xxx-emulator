"""Seven-row keypad scan stepped through a row order list, synthetic data."""
import struct
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from msm5xxx_emulator.core.config import BoardStatusInput
from msm5xxx_emulator.detection.devices.input import ordered_seven_rows as rows
from msm5xxx_emulator.detection.fact_bodies import thumb_body
from msm5xxx_emulator.detection.facts import facts_for
from test_external_devices import _thumb_bl, ldr_literal, put16, put32

SCAN, LOW, OTHER, ORDER, SOURCE = 0x1000, 0x1400, 0x1800, 0x2043, 0x2400
RAM, DESCRIPTOR = 0x01800000, 0x01800100
PORTS = {0: 0x03000720, 4: 0x03000720, 8: 0x0300072C, 0x10: 0x03000724, 0x18: 0x03000730,
         0x20: 0x03000728, 0x28: 0x03000734, 0x34: 0x0300072C}
# One line of seven scan rows for each column.
TABLE = bytes((0x0A, 0x8F, 0x51, 0x52, 0x50, 9, 0x90, 0x84, *b'*321', 0x8A, 0x88, 0x85, *b'0654', 0x8B, 0x89,
               0x86, *b'#987', 0x9A, 0x98, 0x87, 0x97, 0x8D, 0x8C, 0x8E, 0, 0x99))


def _image(*, finish=LOW, low_descriptor=DESCRIPTOR, sense=PORTS[0x34], order=bytes(range(7)), table=TABLE):
    """Build placeholder bodies that carry only the fields the detector reads."""
    image = bytearray(b'\xc0\x46' * 0x1800)
    for entry, shape, calls, literals in (
            (SCAN, rows._SCAN, {0x1E: LOW, 0x232: finish}, {0x22: DESCRIPTOR, 0x52: ORDER, 0x208: ORDER, 0x210: ORDER}),
            (LOW, rows._ALL_LOW, {}, {0x06: low_descriptor})):
        for at in shape[2]:
            put16(image, entry + at, *_thumb_bl(entry + at, calls.get(at, OTHER)))
        for number, at in enumerate(shape[3]):
            pool = (entry + shape[0] + 7 & ~3) + number * 4
            put16(image, entry + at, ldr_literal(1, entry + at, pool))
            put32(image, pool, literals.get(at, RAM))
    image[SCAN + rows._ANCHOR_AT:SCAN + rows._ANCHOR_AT + len(rows._ANCHOR)] = rows._ANCHOR
    image[ORDER - 0x43:ORDER - 0x43 + len(table)] = table
    for column, value in enumerate(rows._SENSES):
        image[ORDER - 0x20 + value] = column
    image[ORDER:ORDER + 7] = order
    for offset, value in PORTS.items():
        put32(image, SOURCE + offset, sense if offset == 0x34 else value)
    # Startup copy row, then the cleared memory behind it.
    image[0x40:0x54] = struct.pack('<5I', SOURCE - 0x100, RAM, 0x200, RAM + 0x200, 0x100)
    return bytes(image)


def _property(image, status=None):
    # The driver bodies are third-party code, so the test describes the placeholders instead.
    reference = _image()
    shapes = {}
    for name, entry in (('_SCAN', SCAN), ('_ALL_LOW', LOW)):
        shape = getattr(rows, name)
        shapes[name] = (shape[0], thumb_body(facts_for(reference), entry, shape[0]).sha256, *shape[2:])
    config = SimpleNamespace(load_address=0, flash_size=0x3000, board_status_input=status)
    with patch.multiple(rows, **shapes):
        return rows.ordered_seven_row_property(image, config)


class OrderedSevenRowTests(unittest.TestCase):
    def test_wires_and_events_follow_the_ports(self):
        value, profile = _property(_image())
        self.assertEqual(value, 'matrix-halfword-five-wires=3000720:10:3000724:40,'
                                'matrix-halfword-third-port=3000728:1f')
        events = profile['event_codes']
        self.assertEqual((profile['rows'], profile['columns'], len(events)), (7, 5, 35))
        # The first column reads scan rows 5, 6 and then 0 to 4.
        self.assertEqual(events[:7], [9, 0x90, 0x0A, 0x8F, 0x51, 0x52, 0x50])
        self.assertEqual(events[7:14], [0x8A, 0x88, 0x84, *b'*321'])
        self.assertEqual(profile['navigation_events'],
                         {0: 0x09, 1: 0x84, 4: 0x86, 5: 0x8F, 6: 0x87, 8: 0x8D, 9: 0x85, 10: 0x8C})
        self.assertTrue(all(0 <= start and 0 < size <= 0x240 for start, size in profile['dependencies']))

    def test_fold_may_share_a_port_but_not_a_row(self):
        self.assertIsNotNone(_property(_image(), BoardStatusInput(0x03000720, 1, 1))[0])
        self.assertIsNone(_property(_image(), BoardStatusInput(0x03000720, 0x10, 0x10))[0])

    def test_incomplete_or_conflicting_evidence_is_rejected(self):
        body = bytearray(_image())
        body[SCAN + 0x40] ^= 1
        rejected = {
            'empty': b'', 'cut in the scan': _image()[:SCAN + 0x210], 'cut in the tables': _image()[:ORDER],
            'cut before the ports': _image()[:SOURCE], 'changed body': bytes(body), 'other finish': _image(finish=OTHER),
            'other descriptor': _image(low_descriptor=DESCRIPTOR + 4), 'other sense port': _image(sense=0x03000730),
            'other order': _image(order=bytes((1, 0, 2, 3, 4, 5, 6))), 'repeated key': _image(table=b'1' + TABLE[1:]),
            'repeated navigation key': _image(table=b'\x84' + TABLE[1:])}
        for name, image in rejected.items():
            with self.subTest(name):
                self.assertEqual(_property(image), (None, None))


if __name__ == '__main__':
    unittest.main()
