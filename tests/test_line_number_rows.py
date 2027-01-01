"""Synthetic keypad scan that puts a line number on the select pins."""
import struct
from types import SimpleNamespace
import unittest

from msm5xxx_emulator.detection.devices.input import event_projection, line_number_rows
from msm5xxx_emulator.detection.devices.input.transport_projection import matrix_input_command, sideband_input_command
from thumb_image import ThumbImage

DESCRIPTOR, SCAN, KEYS, INITIALIZER = 0x01000100, 0x2000, 0x3000, 0x4000
KEY_ROWS = bytes.fromhex('55548864536300' '23393633876600' '30383532525b00' '2a373431506588')


def fixture(numbers=(3, 4, 5, 6, 1, 2, 7), row_of=(0, 1, 0, 2, 0, 1, 0, 3, 0, 1, 0, 2, 0, 1, 0, 4),
            sense=line_number_rows.SENSE, folds=1):
    image = ThumbImage(0x8000)
    pool = iter(range(SCAN + 0x300, SCAN + 0x400, 4))
    image.code(SCAN, '0048406b008810210140' '5124')
    image.literal(SCAN, next(pool), DESCRIPTOR)
    switch = SCAN + 0x40
    table = image.code(switch, '072e00d300e001a39b5d5b009f44')
    at = table + 8
    for index, number in enumerate(numbers):
        image[table + index] = (at - table - 2) // 2
        body = f'004a918dc908c900{number:02x}23' if number != 7 else '004a0723918d'
        end = image.code(at + 4, body + '19439185918d126a1180')
        image.literal(at + 4, next(pool), DESCRIPTOR)
        at = end
    image.code(at, '004a506b00880007000f0f2809d100480099405c0049c300181a1c394018845d')
    for offset, value in ((0, DESCRIPTOR), (14, KEYS + 28), (20, KEYS + 28)):
        image.literal(at + offset, next(pool), value)
    image[KEYS:KEYS + 44] = KEY_ROWS + bytes(row_of)
    for fold in range(folds):
        start = 0x5000 + 0x100 * fold
        image.code(start, '00484068008802220240' '00005f2700006027')
        image.literal(start, start + 0x40, DESCRIPTOR)
    image.code(0x5400, '0048f0b5416900270888c507ed0f')
    image.literal(0x5400, 0x5440, DESCRIPTOR)
    for offset, value in ((4, line_number_rows.FOLD), (0x14, line_number_rows.HEADSET),
                          (0x20, line_number_rows.SELECT), (0x34, sense)):
        struct.pack_into('<I', image, INITIALIZER + 0x100 + offset, value)
    image.startup_copy(0x1000, INITIALIZER, 0x01000000, 0x200)
    return bytes(image)


def config(**changes):
    return SimpleNamespace(**{'load_address': 0, 'board_status_input': None, **changes})


class LineNumberKeypadTests(unittest.TestCase):
    def test_property_and_key_positions(self):
        value, profile = line_number_rows.line_number_property(fixture(), config())
        self.assertEqual(value, 'matrix-halfword-wires=3000728:7:0:0,matrix-line-decoder=on,matrix-contact-input=300072c:10:10,'
                                'board-status-input=3000720:2:2,board-status-input-peer=3000724:1:1')
        host = SimpleNamespace(matrix_input_profile=profile, matrix_input_sideband_producer=None)
        def packet(bit):
            return tuple(matrix_input_command(profile, event_projection._matrix_input_position(host, bit, None), True)[1:])
        # The packet row is the number on the pins less one.
        self.assertEqual(packet(11), (1, 5, 7))             # '1': fourth case, number 6
        self.assertEqual(packet(21), (1, 2, 11))            # '0': first case, number 3
        self.assertEqual(packet(3), (1, 0, 7))              # send: fifth case, number 1
        end = event_projection._sideband_input_producer(host, 7, None)
        self.assertEqual(tuple(sideband_input_command(end, True)[1:]), (1, 0xFF, 0x10))

    def test_rejects_open_evidence(self):
        self.assertEqual(line_number_rows.line_number_property(fixture(), config(load_address=0x1000)), (None, None))
        self.assertEqual(line_number_rows.line_number_property(fixture(), config(board_status_input=object())), (None, None))
        for image in (fixture(numbers=(3, 3, 5, 6, 1, 2, 7)), fixture(row_of=(0,) * 16), fixture(sense=0x03000734),
                      fixture(folds=0), fixture(folds=2), fixture()[:SCAN + 0x80], fixture()[:KEYS + 8], b'', None):
            self.assertIsNone(line_number_rows.find_line_number_keypad(image))


if __name__ == '__main__':
    unittest.main()
