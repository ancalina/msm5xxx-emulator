"""Synthetic polled five-line scanner whose end key and slide share the status port."""
import struct
import unittest
from types import SimpleNamespace

from msm5xxx_emulator.core.board_inputs import BoardStatusInput
from msm5xxx_emulator.detection.devices.input.event_projection import _evidenced_matrix_position
from msm5xxx_emulator.detection.devices.input.slide_five_rows import slide_five_row_property
from msm5xxx_emulator.qemu.transport import TransportInput
from thumb_image import ThumbImage

DESCRIPTOR, TABLE = 0x01002000, 0x900
KEYS = bytes((0x8b, 0x86, 0x52, 0x89, 0x55, 0x8c, 0x50, 0x84, 0x8a, 0x54, 0x88, 0x85, 0x87, *b'0123456789*#'))
ROWS = (2, 0, 4, 1, 3)
PROPERTY = ('matrix-halfword-five-wires=3000728:1f:0:0:43210:%x,board-status-input=3000720:38:38'
            % sum(1 << (31 ^ 1 << bit) for bit in range(5)))


def _image(keys=KEYS, rows=ROWS, slide_descriptor=DESCRIPTOR, sense=0x0300072C, status=0x03000720, release=0x741, pin=3, flag=0x01003000, handler=0x601):
    image = ThumbImage(0x2000)
    image.code(0x200, '004d 0024 6868 0088 0009 01d3 00f000f8 686b 0088 c006 c00e 1f28 01d0 0049 cc78 002c 01d1 1f28 01d0 0027 1f26 052f 01da'
               '00f000f8 a98d 4909 4901 0122 ba40 1206 120e d243 3240 1143 a985 a98d 2a6a 1180'
               '0028 01d1 00f000f8 686b 0088 c006 c00e 1f28 01d0 0049 085c 8300 1818 1939 4018 c45d 01e0 0137 3f06 3f0e 052f cfdb')
    image.code(0x400, '004f 7868 0088 2023 1840 004a 0049 2dd0 0120 0870 0021 0520')
    image.code(0x600, '0049 90b5 0878 004a 004b 004c 9f18 0028 25d0 0020 0870 00f000f8 00f000f8 0049 ff23 8a89 0133 9a43 8a81 8a89 0968 0a80'
               '0028 01d1 00f000f8 221c 0121 0520 00f000f8 b879 0228 03d0 1b28 01d0 8f20 13e0 0a21 0120 00f000f8 90bc 08bc 1847'
               '0120 0870 0021 221c 0520 00f000f8 b879 0228 f2d0 1b28 f0d0 8e20')
    image.code(0x500, f'{pin:02x}20 00b5 00f000f8 5120 00f000f8 0121 {pin:02x}20 004a 00f000f8 08bc 1847')
    image.literal(0x200, 0x300, DESCRIPTOR)
    image.literal(image.index(bytes.fromhex('085c8300')) - 2, 0x304, TABLE + 0x19)
    image.literal(0x400, 0x480, slide_descriptor)
    image.literal(0x40A, 0x484, 0x601)
    image.literal(0x40C, 0x488, 0x01003000)
    image.literal(0x600, 0x700, flag)
    image.literal(0x60A, 0x704, handler)
    image.literal(0x512, 0x580, release)
    image[TABLE:TABLE + 25] = keys
    for bit, row in enumerate(rows):
        image[TABLE + 0x19 + (31 ^ 1 << bit)] = row
    words = [0x03000720, status, 0x0300072C, 0, 0x03000724, 0x03000724, 0x03000730, 0, 0x03000728, 0x03000728, 0x03000734, 0, 0, sense]
    struct.pack_into('<14I', image, 0xA00, *words)
    struct.pack_into('<5I', image, 0x1000, 0xA00, DESCRIPTOR, 0x40, DESCRIPTOR + 0x40, 0x100)
    return bytes(image)


def _config(**changes):
    return SimpleNamespace(**{**dict(load_address=0, board_status_input=None), **changes})


class SlideFiveRowTests(unittest.TestCase):
    def test_wiring_and_key_mapping(self):
        value, profile = slide_five_row_property(_image(), _config())
        self.assertEqual(value, PROPERTY)
        owner = SimpleNamespace(matrix_input_profile=profile)
        for bit, event in {2: 0x52, 3: 0x50, 11: 0x31, 20: 0x2a, 21: 0x30, 22: 0x23}.items():
            cell = KEYS.index(event)
            self.assertEqual(_evidenced_matrix_position(owner, bit, None), (event, cell % 5, cell // 5))
            self.assertEqual(profile['single_key_column_sense'][cell // 5], 31 ^ 1 << ROWS.index(cell // 5))

    def test_end_key_and_slide_share_the_status_port(self):
        _, profile = slide_five_row_property(_image(), _config())
        owner = TransportInput()
        owner.config = _config(board_status_input=BoardStatusInput(*profile['board_pins']))
        owner.matrix_input_profile = profile
        self.assertEqual(owner._board_input_profile(), BoardStatusInput(0x03000720, 0x38, 0x38))
        self.assertEqual(profile['fold_mask'], 0x20)
        self.assertEqual(owner._status_key_mask(7), 8)

    def test_other_wiring_is_rejected(self):
        for changes in ({'keys': KEYS[:-1] + b'*'}, {'keys': KEYS[:-1] + b'\x99'}, {'rows': (0, 1, 2, 3, 3)}, {'slide_descriptor': 0x01003000},
                        {'sense': 0x03000728}, {'status': 0x03000724}, {'release': 0x740}, {'pin': 4}, {'flag': 0x01003004}, {'handler': 0x641}):
            with self.subTest(changes):
                self.assertEqual(slide_five_row_property(_image(**changes), _config()), (None, None))
        for image in (_image()[:0x240], _image()[:0x900], b'', None):
            self.assertEqual(slide_five_row_property(image, _config()), (None, None))
        self.assertEqual(slide_five_row_property(_image(), _config(load_address=0x100)), (None, None))
        self.assertEqual(slide_five_row_property(_image(), _config(board_status_input=BoardStatusInput(0x03000720, 1, 1))), (None, None))


if __name__ == '__main__':
    unittest.main()
