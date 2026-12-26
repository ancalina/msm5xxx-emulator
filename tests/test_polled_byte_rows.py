"""Synthetic byte-port 4x6 keypad scan with a side key and a fold poll."""
import struct
from types import SimpleNamespace
import unittest

from msm5xxx_emulator.detection.devices.input import event_projection, polled_byte_rows
from msm5xxx_emulator.detection.devices.input.transport_projection import matrix_input_command, sideband_input_command
from thumb_fixtures import ThumbImage

SENSES = tuple(15 ^ 1 << bit for bit in range(4))
HELPER, SCAN, FOLD, TABLE = 0x100, 0x200, 0x600, 0x1000
STATE = 0x01000400
# firmware code order: four sense rows of six drive lines
CODES = (0x13F, 0x13D, 0x141, 0x13A, 0x142, 0x15E, 0x139, 0x137, 0x134, 0x131, 0x13E, 0x13C,
         0x12E, 0x136, 0x133, 0x130, 0x140, 0x12D, 0x138, 0x135, 0x132, 0x12F, 0x158, 0x12D)


def fixture(*, codes=CODES, rows=None, sense=0x03000690, lines=0x03000660, side=0x03000680, fold_port=0x03000660, fold_state=STATE):
    call = '00000000'
    if rows is None:
        rows = [0] * 16
        for row, value in enumerate(SENSES):
            rows[value] = row
    p = ThumbImage(0x2000)
    p.code(HELPER, '7047')
    p.code(SCAN, f'004d287d002873d100480421{call}ff272e37004c1023207918400126002802d1ff273c3758e00048007a800802d2ff275d3751e0',
           ((12, HELPER),), ((0, STATE), (8, 0x01000500), (0x14, sense), (0x28, side)))
    p.code(SCAN + 0x6C, f'0024{call}004a117889098901331ca340db439b069b0e194311701178004a1170002801d1{call}004800790007000f0f2808d0'
           '00490c2308563039584340186100475a04e0601c04062416062cd7db',
           ((2, HELPER), (0x26, HELPER)), ((6, 0x01000600), (0x1E, lines), (0x2A, sense), (0x36, TABLE + 0x30)))
    p.code(FOLD, '004a0126107b04231840042800d0002635062d0e0048407d8542', (), ((0, fold_port), (0x14, fold_state)))
    p.code(FOLD + 0x4A, f'0021004879734575{call}0604360cff20f630011c002d01d1ff21f731', ((8, HELPER),), ((2, fold_state),))
    struct.pack_into('<24H', p.data, TABLE, *codes)
    struct.pack_into('<16b', p.data, TABLE + 0x30, *rows)
    return bytes(p.data)


def config(**changes):
    return SimpleNamespace(**{'load_address': 0, 'board_status_input': None, **changes})


class PolledByteKeypadTests(unittest.TestCase):
    def test_property_and_key_positions(self):
        value, profile = polled_byte_rows.polled_byte_row_property(fixture(), config())
        self.assertEqual(value, 'matrix-gpio=3000694:3000660:3f:0:0:0:0:10,board-status-input=300066c:4:4,'
                                'board-status-input-peer=3000688:2:2')
        host = SimpleNamespace(matrix_input_profile=profile, matrix_input_sideband_producer=None)

        def packet(bit):
            return tuple(matrix_input_command(profile, event_projection._matrix_input_position(host, bit, None), True)[1:])
        senses = SENSES
        self.assertEqual(packet(11), (1, 3, senses[3]))     # '1'
        self.assertEqual(packet(21), (1, 0, senses[2]))     # '0'
        self.assertEqual(packet(3), (1, 4, senses[3]))      # send
        self.assertEqual(packet(5), (1, 5, senses[1]))      # OK
        self.assertEqual(packet(0), packet(4))
        end = event_projection._sideband_input_producer(host, 7, None)
        self.assertEqual(tuple(sideband_input_command(end, True)[1:]), (1, 0xFF, 0x10))

    def test_rejects_open_evidence(self):
        for changes in ({'load_address': 0x1000}, {'board_status_input': object()}):
            self.assertEqual(polled_byte_rows.polled_byte_row_property(fixture(), config(**changes)), (None, None))
        for changes in ({'codes': (0x12F,) + CODES[1:]}, {'rows': (0,) * 16}, {'sense': 0x03000680}, {'lines': 0x03000664},
                        {'side': 0x03000684}, {'fold_port': 0x03000680}, {'fold_state': STATE + 4}):
            with self.subTest(changes):
                self.assertIsNone(polled_byte_rows.find_polled_byte_keypad(fixture(**changes)))
        for size in (0, SCAN + 0x40, SCAN + 0x90, FOLD + 0x10, TABLE + 0x20):
            with self.subTest(size=size):
                self.assertIsNone(polled_byte_rows.find_polled_byte_keypad(fixture()[:size]))


if __name__ == '__main__':
    unittest.main()
