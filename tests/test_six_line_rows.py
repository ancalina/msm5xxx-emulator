"""Synthetic polled scan whose sixth line sits on a second port."""
import struct
import unittest
from types import SimpleNamespace

from msm5xxx_emulator.core.config import BoardStatusInput
from msm5xxx_emulator.detection.devices.input.event_projection import _evidenced_matrix_position
from msm5xxx_emulator.detection.devices.input.status_port_rows import status_port_row_property
from msm5xxx_emulator.qemu.transport import TransportInput

NAMED = {0: 0x5b, 1: 0x54, 2: 0x52, 3: 0x50, 5: 0x53, 9: 0x55}
KEYS = bytes((*NAMED.values(), *b'0123456789*#', *range(0xc0, 0xcc)))
COLUMNS = (3, 0, 4, 1, 2)
PROPERTY = ('matrix-gpio-five-senses=3000694:3000660:1f:3000664:8,board-status-input=3000660:20:20,'
            'board-status-input-peer=300066c:8:8')


def image(keys=KEYS, columns=COLUMNS, drive=0x03000660, sense=0x03000660, port=0x03000660, lower=0x010273e6,
          end=0x6f, opened=0x83):
    data = bytearray(0x1000)

    def place(at, code, *literals):
        body = bytes.fromhex(code)
        data[at:at + len(body)] = body
        for index, (offset, register, value) in enumerate(literals):
            pool = at + (0x260 if at < 0x200 else 0x140) + index * 4
            struct.pack_into('<H', data, at + offset, 0x4800 | register << 8 | (pool - (at + offset + 4 & ~3)) // 4)
            struct.pack_into('<I', data, pool, value)

    place(0x180, f'0000 2078 8009 06d2 0048 007a 0028 00d1 00e0 {end:02x}27', (0, 4, port))
    place(0x200, '052c 21da 00000000 004b 1978 4909 4901 0122 a240 1206 120e 1f25 d243 2a40 1143 1970 1978 0000 2970 0028 01d1'
          + '00' * 8 + '0000 0823 1178 1943 1170 1178 2971 0028 1bd1 18e0'
          '00000000 004b 1f25 1978 2943 1970 1978 0000 2970 0028 01d1' + '00' * 8
          + '0000 0823 1178 9943 1170 1178 2971 0028 01d1 00000000'
          '0000 3031 0879 317a c006 c00e 0029 01d1 1821 0843 1f28 11d0 0000 0623 085c 1e39 5843 4018 075d'
          + '00' * 22 + '0134 2406 240e 062c',
          (0x24, 5, drive), (0x34, 2, 0x010273e6), (0x58, 5, drive), (0x68, 2, lower), (0x7e, 1, sense), (0x96, 1, 0x91e))
    place(0x600, '0000 0120 097b 0909 00d2 0020' + '00' * 60 + f'{opened:02x}20' + '00' * 26 + '8420', (0, 1, port))
    data[0x900:0x91e] = keys
    for column, pattern in zip(columns, (30, 29, 27, 23, 15)):
        data[0x91e + pattern] = column
    return bytes(data)


class SixLineRowTests(unittest.TestCase):
    def test_wiring_and_key_mapping(self):
        value, profile = status_port_row_property(image())
        self.assertEqual(value, PROPERTY)
        self.assertEqual(profile['fold_peer'], {'address': 0x0300066c, 'mask': 8, 'default': 8})
        owner = SimpleNamespace(matrix_input_profile=profile)
        for bit, event in {**NAMED, 21: 0x30, 11: 0x31, 20: 0x2a}.items():
            # The handset reads table[column value * 6 + drive line].
            cell = KEYS.index(event)
            self.assertEqual(_evidenced_matrix_position(owner, bit, None), (event, cell % 6, COLUMNS.index(cell // 6)))

    def test_host_controls_name_the_end_and_fold_pins(self):
        _, profile = status_port_row_property(image())
        host = TransportInput()
        host.matrix_input_profile = profile
        host.config = SimpleNamespace(board_status_input=BoardStatusInput(*profile['board_pins']))
        self.assertEqual((host._board_input_profile().address, host._board_input_profile().mask), (0x03000660, 0x20))
        self.assertEqual((host._board_peer_profile().address, host._board_peer_profile().mask), (0x0300066c, 8))
        self.assertEqual(host._status_key_mask(7), 0x20)
        # Scanners that read both contacts on the sense port name no board pin of their own.
        host.config.board_status_input = None
        self.assertEqual((host._board_input_profile().address, host._board_input_profile().mask), (0x03000694, 0x10))

    def test_function_keys_need_the_whole_set(self):
        value, profile = status_port_row_property(image(keys=b'\xcc' + KEYS[1:]))
        self.assertEqual(value, PROPERTY)
        self.assertEqual(profile['handset_key_events'], {})

    def test_other_wiring_is_rejected(self):
        for changes in ({'drive': 0x03000664}, {'sense': 0x03000664}, {'port': 0x03000664}, {'lower': 0x010273e4},
                        {'end': 0x6e}, {'opened': 0x82}, {'columns': (0, 1, 2, 3, 3)}):
            with self.subTest(changes):
                self.assertEqual(status_port_row_property(image(**changes)), (None, None))
        self.assertEqual(status_port_row_property(image() + image()), (None, None))
        for length in (0, 0x190, 0x260, 0x620, 0x910):
            self.assertEqual(status_port_row_property(image()[:length]), (None, None), length)


if __name__ == '__main__':
    unittest.main()
