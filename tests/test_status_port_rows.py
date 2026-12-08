"""Synthetic five-column scanner with end, folder and headset status pins."""
import struct
import unittest
from types import SimpleNamespace

from msm5xxx_emulator.detection.devices.input.event_projection import _evidenced_matrix_position
from msm5xxx_emulator.detection.devices.input.status_port_rows import status_port_row_property

# Synthetic column * 6 + row table: any layout that holds each event once.
KEYS = bytes((0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x2a, 0x30, 0x23,
              0x09, 0x54, 0x55, 0x85, 0x86, 0x9c)) + bytes(range(0xc0, 0xcc))

CODE = {
    0x100: '204c002760690088000a01d2512700e000000000616b201c0988',
    0x200: '004afc23918999430123ab401b061b0efc25db432b4019439181918912681180002801d100000000004a506b0088',
    0x280: '104a090e515c06231e3a594389180f5d',
    0x300: '0049012049690988490900d29120002f00d19220',
    0x340: '0049012648680088800a00d300267e20002f00d17f20',
}


def image(keys=KEYS, fold=True, status=0x03000724):
    data = bytearray(0x600)
    for at, code in CODE.items():
        data[at:at + len(code) // 2] = bytes.fromhex(code)
    if not fold:
        data[0x30c] = 0
    # literal pools of the two pc-relative loads
    struct.pack_into('<I', data, 0x184, 0x0171B184)
    struct.pack_into('<I', data, 0x2c4, 0x400 + 0x1e)
    data[0x400:0x41e] = keys
    ports = [0] * 14
    ports[:3] = 0x03000720, 0x03000720, 0x0300072c
    ports[4:6] = status, status
    ports[13] = 0x0300072c
    struct.pack_into('<14I', data, 0x500, *ports)
    return bytes(data)


class StatusPortRowTests(unittest.TestCase):
    def test_wiring_and_key_mapping(self):
        value, profile = status_port_row_property(image())
        self.assertTrue(value.startswith('matrix-halfword-five-wires=171b184:118:22c:3000720:fc:0:0,'))
        self.assertTrue(value.endswith('board-status-input=3000724:90:90,board-status-input-peer=3000721:2:2'))
        owner = SimpleNamespace(matrix_input_profile=profile)
        events = [_evidenced_matrix_position(owner, bit, None)[0] for bit in (11, 0, 1, 9, 4, 6, 5)]
        self.assertEqual(events, [0x31, 0x09, 0x54, 0x55, 0x85, 0x86, 0x9c])

    def test_needs_every_status_consumer_and_port(self):
        self.assertEqual(status_port_row_property(image(fold=False)), (None, None))
        self.assertEqual(status_port_row_property(image(status=0x01000724)), (None, None))
        for data in (bytes(0x600), image()[:0x119], image()[:0x420], image()[:0x530]):
            self.assertEqual(status_port_row_property(data), (None, None))


if __name__ == '__main__':
    unittest.main()
