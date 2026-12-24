"""Six-row scanner that polls its own end key and two pulled-up contacts."""
import hashlib
import struct
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from msm5xxx_emulator.detection.registry import device_domain
from test_legacy_keypad import branch, literal

keypad = device_domain('input.legacy_keypad')
ENTRY, POOL, CONTACTS, TABLE, STATE = 0x200, 0x330, 0x400, 0x600, 0x01000480
EVENTS = bytes((0x54, 0x55, 0, 0, 0x50, 0x77, 0x73, 0x71)) + b'369#' + bytes((0x72, 0x74)) + b'2580' + bytes((0x76, 0x70)) + b'147*'


def fixture():
    image = bytearray(0x700)
    size = keypad._POLL_SIZE
    image[ENTRY:ENTRY + size] = bytes((i * 17 + 31) & 255 for i in range(size))
    image[ENTRY + 0xBE:ENTRY + 0xBE + len(keypad._POLL_ANCHOR)] = keypad._POLL_ANCHOR
    for offset in keypad._POLL_CALLS:
        branch(image, ENTRY + offset, 0x680 if offset in (0x7A, 0xB2, 0xFC) else 0x690 if offset in (0x92, 0xD8, 0x114) else 0x6A0)
    values = {0x18: 0x03000680, 0x96: 0x03000680, 0xDC: 0x03000680, 0x7E: 0x01000060, 0xB6: 0x01000060,
              0x100: 0x01000060, 0xE8: TABLE + 24, 0xF2: TABLE}
    for index, (offset, register) in enumerate(keypad._POLL_LITERALS):
        literal(image, ENTRY + offset, register, POOL + 4 * index, values.get(offset, 0x03000660))
    literal(image, ENTRY - 0x5A, 7, POOL + 0x40, STATE)
    image[ENTRY - 0x3E:ENTRY - 0x38] = bytes.fromhex('b97d002913d1')
    literal(image, CONTACTS, 7, CONTACTS + 0x100, STATE)
    literal(image, CONTACTS + 8, 4, CONTACTS + 0x104, 0x03000680)
    literal(image, CONTACTS + 0x84, 4, CONTACTS + 0x104, 0x03000680)
    image[CONTACTS + 10:CONTACTS + 0x22] = bytes.fromhex('207ac007c00f01d1012000e000200406240e387c844230d0')
    image[CONTACTS + 0x22:CONTACTS + 0x24] = bytes.fromhex('3c74')
    image[CONTACTS + 0x86:CONTACTS + 0xA0] = bytes.fromhex('207a02231840022801d1012000e000200406240eb87d844232d0')
    image[CONTACTS + 0xA0:CONTACTS + 0xA2] = bytes.fromhex('bc75')
    image[TABLE:TABLE + 24] = EVENTS
    for column, sense in enumerate((14, 13, 11, 7)):
        image[TABLE + 24 + sense] = column
    return image


def digest(image):
    code = bytearray(image[ENTRY:ENTRY + keypad._POLL_SIZE])
    for offset in keypad._POLL_CALLS:
        code[offset:offset + 4] = bytes(4)
    for offset, _ in keypad._POLL_LITERALS:
        code[offset:offset + 2] = bytes(2)
    return hashlib.sha256(code).hexdigest()


class PolledKeypadTests(unittest.TestCase):
    def setUp(self):
        self.image = fixture()
        patcher = patch.object(keypad, '_POLL_HASH', digest(self.image))
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_wiring_contacts_and_keys(self):
        profile = keypad.find_legacy_six_row_keypad(bytes(self.image))
        self.assertEqual((profile['register'], profile['row_output'], profile['rows'], profile['columns']),
                         (0x03000694, 0x03000660, 6, 4))
        self.assertEqual(profile['released_contacts'], (0x03000688, 3, 3))
        self.assertEqual((profile['sideband_input']['mask'], profile['sideband_input']['event']), (0x10, 0x51))
        positions = device_domain('input.selection').direct_matrix_positions(profile)
        self.assertEqual(positions[11], (ord('1'), 2, 3))
        self.assertEqual(positions[3], (0x50, 4, 0))
        self.assertEqual(positions[9], (0x73, 0, 1))
        owner = SimpleNamespace(matrix_input_profile=profile, matrix_input_sideband_producer=profile['sideband_input'])
        producer = device_domain('input.event_projection')._sideband_input_producer
        self.assertEqual(producer(owner, 7, None), profile['sideband_input'])
        self.assertIsNone(producer(owner, 3, None))

    def test_every_link_is_required(self):
        for at in (ENTRY, POOL, POOL + 4, POOL + 4 * 5, POOL + 4 * 11, POOL + 0x40, ENTRY - 0x3E, ENTRY - 0x39,
                   ENTRY + 0x7C, CONTACTS + 0x0A, CONTACTS + 0x22, CONTACTS + 0x86, CONTACTS + 0xA0, CONTACTS + 0x100,
                   CONTACTS + 0x104, TABLE + 8, TABLE + 24 + 14):
            changed = bytearray(self.image)
            changed[at] ^= 1
            with self.subTest(at=hex(at)):
                self.assertIsNone(keypad.find_legacy_six_row_keypad(bytes(changed)))

    def test_truncated_images(self):
        for size in (0, ENTRY + 0xC8, CONTACTS + 0x90, TABLE + 30):
            self.assertIsNone(keypad.find_legacy_six_row_keypad(bytes(self.image[:size])))


if __name__ == '__main__':
    unittest.main()
