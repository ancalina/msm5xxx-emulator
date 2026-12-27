"""Synthetic MA5 driver whose port functions touch one byte and return."""
import struct
import unittest

from msm5xxx_emulator.detection.registry import device_domain
from test_legacy_keypad import branch, literal

find_ma5_readback_candidate = device_domain('audio.rules').find_ma5_readback_candidate

CHECK, READ, SELECT, EMPTY, WAIT, RESET, PORT = 0x1000, 0x1100, 0x1200, 0x1240, 0x1280, 0x1300, 0x1400
STATUS, WRITE, DATAREAD = PORT + 8, PORT + 0x10, PORT + 0x2E
CONTEXT = 0x01002000


def driver(port=0x29):
    """Return the driver for the port at `port` << 20."""
    image = bytearray(0x2000)

    def put(address, *values):
        for value in values:
            if isinstance(value, tuple):
                branch(image, address, value[0])
                address += 4
            else:
                struct.pack_into('<H', image, address, value)
                address += 2

    # Bounded default check of registers C0-CF and D0-DF.
    put(CHECK, 0xB590, 0x27C0)
    put(CHECK + 0x0A, (READ,))
    put(CHECK + 0x16, 0x2860, 0xD10C, 0x3701, 0x2FD0, 0xD3F3, 0x27D0, 0, (READ,))
    put(CHECK + 0x30, 0x283C, 0xD003)
    put(CHECK + 0x3E, 0x2FE0, 0xD3EF)
    # Packet reader: select 3, wait for room, send the address, wait, read.
    literal(image, READ + 4, 0, READ + 0x9C, CONTEXT)
    put(READ + 0x14, 0x2003, (SELECT,), (EMPTY,))
    for offset in (0x4A, 0x54, 0x5C, 0x68, 0x6E):
        put(READ + offset, (WRITE,))
    put(READ + 0x6C, 0x2080)
    put(READ + 0x72, 0x2040, (WAIT,))
    put(READ + 0x84, 0x2041, (SELECT,), (DATAREAD,))
    literal(image, SELECT, 2, SELECT + 0x2C, CONTEXT)
    put(SELECT + 0x1E, (PORT,))
    put(EMPTY + 4, (STATUS,))
    put(WAIT + 6, (STATUS,))
    # Ten reset attempts, each followed by the check.
    put(RESET - 0x12, 0x2004, (PORT,), 0x2080, (WRITE,), 0x2000, (WRITE,), (CHECK,))
    put(RESET + 8, 0x3401, 0x2C0A, 0xD3EF)
    r0, r1, r2 = (0x2000 | port, 0x0500), (0x2100 | port, 0x0509), (0x2200 | port, 0x0512)
    put(PORT, *r1, 0x7008, 0x4770, *r0, 0x7800, 0x4770, *r1, 0x7088, 0x4770,
        0x2900, 0xD007, *r2, 0xE002, 0x7803, 0x3001, 0x7093, 0x3901, 0xD2FA, 0x4770, *r0, 0x7880, 0x4770)
    return image


class LeafReadbackTests(unittest.TestCase):
    def test_leaf_ports_are_linked_to_the_reader(self):
        for port in (0x28, 0x29):
            found = find_ma5_readback_candidate(bytes(driver(port)))
            self.assertEqual(found['static_status'], 'candidate')
            self.assertEqual((found['base'], found['data_offset']), (port << 20, 2))
            self.assertEqual(found['structural_evidence']['transport_class'], 'alternate-leaf-reset-readback-v1')
            self.assertEqual(found['block_write_offsets'], [WRITE + 0x16])

    def test_changed_driver_is_rejected(self):
        # check bound, retry bound, wait target, select port, status access, block step, block branch, data read
        for at in (CHECK + 0x1C, RESET + 0xA, WAIT + 8, PORT, STATUS + 4, WRITE + 0x14, WRITE + 0x1A, DATAREAD + 4):
            image = driver()
            image[at] ^= 0x01
            with self.subTest(at=hex(at)):
                self.assertNotEqual(find_ma5_readback_candidate(bytes(image))['static_status'], 'candidate')

    def test_truncated_images_are_rejected(self):
        image = bytes(driver())
        for end in range(0, DATAREAD + 8, 0x3A):
            with self.subTest(end=end):
                self.assertNotEqual(find_ma5_readback_candidate(image[:end])['static_status'], 'candidate')


if __name__ == '__main__':
    unittest.main()
