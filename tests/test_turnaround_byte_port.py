"""Synthetic accessors for a byte index/data port with a turnaround delay."""
import unittest

from msm5xxx_emulator.detection.devices.audio.rules.turnaround import find_turnaround_byte_port


def writer(port):
    return bytes.fromhex('90b5084c071c2068074980000858fff7e1ff0020206029200005') + bytes((7 | port << 6 & 0xC0, 0x70))


def reader(port):
    return bytes.fromhex('80b5074f07493868800008 58fff7ccff0120386029200005') + bytes((port << 6 & 0xC0, 0x78))


class TurnaroundBytePortTests(unittest.TestCase):
    def test_four_accessors_give_base_and_sites(self):
        parts = [writer(0), reader(0), writer(2), reader(2)]
        image = b''.join(part.ljust(0x40, bytes(1)) for part in parts)
        profile = find_turnaround_byte_port(image)
        self.assertEqual((profile['base'], profile['data_offset']), (0x02900000, 2))
        self.assertEqual({name: len(sites) for name, sites in profile['sites'].items()},
                         {'write_0': 1, 'write_2': 1, 'read_0': 1, 'read_2': 1})
        self.assertEqual(profile['sites']['write_2'], [0x80 + len(parts[2]) - 2])
        self.assertIsNone(find_turnaround_byte_port(image[:0xC0]))
        self.assertIsNone(find_turnaround_byte_port(image + writer(0)))


if __name__ == '__main__':
    unittest.main()
