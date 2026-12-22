"""Synthetic LCD-aperture clear-loop geometry checks."""
import struct
import unittest
from types import SimpleNamespace

from msm5xxx_emulator.detection.devices.display.aperture_clear import (
    find_aperture_clear_geometry)
from msm5xxx_emulator.detection.devices.display.configuration import bind_geometry


# Thumb clear loop: base 0x02000000 (movs r2,#1; lsls r2,#0x19), data port
# base+2, inner cmp #(W-1), outer cmp #(H-1).
def loop(width, height):
    return struct.pack(
        '<11H',
        0x2201, 0x0652, 0x2300, 0x2000, 0x8053, 0x3001,
        0x2800 | (width - 1), 0xddfb,
        0x3101, 0x2900 | (height - 1), 0xddf7)


def fixture(width=128, height=160, pad=0x100):
    return bytes(pad) + loop(width, height)


class ApertureClearGeometryTests(unittest.TestCase):
    def test_reads_width_and_height_from_immediates(self):
        self.assertEqual(find_aperture_clear_geometry(fixture()), (128, 160))
        self.assertEqual(find_aperture_clear_geometry(fixture(96, 128)), (96, 128))

    def test_bind_geometry_and_override(self):
        image = fixture()
        config = SimpleNamespace(load_address=0, image_kind='firmware',
                                 display_geometry_source='auto-default',
                                 width=176, height=220)
        bind_geometry(config, image)
        self.assertEqual((config.width, config.height), (128, 160))
        self.assertEqual(config.display_geometry_source, 'source-aperture-clear')
        # An explicit override is never overwritten.
        config.display_geometry_source = 'override'
        config.width, config.height = 96, 64
        bind_geometry(config, image)
        self.assertEqual((config.width, config.height), (96, 64))

    def test_fixed_bytes_must_match(self):
        image = fixture()
        # Every byte of the signature except the two immediates (offsets 12,
        # 18) is fixed; flipping any of them must drop the match.
        for byte in range(22):
            if byte in (12, 18):
                continue
            with self.subTest(byte=byte):
                bad = bytearray(image)
                bad[0x100 + byte] ^= 1
                self.assertIsNone(find_aperture_clear_geometry(bytes(bad)))

    def test_odd_alignment_rejected(self):
        self.assertIsNone(find_aperture_clear_geometry(fixture(pad=0x101)))

    def test_truncated_and_unrelated(self):
        self.assertIsNone(find_aperture_clear_geometry(fixture()[:0x100 + 10]))
        self.assertIsNone(find_aperture_clear_geometry(bytes(0x80)))
        self.assertIsNone(find_aperture_clear_geometry(b''))
        self.assertIsNone(find_aperture_clear_geometry(None))

    def test_conflicting_matches_rejected(self):
        self.assertIsNone(
            find_aperture_clear_geometry(fixture(128, 160) + loop(120, 140)))
        # A duplicate of the same geometry is still accepted.
        self.assertEqual(
            find_aperture_clear_geometry(fixture(128, 160) + bytes(4) + loop(128, 160)),
            (128, 160))


if __name__ == '__main__':
    unittest.main()
