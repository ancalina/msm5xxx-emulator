"""Boot-block EFS driver evidence, synthetic data."""
import struct
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from msm5xxx_emulator.detection.devices.storage import sharp_intel
from test_external_devices import ldr_literal, put32

PROBE, DESCRIPTOR, METHOD = 0x100, 0x400, 0x800
TABLE_COPY, TABLE, ROOT = 0x700, 0x01000100, 0x01002000


def _image(*, ident=0x00E100B0, first_main=8, words=0x100000, method=METHOD | 1):
    image = bytearray(0x1000)
    image[PROBE:PROBE + len(sharp_intel._BOOT_BLOCK_PROBE)] = sharp_intel._BOOT_BLOCK_PROBE
    for offset, register, pool, value in ((2, 0, 0x148, DESCRIPTOR + 0x80), (4, 1, 0x14C, ROOT),
                                          (0x20, 0, 0x150, TABLE)):
        assert image[PROBE + offset:PROBE + offset + 2] == struct.pack(
            '<H', ldr_literal(register, PROBE + offset, pool))
        put32(image, pool, value)
    put32(image, TABLE_COPY, DESCRIPTOR, 0)
    put32(image, DESCRIPTOR + 4, 39, *[0x2000] * first_main, *[0x10000] * (39 - first_main))
    put32(image, DESCRIPTOR + 0xA4, ident, 0, 1, words, 0x100000, METHOD | 1, *[method] * 3, METHOD | 1, METHOD | 1)
    return bytes(image)


def _find(image, *, root=ROOT, flash_size=0x400000):
    layout = SimpleNamespace(data_source=TABLE_COPY, data_target=TABLE)
    with patch.object(sharp_intel, 'find_linker_layout', return_value=layout), \
         patch.object(sharp_intel, 'match_thumb_shape', side_effect=lambda _image, _entry, shape, **_: (
             {}, {offset: root for offset in shape[3]}, [])):
        return sharp_intel.sharp_boot_block_profile(image, flash_size)


class BootBlockDriverTests(unittest.TestCase):
    def test_geometry_comes_from_the_linked_descriptor(self):
        self.assertEqual(_find(_image())['geometry'], (0x200000, 0x200000, 0x2000, 0xB0, 0xE1))
        self.assertEqual(_find(_image(words=0x200000), flash_size=0x600000)['geometry'][0], 0x400000)

    def test_other_parts_and_unlinked_methods_are_rejected(self):
        for changes in ({'ident': 0x00B100B0}, {'first_main': 7}, {'words': 0x100800}, {'method': METHOD}):
            with self.subTest(changes):
                self.assertIsNone(_find(_image(**changes)))
        self.assertIsNone(_find(_image(), root=ROOT + 4))
        self.assertIsNone(_find(_image(), flash_size=0x200000))
        self.assertIsNone(_find(bytes(0x1000)))


if __name__ == '__main__':
    unittest.main()
