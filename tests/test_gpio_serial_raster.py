"""Synthetic writer, sender and pin table of the three-wire outside panel."""
from __future__ import annotations

import struct
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from msm5xxx_emulator.detection.devices.display import gpio_serial_raster as detector
from msm5xxx_emulator.detection.registry import device_domain
from msm5xxx_emulator.devices.display.secondary_gpio_raster import SecondaryGpioRaster
from test_external_devices import _thumb_bl

WRITER, VENEER, IRAM, OFFSET, PINS, TABLE = 0x800, 0xA00, 0x2000, 0x1200, 0x01800100, 0x300
CODE = bytes.fromhex(
    '4048f0b5007e002800d177e03e4f002200204400211c002c00da0734e41032236343db199c180e1c0029237804da7642'
    '7607760f764201e07607760f0325b540ab4323703023314e43439b199b5c012b03d123782b43191c2170013000060'
    '00e6028d6db01321206120e302ad0db0021522000f000f80021542000f000f800f000f8234a02239189194391819189'
    '13681980918b402319439183918b13691980151c918d01235b0299439185918d126a1180002801d100f000f800240026'
    '32207043c019005d00f000f801363606360e202ef4db01342406240e322ceedb')


def firmware(*, change=None, size=0x1400, target=0x03800000 + OFFSET, pins=PINS, ports=None):
    image = bytearray(0x4000)
    code = bytearray(CODE)
    send = detector._WRITER.match(bytes(code))
    struct.pack_into('<2H', code, send.start('send'), *_thumb_bl(WRITER + send.start('send'), VENEER))
    image[WRITER:WRITER + len(code)] = code
    load = WRITER + send.start('pins')
    pool = (load + 4 & ~3) + image[load] * 4
    struct.pack_into('<I', image, pool, PINS)
    image[VENEER:VENEER + 12] = detector._VENEER + struct.pack('<I', target)
    struct.pack_into('<3I', image, 0x100, IRAM, 0x03800000, size)
    body = IRAM + OFFSET
    image[body:body + len(detector._SENDER)] = detector._SENDER
    struct.pack_into('<I', image, body + 0x10, 0xE51F3000 | 0x18 + 0x40)
    struct.pack_into('<I', image, body - 0x40, pins)
    for at, port in zip((0, 0x10, 0x20), ports or (0x03000720, 0x03000724, 0x03000728)):
        struct.pack_into('<I', image, TABLE + at, port)
    if change is not None:
        image[change] ^= 1
    return bytes(image)


def detect(image):
    with patch.object(detector, '_descriptor_mmio_provenance',
                      side_effect=lambda _, pins: {'source': TABLE} if pins == PINS else None):
        return detector.find_gpio_serial_raster(image)


class GpioSerialRasterTests(unittest.TestCase):
    def test_writer_sender_and_table_give_the_pins(self):
        self.assertEqual(detect(firmware()), (0x200, 2, 0x400))

    def test_incomplete_evidence_is_rejected(self):
        body = IRAM + OFFSET
        for changes in ({'change': WRITER + 0x60}, {'change': VENEER}, {'change': body + 0x30}, {'change': body + 0x13},
                        {'size': 0x1200}, {'target': 0x03900000}, {'pins': PINS + 4},
                        {'ports': (0x03000720, 0x03000728, 0x03000724)}):
            with self.subTest(changes):
                self.assertIsNone(detect(firmware(**changes)))
        for end in (0, WRITER + 8, WRITER + len(CODE), body + 0x20):
            self.assertIsNone(detect(firmware()[:end]))

    def test_property_and_width_follow_the_evidence(self):
        domain = device_domain('display.secondary_gpio_raster')
        config = SimpleNamespace(ram_base=0x01800000, ram_size=0x800000)
        with patch.object(detector, '_descriptor_mmio_provenance', return_value={'source': TABLE}):
            self.assertEqual(domain.loaded_property(firmware(), firmware(), config, False),
                             ('gpio-serial-raster=200:2:400', 96))
            self.assertIsNone(domain.loaded_property(firmware(), firmware(), config, True))
            self.assertIsNone(domain.loaded_property(bytes(0x4000), bytes(0x4000), config, False))

    def test_panel_width_sets_the_frame(self):
        panel = SecondaryGpioRaster(96)
        payload = bytearray(1600)
        payload[47 * 32 + 23] = 0xc0
        bits = [value >> bit & 1 for value in payload for bit in range(7, -1, -1)]
        for index, bit in enumerate(bits):
            panel.write(panel.port, 2, bit | (0 if index else 0x8000) | (0x4000 if index == len(bits) - 1 else 0))
        self.assertEqual((panel.width, len(panel.frame), panel.committed), (96, 96 * 48 * 3, True))
        self.assertEqual(panel.frame[-3:], b'\0\0\0')
        self.assertEqual(panel.frame.count(0), 3)


if __name__ == '__main__':
    unittest.main()
