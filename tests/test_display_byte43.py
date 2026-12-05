"""Source admission and byte-exact retained 43/42 RGB565 windows."""
import unittest
from types import SimpleNamespace

from corpus import firmware_path
from msm5xxx_emulator.detection.devices.display.byte43 import INIT_COMMANDS, find_byte43_profile
from msm5xxx_emulator.detection.devices.display.binding import bind_legacy
from msm5xxx_emulator.devices.display.legacy_panel import LegacyPanel


class Byte43Tests(unittest.TestCase):
    def test_source_bundle_and_loaded_guards_without_image_identity(self):
        image = firmware_path('incoming-msm5xxx-all-manufacturers-20260726/LG',
            'VX3400/T34VZV02 [Memory Dump]/T34VZV02.bin').read_bytes()
        cfg = SimpleNamespace(image_kind='firmware', load_address=0, image_offset=0,
            entry=0, flash_size=len(image), ram_base=0x14000000, ram_size=0x400000,
            width=128, height=128, display_geometry_source='auto-default')
        profile = find_byte43_profile(image, cfg.ram_base, cfg.ram_size)
        self.assertIsNotNone(profile)
        self.assertEqual(bind_legacy(image, image, cfg), 'byte43')
        port_pool = next(at for at, value in profile['literals'] if value == 0x1c000080)
        offsets = [at + 0x10 for at, size, digest in profile['code']]
        offsets += [port_pool, profile['code'][-1][0] + 0x52 + 2,
                    profile['code'][-1][0] + 0x40 + 2]
        for at in offsets:
            with self.subTest(at=hex(at)):
                changed = bytearray(image); changed[at] ^= 1
                self.assertIsNone(bind_legacy(image, bytes(changed), cfg))
        changed = bytearray(image); changed[0x700000] ^= 1
        self.assertEqual(bind_legacy(image, bytes(changed), cfg), 'byte43')
        self.assertIsNone(find_byte43_profile(image, cfg.ram_base, 0x1000))
        self.assertIsNone(find_byte43_profile(bytes(1024), cfg.ram_base, cfg.ram_size))

    def test_full_raster_byte_order_offsets_retention_and_invalid_transfers(self):
        panel = LegacyPanel('byte43')
        def commands(values):
            for value in values:
                panel.write(panel.port, 1, value)
        def window(x0=2, x1=129, y0=2, y1=129):
            commands((0x43, x0, x1, 0x42, y0, y1))
        def pixel(word):
            panel.write(panel.port + 2, 1, word >> 8)
            panel.write(panel.port + 2, 1, word & 255)
        commands(INIT_COMMANDS)
        window(); panel.write(panel.port + 2, 1, 0xff)
        window()  # An interrupted byte pair cannot complete a raster.
        self.assertFalse(panel.qualified)
        for index in range(128 * 128 - 1):
            pixel(0xf800 if index == 0 else 0x07e0 if index == 1 else 0xffff)
        self.assertEqual(panel.sequence, 0)
        pixel(0x001f)
        self.assertEqual(panel.sequence, 1)
        self.assertEqual(panel.frame[:6], b'\xff\0\0\0\xff\0')
        self.assertEqual(panel.frame[-3:], b'\0\0\xff')
        window(3, 3, 3, 3); pixel(0x001f)
        self.assertEqual(panel.frame[(128 + 1) * 3:(128 + 1) * 3 + 3], b'\0\0\xff')
        saved, sequence = panel.frame, panel.sequence
        commands((0xe2, 0x48, 0x40))  # Unclassified later traffic retains the primary raster.
        self.assertEqual((panel.frame, panel.sequence), (saved, sequence))
        panel.write(panel.port + 2, 2, 0xffff)
        self.assertEqual((panel.frame, panel.sequence), (saved, sequence))
        commands(INIT_COMMANDS); window(3, 3, 3, 3); pixel(0xf800)
        self.assertEqual((panel.frame, panel.sequence), (saved, sequence))
        commands((0x10, 2))
        self.assertEqual(panel.rejection, 'unsupported-pixel-or-entry-mode')
