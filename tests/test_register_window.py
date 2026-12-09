"""Synthetic writer and blits for the packed-register LCD."""
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from msm5xxx_emulator.detection.devices.display.register_window_writer import (
    has_register_window_writer, register_window_geometry)
from msm5xxx_emulator.devices.display.register_window import RegisterWindow
from msm5xxx_emulator.devices.display.source_plan import apply_source_plan
from msm5xxx_emulator.detection.devices.display.source_writers import machine_plan


def firmware(select=10):
    writer = bytes.fromhex('000208430121490608807047')
    prelude = bytes.fromhex('90b50f1c1c1c0106090e')
    setter = bytearray()
    for register in (8, 9, select, 11):
        setter += bytes((register, 0x20))
        at = len(writer) + len(prelude) + len(setter)
        offset = -(at + 4) >> 1
        setter += (0xf000 | offset >> 11 & 0x7ff).to_bytes(2, 'little')
        setter += (0xf800 | offset & 0x7ff).to_bytes(2, 'little')
        if register != 11:
            setter += bytes.fromhex('11061106')
    setter += bytes.fromhex('10210520')
    at = len(writer) + len(prelude) + len(setter)
    offset = -(at + 4) >> 1
    setter += (0xf000 | offset >> 11 & 0x7ff).to_bytes(2, 'little')
    setter += (0xf800 | offset & 0x7ff).to_bytes(2, 'little')
    result = bytearray(writer + prelude + setter)
    call_at = len(result)
    offset = (len(writer) - call_at - 4) >> 1
    result += (0xf000 | offset >> 11 & 0x7ff).to_bytes(2, 'little')
    result += (0xf800 | offset & 0x7ff).to_bytes(2, 'little')
    result += bytes.fromhex('211c381c000000000048cd21490140184178002902d1')
    result += bytes((160, 0x21, 0x61, 0x43, 1, 0xe0, 192, 0x21, 0x61, 0x43, 0xc9, 0x19))
    result += bytes((120, 0x20)) + bytes.fromhex('000201225206002151800138fcd15180')
    at = len(result)
    offset = -(at + 4) >> 1
    result += (0xf000 | offset >> 11 & 0x7ff).to_bytes(2, 'little')
    result += (0xf800 | offset & 0x7ff).to_bytes(2, 'little')
    return bytes(result)


def command(panel, *values):
    for value in values:
        panel.write(0x02000000, 2, value)


class RegisterWindowTests(unittest.TestCase):
    def test_writer_and_window_setter_are_both_required(self):
        self.assertTrue(has_register_window_writer(firmware()))
        self.assertFalse(has_register_window_writer(firmware(select=12)))
        self.assertFalse(has_register_window_writer(firmware()[len(bytes.fromhex("000208430121490608807047")): ]))
        for offset in (24, 34, 44, 54, 62):
            unrelated = bytearray(firmware())
            unrelated[offset:offset + 4] = bytes(4)
            self.assertFalse(has_register_window_writer(bytes(unrelated)))

    def test_setter_calls_must_share_one_writer(self):
        data = bytearray(firmware())
        writer = bytes.fromhex('000208430121490608807047')
        other = len(data)
        data += writer
        at = 34
        offset = (other - at - 4) >> 1
        data[at:at + 4] = ((0xf000 | offset >> 11 & 0x7ff).to_bytes(2, 'little')
                           + (0xf800 | offset & 0x7ff).to_bytes(2, 'little'))
        self.assertFalse(has_register_window_writer(bytes(data)))

    def test_geometry_requires_linked_blitter_and_clear(self):
        data = firmware()
        self.assertEqual(register_window_geometry(data), (160, 192))
        unrelated = bytearray(data)
        unrelated[-22] = 121
        self.assertIsNone(register_window_geometry(bytes(unrelated)))
        unrelated = bytearray(data)
        unrelated[66:70] = bytes(4)
        self.assertIsNone(register_window_geometry(bytes(unrelated)))
        unrelated = bytearray(data)
        at, other = len(unrelated) - 4, len(unrelated)
        unrelated += bytes.fromhex('000208430121490608807047')
        offset = (other - at - 4) >> 1
        unrelated[at:at + 4] = ((0xf000 | offset >> 11 & 0x7ff).to_bytes(2, 'little')
                                + (0xf800 | offset & 0x7ff).to_bytes(2, 'little'))
        self.assertIsNone(register_window_geometry(bytes(unrelated)))

    def test_geometry_reaches_the_runtime_panel(self):
        data = firmware().ljust(0x80000, b'\0')
        config = SimpleNamespace(image_kind='firmware', load_address=0, image_offset=0,
                                 entry=0, missing_overlays=[], ram_bootstrap_profile=None,
                                 display_geometry_source='auto-default')
        with patch('msm5xxx_emulator.detection.devices.display.source_writers.find_indexed28', return_value=None), \
             patch('msm5xxx_emulator.detection.devices.display.source_writers.find_indexed20', return_value=None), \
             patch('msm5xxx_emulator.detection.devices.display.source_writers.find_indexed28_boot', return_value=None):
            plan = machine_plan(data, data, config)
        decoder = SimpleNamespace()
        apply_source_plan(decoder, plan)
        self.assertEqual((decoder._lcd_b0_source_page.width,
                          decoder._lcd_b0_source_page.height), (160, 192))

    def test_window_blit_stays_in_its_rows(self):
        panel = RegisterWindow(176, 240)
        command(panel, 0x800, 0x9af, 0xa00, 0xb11, 0x510, 0x600, 0x700)
        frames = [panel.write(0x02000002, 2, 0xffff)[1] for _ in range(176 * 18 * 2)]
        self.assertEqual(sum(frame is not None for frame in frames), 2)
        self.assertEqual(frames[-1].count(255), 176 * 18 * 3)
        # Window off: the whole programmed GRAM.
        command(panel, 0x500, 0x600, 0x700)
        frames = [panel.write(0x02000002, 2, 0)[1] for _ in range(176 * 240)]
        self.assertEqual(frames[-1], bytes(176 * 240 * 3))


if __name__ == '__main__':
    unittest.main()
