"""Synthetic writer and blits for the packed-register LCD."""
import unittest

from msm5xxx_emulator.detection.devices.display.register_window_writer import has_register_window_writer
from msm5xxx_emulator.devices.display.register_window import RegisterWindow


def firmware(select=10):
    writer = bytes.fromhex('000208430121490608807047')
    setter = bytearray()
    for register in (8, 9, select, 11):
        setter += bytes((register, 0x20))
        at = len(writer) + len(setter)
        offset = -(at + 4) >> 1
        setter += (0xf000 | offset >> 11 & 0x7ff).to_bytes(2, 'little')
        setter += (0xf800 | offset & 0x7ff).to_bytes(2, 'little')
        if register != 11:
            setter += bytes.fromhex('11061106')
    return writer + bytes(setter) + bytes.fromhex('10210520')


def command(panel, *values):
    for value in values:
        panel.write(0x02000000, 2, value)


class RegisterWindowTests(unittest.TestCase):
    def test_writer_and_window_setter_are_both_required(self):
        self.assertTrue(has_register_window_writer(firmware()))
        self.assertFalse(has_register_window_writer(firmware(select=12)))
        self.assertFalse(has_register_window_writer(firmware()[12:]))
        self.assertFalse(has_register_window_writer(bytes(256)))
        self.assertFalse(has_register_window_writer(firmware()[:-4]))

    def test_window_blit_stays_in_its_rows(self):
        panel = RegisterWindow()
        command(panel, 0x800, 0x9af, 0xa00, 0xb11, 0x510, 0x600, 0x700)
        frames = [panel.write(0x02000002, 2, 0xffff)[1] for _ in range(176 * 18 * 2)]
        self.assertEqual(sum(frame is not None for frame in frames), 2)
        self.assertEqual(frames[-1].count(255), 176 * 18 * 3)
        # Window off: the whole GRAM, of which only 220 rows are visible.
        command(panel, 0x500, 0x600, 0x700)
        frames = [panel.write(0x02000002, 2, 0)[1] for _ in range(176 * 240)]
        self.assertEqual(frames[-1], bytes(176 * 220 * 3))


if __name__ == '__main__':
    unittest.main()
