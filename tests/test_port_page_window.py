"""Synthetic writers of a window panel and a page panel on separate chip selects."""
import unittest
from types import SimpleNamespace

from msm5xxx_emulator.detection.devices.display.port_page_window import find_port_page_window
from msm5xxx_emulator.detection.devices.display.source_writers import machine_plan
from msm5xxx_emulator.devices.display.mode_page_window import PortPageWindow
from msm5xxx_emulator.devices.display.source_plan import apply_source_plan
from thumb_image import ThumbImage

MAIN, SUB = 0x02000000, 0x02C00000


def _image(*, width=0x80, right=0x7F, height=0xA0, count=5, last=7, stride=0x84, columns=0x84, pages=8, twice=False):
    image = ThumbImage(0x1000)
    for at in (0x100, 0x500) if twice else (0x100,):
        image.code(at, f'f0b4 {right:02x}26 9f25 {width:02x}21 {height:02x}22 1048 42238f04 0068'
                   '3b7060233b704d233b7000243c704e233b703c704f233b703e7050233b703d7020233b703c703c70'
                   '0023 0be0 0025 04e0 6e00865b7e8001358d42 f8db ff3001300133 9342 f1db 42233b703c70f0bc7047')
    image.code(0x200, f'4020c104087000220a70412008700a7020200870 054a 00204a800130 {count:02x}23 1b03 9842f9db7047')
    image.code(0x300, f'f0b4 {last:02x}27 002400220b25ad05b91ab02319432970102129702c700021 {stride:02x}26'
               f'56437318c35cab7001310906090e {columns:02x}29 f5db 01321206120e {pages:02x}2a eadb f0bc7047')
    return bytes(image)


def _config(**changes):
    values = dict(image_kind='firmware', load_address=0, image_offset=0, entry=0, missing_overlays=[],
                  ram_bootstrap_profile=None, display_geometry_source='auto-default', width=176, height=220)
    return SimpleNamespace(**{**values, **changes})


class PortPageWindowTests(unittest.TestCase):
    def test_writers_select_the_panel_pair(self):
        image = _image()
        profile = find_port_page_window(image)
        self.assertEqual((profile['width'], profile['height'], profile['outside']), (128, 160, (132, 8, 0)))
        plan = machine_plan(image, image, _config())
        capability, = plan.capabilities
        self.assertEqual([(claim.start, claim.end) for claim in capability.claims], [(MAIN, MAIN + 4), (SUB, SUB + 3)])
        decoder = SimpleNamespace()
        apply_source_plan(decoder, plan)
        self.assertIsInstance(decoder._lcd_b0_source_page, PortPageWindow)

    def test_disagreeing_evidence_is_rejected(self):
        for changes in ({'width': 0x40}, {'right': 0x7E}, {'height': 0x90}, {'count': 4}, {'last': 6}, {'stride': 0x80},
                        {'columns': 0x85, 'stride': 0x85}, {'pages': 9, 'last': 8}, {'twice': True}):
            with self.subTest(changes):
                self.assertIsNone(find_port_page_window(_image(**changes)))
        for image in (_image()[:0x320], _image()[:0x180], b'', None):
            self.assertIsNone(find_port_page_window(image))

    def test_loaded_image_must_agree(self):
        image = _image()
        changed = image[:0x102] + b'\xff' + image[0x103:]
        self.assertFalse(machine_plan(image, changed, _config()).capabilities)

    def test_ports_separate_commands_from_data(self):
        model = PortPageWindow(4, 3, 4, 2, 0)
        for value in (0x20, 0, 0):
            self.assertEqual(model.write(MAIN, 1, value), (True, None))
        self.assertEqual((model.x, model.y), (0, 0))
        frame = None
        for _ in range(12):
            frame = model.write(MAIN + 2, 2, 0xF800)[1] or frame
        self.assertEqual(frame, b'\xff\0\0' * 12)
        for value in (0xB1, 0x10, 0x00):
            model.write(SUB, 1, value)
        self.assertFalse(model.secondary_snapshot()['qualified'])
        model.write(SUB + 2, 1, 1)
        snapshot = model.secondary_snapshot()
        self.assertEqual((snapshot['width'], snapshot['height'], snapshot['frame'].count(b'\0\0\0')), (4, 16, 1))

    def test_other_widths_and_ports_draw_nothing(self):
        model = PortPageWindow(4, 3, 4, 2, 0)
        model.write(MAIN + 2, 1, 0xFF)
        model.write(SUB + 2, 2, 0xFFFF)
        self.assertFalse(any(model.rgb) or any(model.memory))
        for address in (MAIN + 1, MAIN + 4, 0x02400000):
            self.assertEqual(model.write(address, 1, 0), (False, None))


if __name__ == '__main__':
    unittest.main()
