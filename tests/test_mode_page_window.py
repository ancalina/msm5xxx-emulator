"""Synthetic writers and pixel behaviour of a window panel and a page panel on one mode port."""
import unittest
from types import SimpleNamespace

from msm5xxx_emulator.detection.devices.display.mode_page_window import find_mode_page_window
from msm5xxx_emulator.detection.devices.display.source_writers import machine_plan
from msm5xxx_emulator.devices.display.mode_page_window import ModePageWindow
from msm5xxx_emulator.devices.display.source_plan import apply_source_plan
from thumb_image import ThumbImage

COMMAND, PIXEL, SUB_COMMAND, SUB_DATA = 0x200, 0x220, 0x240, 0x260
MODE, MAIN, SUB = 0x02000000, 0x02000004, 0x0200000C


def _calls(image, at, parts, targets):
    """Lay out code parts with a call after each one that has a target."""
    for part, target in zip(parts, targets):
        at = image.code(at, part)
        if target is not None:
            image.call(at, target)
            at += 4
    return at


def _image(*, height=0xA0, count=5, columns=0x60, pages=8, origin=0x12, pixel=PIXEL, page_writer=SUB_COMMAND, boot_copy=True):
    image = ThumbImage(0x10000)
    image.code(COMMAND, '0021012252061180' '0049c978002901d18021084390807047')
    image.code(PIXEL, '01214a06118090807047')
    image.code(SUB_COMMAND, '002101225206117010737047')
    image.code(SUB_DATA, '01214a06117010737047')
    head = f'f0b5041c80180f1c013804d5404240064 00e404201e04006400e05042d0cf9180139{height:02x}20'.replace(' ', '')
    _calls(image, 0x300, (head, '0e04360c4d20', '201c', '4e20', '381c', '5020', '301c', '4f20', '281c', '2020', '201c', '381c'),
           (0x100, *[COMMAND] * 11))
    _calls(image, 0x400, ('90b5041c2020', '0020', '0020', '0027201c', f'01373f043f0c{count:02x}231b039f42f5db'),
           (COMMAND, COMMAND, COMMAND, pixel, None))
    for base in (0x500, 0x700) if boot_copy else (0x500,):
        _calls(image, base, (f'c000{origin:02x}3080b507063f0e38091030', '3807000f', '80bc08bc1847'), (SUB_COMMAND, SUB_COMMAND, None))
    _calls(image, 0x580, ('00b508281bd202a31b5c5b009f440000' + '0406080a0c0e1012'
                          + 'b7200ce0b6200ae0b52008e0b42006e0b32004e0b22002e0b12000e0b020',), (page_writer,))
    _calls(image, 0x600, ('797a002903d0', '002078722078', f'2078013428703 87a013501303872387a{columns:02x}28ebdbf8790130f871f879{pages:02x}28dedb'.replace(' ', '')),
           (0x500, SUB_DATA, None))
    return bytes(image)


def _config(**changes):
    values = dict(image_kind='firmware', load_address=0, image_offset=0, entry=0, missing_overlays=[],
                  ram_bootstrap_profile=None, display_geometry_source='auto-default', width=176, height=220)
    return SimpleNamespace(**{**values, **changes})


def _commands(model, *values):
    frames = [model.write(MODE, 2, 0)[1], *(model.write(MAIN, 2, value)[1] for value in values)]
    model.write(MODE, 2, 1)
    return [frame for frame in frames if frame is not None]


class ModePageWindowEvidenceTests(unittest.TestCase):
    def test_both_writers_select_the_panel_pair(self):
        image = _image()
        profile = find_mode_page_window(image)
        self.assertEqual((profile['width'], profile['height'], profile['secondary']), (128, 160, (96, 8, 18)))
        plan = machine_plan(image, image, _config())
        capability, = plan.capabilities
        self.assertEqual(dict(capability.parameters)['mode_page_window'], (128, 160, 96, 8, 18))
        self.assertEqual([(claim.start, claim.end) for claim in capability.claims],
                         [(MODE, MODE + 2), (MAIN, MAIN + 2), (SUB, SUB + 1)])
        decoder = SimpleNamespace(config=_config(displays=[]))
        apply_source_plan(decoder, plan)
        self.assertIsInstance(decoder._lcd_b0_source_page, ModePageWindow)
        main, outer = decoder.config.displays
        self.assertEqual((main.command_port, main.data_port), (MODE, MAIN))
        self.assertEqual((outer.width, outer.height, outer.command_port, outer.data_port, outer.x_origin),
                         (96, 64, MODE, SUB, 18))
        self.assertIsNotNone(find_mode_page_window(_image(boot_copy=False)))

    def test_disagreeing_evidence_is_rejected(self):
        for changes in ({'height': 0x90}, {'count': 6}, {'columns': 0x7F}, {'columns': 0}, {'pages': 9}, {'origin': 0x40},
                        {'pixel': SUB_DATA}, {'page_writer': COMMAND}):
            with self.subTest(changes):
                self.assertIsNone(find_mode_page_window(_image(**changes)))
        for image in (_image()[:0x620], _image()[:0x210], b'', None):
            self.assertIsNone(find_mode_page_window(image))

    def test_loaded_image_and_explicit_geometry_must_agree(self):
        image = _image()
        changed = image[:0x302] + b'\xff' + image[0x303:]
        self.assertFalse(machine_plan(image, changed, _config()).capabilities)
        self.assertFalse(machine_plan(image, image, _config(display_geometry_source='manual')).capabilities)


class ModePageWindowPanelTests(unittest.TestCase):
    def _model(self):
        return ModePageWindow(4, 3, 4, 2, 2)

    def test_cursor_takes_two_values_and_the_screen_wraps(self):
        model = self._model()
        _commands(model, 0x20, 2, 0)
        for colour in (0xF800, 0x07E0, 0x001F):
            self.assertIsNone(model.write(MAIN, 2, colour)[1])
        frame, = _commands(model, 0x20, 0, 0)
        self.assertEqual([frame[at:at + 3] for at in (6, 9, 12)], [b'\xff\0\0', b'\0\xff\0', b'\0\0\xff'])

    def test_window_applies_only_while_selected(self):
        model = self._model()
        _commands(model, 0x42, 0x40, 0x4D, 1, 0x4E, 1, 0x50, 2, 0x4F, 2, 0x20, 1, 1)
        for _ in range(3):
            self.assertIsNone(model.write(MAIN, 2, 0xFFFF)[1])
        frame = model.write(MAIN, 2, 0xFFFF)[1]
        self.assertEqual([at // 3 for at in range(0, 36, 3) if any(frame[at:at + 3])], [5, 6, 9, 10])
        _commands(model, 0x42, 0, 0x20, 0, 0)
        frames = [model.write(MAIN, 2, 0xFFFF)[1] for _ in range(12)]
        self.assertEqual(frames[-1], b'\xff' * 36)
        self.assertEqual(frames[:-1], [None] * 11)

    def test_display_switch_takes_no_value(self):
        model = self._model()
        _commands(model, 0x80, 0x00, 0x20, 3, 2)
        self.assertEqual((model.x, model.y), (3, 2))

    def test_window_can_fill_downwards_first(self):
        model = self._model()
        _commands(model, 0x42, 0x42, 0x4D, 1, 0x4E, 1, 0x4F, 2, 0x50, 2, 0x40, 1, 0x41, 1)
        for value in (0xFFFF, 0xFFFF, 0):
            self.assertIsNone(model.write(MAIN, 2, value)[1])
        frame = model.write(MAIN, 2, 0)[1]
        self.assertEqual([at // 3 for at in range(0, 36, 3) if any(frame[at:at + 3])], [5, 9])

    def test_cursor_axes_can_be_set_one_at_a_time(self):
        model = self._model()
        _commands(model, 0x40, 3, 0x41, 2)
        self.assertEqual((model.x, model.y), (3, 2))

    def test_page_panel_is_upside_down_and_offset(self):
        model = self._model()
        for value in (0xB1, 0x10, 0x02):
            model.write(MODE, 1, 0)
            model.write(SUB, 1, value)
        self.assertFalse(model.secondary_snapshot()['qualified'])
        model.write(MODE, 1, 1)
        model.write(SUB, 1, 0x80)
        snapshot = model.secondary_snapshot()
        self.assertEqual((snapshot['width'], snapshot['height'], snapshot['sequence']), (4, 16, 1))
        self.assertEqual(snapshot['frame'], b'\0\0\0' + b'\xff' * 189)
        self.assertEqual(model.secondary_snapshot()['sequence'], 1)

    def test_unknown_mode_and_width_draw_nothing(self):
        model = self._model()
        model.write(MAIN, 2, 0xFFFF)
        model.write(MODE, 2, 2)
        model.write(MAIN, 2, 0xFFFF)
        model.write(MODE, 2, 1)
        model.write(MAIN, 1, 0xFF)
        model.write(SUB, 2, 0xFFFF)
        self.assertFalse(any(model.rgb) or any(model.memory))
        self.assertEqual(model.write(0x02000002, 2, 0), (False, None))

    def test_bad_dimensions_are_rejected(self):
        for args in ((1, 3, 4, 2, 0), (4, 3, 4, 9, 0), (4, 3, 131, 2, 2), (4, 3, 4, 2, -1)):
            with self.assertRaises(ValueError):
                ModePageWindow(*args)


if __name__ == '__main__':
    unittest.main()
