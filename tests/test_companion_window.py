"""Synthetic ARM panel writers and pixel behaviour of the companion's two displays."""
from __future__ import annotations

import struct
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from msm5xxx_emulator.detection.devices.display import companion_window as evidence
from msm5xxx_emulator.detection.devices.display.source_writers import machine_plan, machine_properties
from msm5xxx_emulator.devices.display.companion_window import CompanionWindow
from msm5xxx_emulator.devices.display.source_plan import apply_source_plan
from test_external_devices import _thumb_bl, put16

MAIN, SUB = 0x02AC0000, 0x02B40000
LINK = {'gate': 0x02840000, 'write': 0x02A40000, 'read': 0x02E40000}
GEOMETRY = (48, 40, MAIN, 36, 36, SUB, 15, 18)


def arm_mov(register, base):
    for rotate in range(16):
        imm = (base << (2 * rotate) | base >> (32 - 2 * rotate)) & 0xFFFFFFFF
        if imm < 0x100:
            return struct.pack('<I', 0xE3A00000 | register << 12 | rotate << 8 | imm)
    raise AssertionError(hex(base))


def arm_bl(at, target):
    return struct.pack('<I', 0xEB000000 | (target - at - 8 >> 2) & 0xFFFFFF)


def image(*, main=MAIN, sub=SUB, columns=48, start_port=None, row_origin=(18, 18), descriptor=True):
    data = bytearray(0x10000)

    def put(at, *parts):
        code = b''.join(bytes.fromhex(part) if isinstance(part, str) else part for part in parts)
        data[at:at + len(code)] = code

    put(0x1000, '04e02de554eda0e3', arm_mov(12, main), 'b0e0cce10004a0e1ff08c0e3b200cce10104a0e1ff08c0e3b200cce1750ca0e3b000cce1',
        '0204a0e1ff08c0e3b200cce10304a0e1ff08c0e3b200cce104e09de41eff2fe1')
    put(0x1100, '5c0ca0e3', arm_mov(1, start_port or main), 'b000c1e11eff2fe1')
    first, second = (bytes((value,)) for value in row_origin)
    put(0x1200, '04e02de542e0a0e3', arm_mov(12, sub), 'b0e0cce1', first, '1081e2ff1001e2b010cce1', second, '1083e2ff1001e2b010cce1',
        '4310a0e3b010cce10f0080e2ff0000e2b000cce10f0082e2ff0000e2b000cce104e09de41eff2fe1')
    put(0x1300, '0000a0e3', arm_mov(1, sub), 'b000c1e11eff2fe1')
    for at, last, setter, start, port in ((0x1400, columns - 1, 0x1000, 0x1100, main), (0x1500, 35, 0x1200, 0x1300, sub)):
        put(at, '0230a0e1', bytes((last,)), '20a0e30000a0e3', arm_bl(at + 12, setter), arm_bl(at + 16, start), arm_mov(1, port),
            '010000eab200d4e0b200c1e1050054e1fbffff3a')
    if descriptor:
        # 48x40 main buffer at 0x01800000 (96-byte rows) and the 36x36 one after it (80-byte rows).
        at, main_buffer = 0x2000, 0x01800000
        sub_buffer = main_buffer + 96 * 40
        put(at, '1022002807d1302008602820486 08a60ca60084808e0'.replace(' ', ''), '012809d124200860486010208860', '0448ca60086101207047',
            '002070470000', struct.pack('<2I', main_buffer, sub_buffer), '00487047', struct.pack('<I', sub_buffer + 80 * 36))
        put(at + 0x44, '0920c002704702207047', '021c081c002a00b505d1db220021')
        put(at + 0x6E, '80b5071c081c111c1a1c002f04d1')
        put(at + 0x8C, 'ffb581b00aaf151c1e1cb32090cf')
        put(at + 0xD0, '231c321c291c00970298')
        for offset, target in ((0x5C, 0x2200), (0x7C, 0x2200), (0xDA, 0x2300)):
            put16(data, at + offset, *_thumb_bl(at + offset, target))
    return bytes(data)


def thumb_image(*, size=(48, 40), last=(47, 39), side=36, second_last=35, port=0x56, second_port=0x56, step=7, setter=0x1000,
                fill_port=0x56):
    """The Thumb writers: every bus cycle of the main panel is followed by two waits."""
    data = bytearray(0x4000)
    wait, high = bytes.fromhex('00f000f8') * 2, '02ff231b021840'

    def clamp(width, height, right, bottom):
        return bytes((width, 0x2D, 0, 0xDB, right, 0x25, height, 0x2E, 0, 0xDB, bottom, 0x26))

    def put(at, *parts):
        code = b''.join(bytes.fromhex(part) if isinstance(part, str) else part for part in parts)
        data[at:at + len(code)] = code

    p, q, f = (bytes((value,)) for value in (port, second_port, fill_port))
    put(0x1000, 'f0b5', bytes(6), clamp(*size, *last), '15200002', p, '21c9048880', wait, '38' + high, p, '27ff04f880', wait,
        '20' + high + 'f880', wait, '75200002b880', wait, '28' + high + 'f880', wait, '30' + high + 'f880')
    put(0x1200, bytes(4), '17208002', f, '21c9048880029a0ae0301c03e0cc80')
    put16(data, 0x1200, *_thumb_bl(0x1200, setter))
    column, row = 15, 18
    put(0x1300, clamp(side, side, second_last, second_last), '0049012008700000000000480 04a10814320'.replace(' ', ''), q,
        '21c9040881f81d', bytes((column - step,)), '300881', bytes((column,)), '3528022843088142200881e01d', bytes((row - 7,)),
        '300881', bytes((row,)), '36300230430881')
    return bytes(data)


def config(**changes):
    values = dict(image_kind='firmware', load_address=0, image_offset=0, entry=0, missing_overlays=[],
                  ram_bootstrap_profile=None, display_geometry_source='framebuffer-descriptor', width=48, height=40)
    return SimpleNamespace(**{**values, **changes})


class CompanionWindowEvidenceTests(unittest.TestCase):
    def setUp(self):
        patcher = patch.object(evidence, 'find_companion_link', return_value=LINK)
        self.link = patcher.start()
        self.addCleanup(patcher.stop)

    def test_writers_select_both_panels(self):
        data = image()
        plan = machine_plan(data, data, config())
        capability, = plan.capabilities
        self.assertEqual(dict(capability.parameters)['companion_window'], GEOMETRY)
        self.assertEqual([(claim.start, claim.end) for claim in capability.claims], [(MAIN, MAIN + 4), (SUB, SUB + 4)])
        self.assertEqual(machine_properties(plan), ',companion-lcd=2ac0000:2b40000')
        decoder = SimpleNamespace()
        apply_source_plan(decoder, plan)
        self.assertIsInstance(decoder._lcd_b0_source_page, CompanionWindow)

    def test_mismatched_writers_reject(self):
        for changes in ({'columns': 47}, {'start_port': SUB}, {'sub': MAIN}, {'main': 0x02C80000},
                        {'main': LINK['write']}, {'row_origin': (18, 17)}, {'descriptor': False}):
            with self.subTest(changes):
                self.assertIsNone(evidence.find_companion_window(image(**changes)))
        self.link.return_value = None
        self.assertIsNone(evidence.find_companion_window(image()))

    def test_thumb_writers_share_one_chip_select(self):
        found = evidence.find_companion_window(thumb_image())
        self.assertEqual({name: value for name, value in found.items() if name != 'spans'},
                         {'width': 48, 'height': 40, 'port': 0x02B00004, 'secondary': (36, 36), 'secondary_port': 0x02B00008,
                          'secondary_origin': (15, 18)})
        plan = machine_plan(thumb_image(), thumb_image(), config())
        self.assertEqual(machine_properties(plan), ',companion-lcd=2b00004:2b00008')

    def test_mismatched_thumb_writers_reject(self):
        for changes in ({'last': (46, 39)}, {'second_last': 34}, {'second_port': 0x57}, {'fill_port': 0x57}, {'step': 6},
                        {'port': 0x40, 'second_port': 0x40, 'fill_port': 0x40}, {'setter': 0x1100}):
            with self.subTest(changes):
                self.assertIsNone(evidence.find_companion_window(thumb_image(**changes)))
        data = thumb_image()
        for rejected in (data[:0x1040], data[:0x1210], data[:0x1320], data + data):
            self.assertIsNone(evidence.find_companion_window(rejected))

    def test_user_geometry_is_kept(self):
        data = image()
        for source in ('override', 'external-config'):
            self.assertFalse(machine_plan(data, data, config(display_geometry_source=source, width=40)).capabilities)


class CompanionWindowPanelTests(unittest.TestCase):
    def setUp(self):
        self.panel = CompanionWindow(*GEOMETRY)

    def send(self, port, *words):
        return [frame for word in words if (frame := self.panel.write(port, 2, word)[1]) is not None]

    def window(self, x0, y0, x1, y1):
        for command, arguments in ((0x1500, (x0, y0)), (0x7500, (x1, y1)), (0x5C00, ())):
            self.send(MAIN, command)
            self.send(MAIN + 2, *(value << 8 for value in arguments))

    def test_main_window_places_rgb565_pixels(self):
        self.window(2, 3, 3, 4)
        frames = self.send(MAIN + 2, 0xF800, 0x07E0, 0x001F, 0xFFFF)
        self.assertEqual(len(frames), 1)

        def pixel(x, y):
            return tuple(frames[0][(y * 48 + x) * 3:(y * 48 + x) * 3 + 3])
        self.assertEqual([pixel(2, 3), pixel(3, 3), pixel(2, 4), pixel(3, 4)],
                         [(255, 0, 0), (0, 255, 0), (0, 0, 255), (255, 255, 255)])
        self.assertEqual(pixel(4, 3), (0, 0, 0))

    def test_partial_write_is_shown_at_the_next_command(self):
        self.window(0, 0, 47, 39)
        self.assertEqual(self.send(MAIN + 2, 0xFFFF), [])
        self.assertEqual(self.send(MAIN, 0xAF00)[0][:6], b'\xff\xff\xff\0\0\0')

    def test_invalid_window_and_other_commands_draw_nothing(self):
        self.window(0, 0, 48, 39)
        self.assertEqual(self.send(MAIN + 2, 0xFFFF) + self.send(MAIN, 0x6E00), [])
        self.assertEqual(self.send(MAIN + 2, 0x5C00, 0xFFFF) + self.send(MAIN, 0xAF00), [])
        self.assertEqual(self.panel.write(MAIN + 4, 2, 0), (False, None))

    def test_secondary_shares_one_port_for_commands_and_parameters(self):
        # The contrast value equals the row command and must not start a window.
        self.send(SUB, 0x2A, 0x42, 0x42, 18 + 1, 18 + 1, 0x43, 15 + 2, 15 + 3, 0x00)
        self.send(SUB + 2, 0xFF00, 0x00F8)
        snapshot = self.panel.secondary_snapshot()
        self.assertEqual((snapshot['width'], snapshot['height'], snapshot['sequence'], snapshot['qualified']), (36, 36, 1, True))
        at = (36 + 2) * 3
        self.assertEqual(snapshot['frame'][at:at + 6], bytes((255, 0, 0, 0, 255, 136)))


if __name__ == '__main__':
    unittest.main()
