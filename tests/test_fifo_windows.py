"""Synthetic independent 43/42 FIFOs with a cropped low-byte outside panel."""
import base64
from dataclasses import replace
from pathlib import Path
import struct
from types import SimpleNamespace
import unittest

from msm5xxx_emulator.detection.devices.display.configuration import bind_geometry
from msm5xxx_emulator.detection.devices.display.source_writers import machine_plan, machine_properties
from msm5xxx_emulator.detection.devices.display.window_fifo import find_fifo_pair
from msm5xxx_emulator.backend.server import Backend
from msm5xxx_emulator.devices.display.source_plan import apply_source_plan
from test_window_fifo_geometry import fixture


def thumb(*words):
    return struct.pack(f'<{len(words)}H', *words)


def outside_clear(count=16):
    # Clear a 4 by 4 RAM with columns 3..6 and rows 7..10.
    code = [0xb570, 0x2601, 0x0676]
    for value in (0x42, 7, 10, 0x43, 3, 6):
        code.extend((0x2000 | value, 0x8030))
    return thumb(*code, 0x2000, 0x2100, 0x80b1, 0x3001, 0x2300 | count,
                 0x4298, 0xdbfa, 0x2051, 0x8030, 0xbd70)


def outside_blit(stride=4, row=8, data=0x80b2, right_store=0x6082, branch=0xd9fa):
    # Clamp the inclusive ends to (3,1). Forward four descriptor fields,
    # adding the physical offsets, then widen byte samples in nested loops.
    code = [0xb5f0, 0x2a04, 0xdb01, 0x2203, right_store, 0x2902, 0xdb01, 0x2101, 0x60c1,
            0x2143, 0x2601, 0x0676, 0x8031]
    for load in (0x6801, 0x6881):
        code.extend((load, 0x3103, 0x8031))
    code.extend((0x2142, 0x8031))
    for load in (0x6841, 0x68c1):
        code.extend((load, 0x3100 | row, 0x8031))
    return thumb(*code, 0x2300, 0x2000, 0x5c2a, data, 0x3001, 0x42b8, branch,
                 0x3100 | stride, 0x3301, 0x2b02, 0xdbf5, 0xbdf0)


class FifoWindowTests(unittest.TestCase):
    def test_both_writers_and_the_loaded_spans_are_required(self):
        image = fixture() + outside_clear() + outside_blit()
        self.assertEqual(find_fifo_pair(image)['geometry'], (4, 2, 3, 8, 7, 4))
        for bad in (fixture() + outside_clear(15) + outside_blit(),
                    fixture() + outside_clear() + outside_blit(stride=3),
                    fixture() + outside_clear() + outside_blit(row=10),
                    fixture() + outside_clear() + outside_blit(data=0x8072),
                    fixture() + outside_clear() + outside_blit(right_store=0x6042),
                    fixture() + outside_clear() + outside_blit(branch=0xd3fa),
                    image + outside_blit(), image[:-4], outside_clear() + outside_blit()):
            self.assertIsNone(find_fifo_pair(bad))

    def test_contract_requires_both_buses_and_a_bounded_viewport(self):
        image = fixture() + outside_clear() + outside_blit()
        config = SimpleNamespace(load_address=0, entry=0, image_offset=0, image_kind='firmware',
                                 display_geometry_source='auto-default', width=176, height=220)
        for loaded in (image[:-2], image[:-4] + bytes(4)):
            self.assertFalse(machine_plan(image, loaded, config).capabilities)
        plan = machine_plan(image, image, config)
        choice, = plan.capabilities
        self.assertEqual(len(choice.claims), 4)
        for bad in (replace(choice, claims=choice.claims[:-1]),
                    replace(choice, parameters=(('fifo_windows', (4, 2, 3, 10, 7, 4)),))):
            with self.assertRaises(ValueError):
                machine_properties(SimpleNamespace(capabilities=(bad,)))
        config.display_geometry_source = 'override'
        self.assertFalse(machine_plan(image, image, config).capabilities)

    def test_interleaved_windows_publish_separately(self):
        image = fixture() + outside_clear() + outside_blit()
        config = SimpleNamespace(load_address=0, entry=0, image_offset=0, image_kind='firmware',
                                 display_geometry_source='auto-default', width=176, height=220)
        bind_geometry(config, image)
        self.assertEqual([(p.width, p.height) for p in config.displays], [(128, 128), (4, 2)])
        main, outer = config.displays
        plan = machine_plan(image, image, config)
        self.assertEqual(machine_properties(plan), '')
        from test_lcd_geometry import LCDGeometryTests
        decoder = LCDGeometryTests()._routing_emulator()
        decoder.config = config
        apply_source_plan(decoder, plan)
        self.assertEqual(config.displays, [main, outer])

        def write(address, value):
            decoder._lcd_write(None, 0, address, 2, value, None)

        def select(display, x0, x1, y0, y1):
            for value in (0x43, x0, x1, 0x42, y0, y1):
                write(display.command_port, value)

        select(main, 0, 127, 0, 127)
        for _ in range(128 * 128):
            write(main.data_port, 0xffff)
        _, _, frame = decoder.display_snapshot()
        self.assertEqual(frame, b'\xff' * (128 * 128 * 3))
        select(outer, 3, 6, 7, 10)
        for value in range(16):
            write(outer.data_port, value)
        before = decoder.secondary_display_snapshot()
        self.assertEqual(before['frame'][::3], bytes(range(4, 12)))
        self.assertEqual(before['encoding'], 'unverified-byte-preview')
        select(main, 2, 3, 1, 1)
        write(main.data_port, 0xf800)
        select(outer, 4, 5, 8, 9)
        for value in (20, 21, 22):
            write(outer.data_port, value)
        self.assertEqual(decoder.secondary_display_snapshot(), before)
        write(main.data_port, 0x001f)
        _, _, frame = decoder.display_snapshot()
        self.assertEqual(frame[129*3:133*3], bytes.fromhex('ffffff ff0000 0000ff ffffff'))
        sequence = decoder.frame_sequence
        write(outer.data_port, 23)
        self.assertEqual(decoder.frame_sequence, sequence)
        self.assertEqual(decoder.display_snapshot()[2], frame)
        after = decoder.secondary_display_snapshot()
        self.assertEqual(after['sequence'], before['sequence'] + 1)
        self.assertEqual(after['frame'][::3], bytes((4, 20, 21, 7, 8, 22, 23, 11)))
        server = Backend(Path('unused'))
        server.session = SimpleNamespace(transport=SimpleNamespace(
            decoder=decoder, process=SimpleNamespace(poll=lambda: None)))
        result = server.session_frame(sequence, before['sequence'])
        self.assertNotIn('rgb', result)
        self.assertTrue(result['secondary']['preview'])
        self.assertEqual(base64.b64decode(result['secondary']['rgb']), after['frame'])
        self.assertNotIn('rgb', server.session_frame(sequence, after['sequence'])['secondary'])
        panel = decoder._lcd_b0_source_page
        self.assertEqual(panel.write(outer.data_port, 1, 255), (True, None))
        self.assertEqual(panel.write(outer.command_port + 2, 2, 255), (False, None))
        self.assertEqual(decoder.secondary_display_snapshot(), after)
        select(outer, 4, 4, 8, 8)
        write(outer.command_port, 0x43)
        write(outer.command_port, 4)
        write(outer.data_port, 255)
        self.assertEqual(decoder.secondary_display_snapshot(), after)
        select(outer, 4, 4, 8, 8)
        write(outer.data_port, 0x100)
        self.assertEqual(decoder.secondary_display_snapshot(), after)
