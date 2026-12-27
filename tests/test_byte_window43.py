"""Synthetic byte-window source evidence and RGB565 pixels."""
import struct
import unittest
from types import SimpleNamespace

from msm5xxx_emulator.detection.capabilities import ResourceClaim
from msm5xxx_emulator.detection.devices.display.byte_window43 import (
    find_byte_window43, find_counted_window43, find_linear_window43, find_selector_window43,
)
from msm5xxx_emulator.detection.devices.display.source_writers import machine_properties
from msm5xxx_emulator.devices.display.window51 import Window51


def called(image):
    image = bytearray(image)
    image.extend(bytes(0x108 - len(image)))
    delta = -0x104
    struct.pack_into('<2H', image, 0x100, 0xf000 | ((delta >> 12) & 0x7ff),
                     0xf800 | ((delta >> 1) & 0x7ff))
    return bytes(image)


def linear(*, port=5, data=0x809a, rows=80, columns=96):
    """Window commands on port << 23 and one counted pixel store with the loop tests at the top."""
    words = [0xb500, 0x2100 | port, 0x05c9]
    for value in (0x43, 0, 95, 0x42, 0, 79):
        words.extend((0x2000 | value, 0x8008))
    words.extend((0x2100, 0x2900 | rows, 0xda0a, 0x2000, 0x2800 | columns, 0xda05,
                  0x2300 | port, 0x05db, data, 0x3001, 0xe7f8, 0x46c0, 0x3101, 0xe7f2, 0xbd00))
    return called(struct.pack('<%dH' % len(words), *words))


def counted(*windows, port=4, data=0x808a, step=0x3001, start=0x2000, caller=True):
    """Each window (x0, x1, y0, y1, pixels) is filled by one loop that counts its pixels."""
    words = [0xb500]
    for *bounds, pixels in windows:
        words.extend((0x2043, 0x2100 | port, 0x05c9, 0x8008))
        for value in (bounds[0], bounds[1], 0x42, bounds[2], bounds[3]):
            words.extend((0x2000 | value, 0x8008))
        shift = next(bit for bit in range(16) if pixels >> bit & 1)
        words.extend((start, 0x8822, 0x3402, data, step, 0x2300 | pixels >> shift, 0x001b | shift << 6, 0x4298, 0xdbf7))
    image = called(struct.pack('<%dH' % (len(words) + 1), *words, 0xbd00))
    return image if caller else image[:0x100]


class ByteWindow43Tests(unittest.TestCase):
    def test_linear_source_needs_matching_ports_and_counts(self):
        profile = find_linear_window43(linear())
        self.assertEqual((profile['protocol'], profile['width'], profile['height'],
                          profile['x_origin'], profile['y_origin']), ('linear-window43', 96, 80, 0, 0))
        for image in (linear(port=4), linear(data=0x805a), linear(rows=79), linear(columns=95),
                      linear()[:0x100], linear()[:0x30], b''):
            self.assertIsNone(find_linear_window43(image))

    def test_counted_source_takes_the_window_that_holds_the_others(self):
        whole, strip = (0, 127, 0, 159, 128 * 160), (0, 127, 0, 13, 128 * 14)
        for windows in ((whole,), (whole, strip), (strip, whole)):
            profile = find_counted_window43(counted(*windows))
            self.assertEqual((profile['protocol'], profile['width'], profile['height'],
                              profile['x_origin'], profile['y_origin']), ('counted-window43', 128, 160, 0, 0))
        for name, image in (
                ('count is not the area', counted((0, 127, 0, 159, 128 * 158))),
                ('only a strip', counted(strip)),
                ('no window holds both', counted((0, 127, 0, 95, 128 * 96), (0, 95, 0, 159, 96 * 160))),
                ('other command port', counted(whole, port=5)), ('other pixel port', counted(whole, data=0x804a)),
                ('step of two', counted(whole, step=0x3002)), ('starts at one', counted(whole, start=0x2001)),
                ('never called', counted(whole, caller=False)), ('linear source', linear()), ('empty', b'')):
            self.assertIsNone(find_counted_window43(image), name)
        image = counted(whole)
        for length in range(0, 0x32, 2):
            self.assertIsNone(find_counted_window43(image[:length]), length)

    def test_counted_transport_uses_its_own_ports(self):
        panel = Window51(2, 2, 0, 0, 'counted')
        for value in (0x43, 0, 1, 0x42, 0, 1):
            self.assertEqual(panel.write(0x02000000, 2, value), (True, None))
        for value in (0xf800, 0x07e0, 0x001f, 0xffff):
            _, frame = panel.write(0x02000004, 2, value)
        self.assertEqual(frame, bytes.fromhex('ff000000ff000000ffffffff'))
        self.assertEqual(panel.write(0x02800000, 2, 0), (False, None))
        # A window that gets fewer pixels than it holds shows up with the next command.
        for value in (0x43, 0, 1, 0x42, 0, 1):
            self.assertEqual(panel.write(0x02000000, 2, value), (True, None))
        self.assertEqual(panel.write(0x02000004, 2, 0), (True, None))
        self.assertEqual(panel.write(0x02000000, 2, 0x43), (True, bytes(3) + frame[3:]))
        self.assertEqual(panel.write(0x02000000, 2, 0), (True, None))
        # The last glyph has no next command: its finished rows show up at once.
        for value in (1, 0x42, 0, 1):
            panel.write(0x02000000, 2, value)
        self.assertEqual(panel.write(0x02000004, 2, 0), (True, None))
        self.assertEqual(panel.write(0x02000004, 2, 0), (True, bytes(6) + frame[6:]))

    def test_linear_transport_accepts_either_axis_order(self):
        for commands in ((0x43, 0, 1, 0x42, 0, 1), (0x42, 0, 1, 0x43, 0, 1)):
            panel = Window51(2, 2, 0, 0, 'linear')
            for value in commands:
                self.assertEqual(panel.write(0x02800000, 2, value), (True, None))
            for value in (0xf800, 0x07e0, 0x001f, 0xffff):
                _, frame = panel.write(0x02800004, 2, value)
            self.assertEqual(frame, bytes.fromhex('ff000000ff000000ffffffff'))
            self.assertEqual(panel.write(0x02000000, 2, 0), (False, None))

    def test_second_lcd_stream_cannot_replace_the_owned_screen(self):
        from msm5xxx_emulator.devices.display.protocols import page
        mixin = next(value for value in vars(page).values()
                     if isinstance(value, type) and '_capture_raw_lcd_stream' in vars(value))
        for owned in (False, True):
            calls = []
            decoder = SimpleNamespace(_lcd_b0_source_page=SimpleNamespace(owns_primary=owned),
                                      _lcd_lowbyte_page_raw_word=lambda *args: calls.append(args) or True)
            mixin._capture_raw_lcd_stream(decoder, 0x02000004, 2, 0x55)
            self.assertEqual(len(calls), 0 if owned else 1)

    def test_window_contract_claims_only_its_ports(self):
        def claim(start, end):
            return ResourceClaim('address', 'source-display-writer', start, end)
        for mode, port in (('linear', 0x02800000), ('counted', 0x02000000)):
            choice = SimpleNamespace(name='source-display-writer', properties=(),
                parameters=(('packed2', False), ('window51', (96, 80, 0, 0, mode))),
                claims=(claim(port, port + 2), claim(port + 4, port + 6)))
            plan = SimpleNamespace(capabilities=(choice,))
            self.assertEqual(machine_properties(plan), '')
            choice.claims = choice.claims[:1]
            with self.assertRaises(ValueError):
                machine_properties(plan)

    def test_controller_initialization_variant(self):
        words = [0xb590, 0x2407, 0x06a4]
        for value in (0x34, 0xc5, 0x2a, 0xcb, 0x2b, 0x20):
            words.extend((0x2000 | value, 0x7020))
        words.extend((0x2043, 0x7020, 0x2002, 0x7020, 0x2061, 0x7020,
                      0x2042, 0x7020, 0x2000, 0x7020, 0x204f, 0x7020,
                      0x2100, 0x4a05, 0x231f, 0x2000,
                      0x8013, 0x3001, 0x2860, 0xdbfb,
                      0x3101, 0x2950, 0xdbf7, 0xbd90, 0x46c0))
        image = called(struct.pack('<%dH' % len(words), *words) + struct.pack('<I', 0x1c002000))
        self.assertIsNotNone(find_byte_window43(image))
        words[3 + 3 * 2] = 0x20ce
        image = called(struct.pack('<%dH' % len(words), *words) + struct.pack('<I', 0x1c002000))
        self.assertIsNone(find_byte_window43(image))

    def test_native_trace_contract_rejects_other_ports(self):
        def claim(start, end):
            return ResourceClaim('address', 'source-display-writer', start, end)
        choice = SimpleNamespace(name='source-display-writer',
            parameters=(('packed2', False), ('window51', (96, 80, 2, 0, 'byte-pixels'))),
            properties=(('external-lcd-1c-trace-addresses', True),),
            claims=(claim(0x1c000000, 0x1c000001), claim(0x1c000004, 0x1c000005)))
        plan = SimpleNamespace(capabilities=(choice,))
        self.assertEqual(machine_properties(plan), ',external-lcd-1c-trace-addresses=on')
        choice.claims = (claim(0x1c000000, 0x1c000001), claim(0x1c000002, 0x1c000003))
        with self.assertRaises(ValueError):
            machine_properties(plan)
        choice.parameters = (('packed2', False), ('packed_pair', (96, 80)))
        self.assertEqual(machine_properties(plan), ',external-lcd-1c-trace-addresses=on')
        choice.parameters = (('packed2', False), ('packed_pair', (95, 80)))
        with self.assertRaises(ValueError):
            machine_properties(plan)

    def test_byte_pixel_stream_waits_for_full_primary(self):
        words = [0xb590, 0x2407, 0x06a4,
                 0x2043, 0x7020, 0x2000, 0x7020, 0x205f, 0x7020,
                 0x2042, 0x7020, 0x2000, 0x7020, 0x204f, 0x7020,
                 0x2100, 0x4a06, 0x231f, 0x2000,
                 0x7013, 0x7013, 0x3001, 0x2860, 0xdbfa,
                 0x3101, 0x2950, 0xdbf6, 0xbd90, 0x46c0, 0x46c0]
        image = called(struct.pack('<%dH' % len(words), *words) + struct.pack('<I', 0x1c000004))
        profile = find_byte_window43(image)
        self.assertEqual(profile['protocol'], 'byte-window43-byte-pixels')
        panel = Window51(2, 2, 0, 0, 'byte-pixels')
        for value in (0x43, 0, 1, 0x42, 0, 0):
            panel.write(0x1c000000, 1, value)
        for value in (0xf8, 0, 7, 0xe0):
            _, frame = panel.write(0x1c000004, 1, value)
        self.assertIsNone(frame)
        self.assertFalse(panel.owns_primary)
        for value in (0x42, 1, 1):
            panel.write(0x1c000000, 1, value)
        for value in (0, 0x1f, 0xff, 0xff):
            _, frame = panel.write(0x1c000004, 1, value)
        self.assertEqual(frame, bytes.fromhex('ff000000ff000000ffffffff'))
        self.assertTrue(panel.owns_primary)

    def test_full_programmed_window_updates_controller_origin(self):
        panel = Window51(2, 2, 2, 1, 'byte-pixels')
        for value in (0x43, 0, 1, 0x42, 0, 1):
            panel.write(0x1c000000, 1, value)
        self.assertEqual((panel.x_origin, panel.y_origin, panel.window),
                         (0, 0, (0, 1, 0, 1)))

    def test_selector_source_and_transport(self):
        words = [0xb590, 0x2407, 0x06a4]
        for value in (0x42, 0, 79, 0x43, 2, 97):
            words.extend((0x2000, 0x8020, 0x2000 | value, 0x8060,
                          0x2001, 0x8020))
        words.append(0x2700)
        row = len(words)
        words.append(0x2000)
        col = len(words)
        words.extend((0x2101, 0x8021, 0x211f, 0x8061, 0x3001, 0x2860))
        words.append(0xdb00 | ((col - len(words) - 2) & 0xff))
        words.extend((0x3701, 0x2f50))
        words.append(0xdb00 | ((row - len(words) - 2) & 0xff))
        words.append(0xbd90)
        image = called(struct.pack('<%dH' % len(words), *words))
        profile = find_selector_window43(image)
        self.assertEqual((profile['width'], profile['height'], profile['x_origin']),
                         (96, 80, 2))
        panel = Window51(2, 2, 2, 0, 'selector')
        for value in (0x43, 2, 3, 0x42, 0, 1):
            panel.write(0x1c000000, 2, 0)
            panel.write(0x1c000002, 2, value)
        panel.write(0x1c000000, 2, 1)
        result = None
        for value in (0xf800, 0x07e0, 0x001f, 0xffff):
            _, result = panel.write(0x1c000002, 2, value)
        self.assertEqual(result, bytes.fromhex('ff000000ff000000ffffffff'))

    def test_source_and_transport(self):
        words = [0xb590, 0x2407, 0x06a4,
                 0x2043, 0x7020, 0x2002, 0x7020, 0x2061, 0x7020,
                 0x2042, 0x7020, 0x2000, 0x7020, 0x204f, 0x7020,
                 0x2100, 0x4a05, 0x231f, 0x2000,
                 0x8013, 0x3001, 0x2860, 0xdbfb,
                 0x3101, 0x2950, 0xdbf7, 0xbd90, 0x46c0]
        image = called(struct.pack('<%dH' % len(words), *words) + struct.pack('<I', 0x1c002000))
        profile = find_byte_window43(image)
        self.assertEqual((profile['width'], profile['height'], profile['x_origin']),
                         (96, 80, 2))
        broken = bytearray(image)
        broken[21 * 2] ^= 1
        self.assertIsNone(find_byte_window43(bytes(broken)))
        panel = Window51(2, 2, 2, 0, True)
        for value in (0x43, 2, 3, 0x42, 0, 1):
            panel.write(0x1c000000, 1, value)
        result = None
        for value in (0xf800, 0x07e0, 0x001f, 0xffff):
            _, result = panel.write(0x1c000002, 2, value)
        self.assertEqual(result, bytes.fromhex('ff000000ff000000ffffffff'))


if __name__ == '__main__':
    unittest.main()
