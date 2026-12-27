import struct
import unittest

from msm5xxx_emulator.devices.display.split18_panel import Split18Panel
from msm5xxx_emulator.detection.registry import device_domain
find_split18_port = device_domain("display.split18").find_split18_port
find_split18_color_port = device_domain("display.split18").find_split18_color_port
find_split18_color_geometry = device_domain("display.split18").find_split18_color_geometry


def call(source, target):
    delta = target - source - 4
    return struct.pack('<HH', 0xf000 | delta >> 12 & 0x7ff, 0xf800 | delta >> 1 & 0x7ff)


def color_image(frame=0x102, window=0x40, lock=0x20, unlock=0x30):
    """Synthetic frame producer and window routine with relocated calls."""
    image = bytearray(0x200)
    position = window
    for index, part in enumerate(COLOR_WINDOW):
        image[position:position+len(part)] = part
        position += len(part)
        if index < len(COLOR_WINDOW) - 1:
            image[position:position+4] = call(position, unlock if index % 2 else lock)
            position += 4
    parts = ((0, '90b59f24231c7f2200210020'),
             (16, '00220323012717497f06002079807b8001307f28fadd01329f2af6dd231c7f2200210020'),
             (78, '0021002203681b0c7b8003689b079b0f7b8004300132802af4db0131a029f0db'),
             (118, 'ffff0000'))
    for offset, data in parts:
        image[frame+offset:frame+offset+len(data)//2] = bytes.fromhex(data)
    for offset in (12, 52):
        image[frame+offset:frame+offset+4] = call(frame+offset, window)
    return image


def word_image(frame=0x100, window=0x40, draw=0x20):
    """Synthetic frame producer that sends both halves of every 32-bit pixel."""
    image = bytearray(0x200)
    image[draw:draw+2] = bytes.fromhex('7047')
    image[window:window+58] = bytes.fromhex(
        '90b40127ff02074301246406278005277f021743278009273f02394321800b21090219432180'
        '0321490208432080072000021043208090bc7047')
    image[frame:frame+72] = bytes.fromhex(
        'b0b5000000009f2300227f21002000000000002201240c4d64060020510269188300'
        'cf583f0c6780cb58638001300004000c8028f4db01321204120ca02aecdbb0bc08bc1847')
    image[frame+72:frame+76] = bytes.fromhex('00000001')
    image[frame+2:frame+6] = call(frame+2, draw)
    image[frame+14:frame+18] = call(frame+14, window)
    return image


COLOR_WINDOW = [bytes.fromhex(part) for part in (
    'f0b5071c151c0c1c1e1c', '0121c9023943012252061180002801d1', '',
    '052149022143012252061180002801d1', '', '09210902294301256d062980002801d1', '',
    '0b21090231432980002801d1', '', '0321490239432980002801d1', '',
    '0721090221432980002801d1', 'f0bc08bc1847')]


class Split18PanelTests(unittest.TestCase):
    def test_word_frame_producer_binds_port_and_size(self):
        for relocated in ({}, {'frame': 0x120, 'window': 0x60}):
            image = bytes(word_image(**relocated))
            self.assertEqual(find_split18_color_port(image)[0], 0x02000000)
            self.assertEqual(find_split18_color_geometry(image), (128, 160))

    def test_word_frame_producer_rejects_changed_code(self):
        # bounds, window register, window port shift, pixel shift, second store, loop limits
        for at in (0x106, 0x10a, 0x40 + 14, 0x40 + 8, 0x124, 0x12a, 0x132, 0x13c):
            image = word_image()
            image[at] ^= 1
            with self.subTest(at=hex(at)):
                self.assertIsNone(find_split18_color_geometry(bytes(image)))
        image = bytes(word_image())
        self.assertIsNone(find_split18_color_geometry(image + image))
        for end in range(0, 0x146, 6):
            with self.subTest(end=end):
                self.assertIsNone(find_split18_color_geometry(image[:end]))

    def test_snapshot_contract(self):
        panel = Split18Panel()
        state = panel.snapshot()
        self.assertEqual(set(state), {"width", "height", "frame", "qualified", "enabled",
                                     "port", "rejection", "observation", "sequence"})
        self.assertFalse(state["qualified"])
        self.assertEqual((state["width"], state["height"]), (128, 160))
        self.assertEqual(state["port"], 0x02000000)

    def window(self, panel, bounds=(0, 0, 127, 159)):
        x0, y0, x1, y1 = bounds
        for register, argument in ((8,x0),(10,y0),(9,x1),(11,y1),(6,x0),(7,y0)):
            panel.write(panel.port, 2, register << 8 | argument)

    def fill(self, panel, count, white=True):
        for _ in range(count):
            panel.write(panel.port+2, 2, 65535 if white else 0)
            panel.write(panel.port+2, 2, 3 if white else 0)

    def full(self):
        panel = Split18Panel()
        self.window(panel)
        self.fill(panel, 128*160)
        self.assertFalse(panel.qualified)
        self.assertEqual(panel.sequence, 0)
        panel.flush()
        self.assertTrue(panel.qualified)
        return panel

    def test_full_partial_and_preservation(self):
        panel = self.full()
        self.assertEqual(panel.frame, b'\xff'*(128*160*3))
        panel.flush()
        self.assertEqual(panel.sequence, 1)
        self.window(panel, (8,16,15,31))
        self.fill(panel, 128, False)
        panel.flush()
        self.assertEqual(panel.sequence, 2)
        for y in range(160):
            for x in range(128):
                level = 0 if 8 <= x <= 15 and 16 <= y <= 31 else 255
                offset = (y*128+x)*3
                self.assertEqual(panel.frame[offset:offset+3], bytes([level])*3)

    def test_near_miss_no_commit(self):
        for words in (1, 40959, 40961):
            with self.subTest(words=words):
                panel = Split18Panel()
                self.window(panel)
                for i in range(words):
                    panel.write(panel.port+2, 2, 65535 if i%2 == 0 else 3)
                panel.flush()
                self.assertFalse(panel.qualified)
                self.assertEqual(panel.sequence, 0)
                panel.write(panel.port, 2, 0x0800)
                self.assertTrue(panel.rejection)

    def test_telemetry_flush_during_every_halfword_prefix(self):
        panel = Split18Panel()
        self.window(panel)
        for i in range(40960):
            panel.write(panel.port+2, 2, 65535 if i%2 == 0 else 3)
            panel.flush()
            self.assertIsNone(panel.rejection)
            if i < 40959:
                self.assertFalse(panel.qualified)
                self.assertEqual(panel.frame, b'')
                self.assertEqual(panel.sequence, 0)
        self.assertTrue(panel.qualified)
        self.assertEqual(panel.sequence, 1)
        frame = panel.frame
        self.window(panel, (0,0,7,15))
        for i in range(255):
            panel.write(panel.port+2, 2, 0)
            panel.flush()
            self.assertIsNone(panel.rejection)
            self.assertEqual(panel.frame, frame)
            self.assertEqual(panel.sequence, 1)
        panel.write(panel.port, 2, 0x0800)
        self.assertEqual(panel.rejection, 'incomplete-window')
        self.assertEqual(panel.frame, frame)
        self.assertEqual(panel.sequence, 1)

    def test_malformed_window_and_bus(self):
        for bounds, reason in [((8,0,7,159),'reversed-window'),
                               ((0,0,128,159),'window-outside-viewport'),
                               ((0,0,7,15),'missing-full-raster')]:
            panel = Split18Panel()
            self.window(panel, bounds)
            panel.write(panel.port+2, 2, 0)
            self.assertEqual(panel.rejection, reason)
        panel = Split18Panel()
        self.window(panel)
        panel.write(panel.port+2, 1, 0)
        self.assertEqual(panel.rejection, 'invalid-halfword-transfer')
        panel = Split18Panel()
        self.window(panel)
        panel.write(panel.port, 2, 0x0601)
        panel.write(panel.port+2, 2, 0)
        self.assertEqual(panel.rejection, 'cursor-window-mismatch')
        with self.assertRaises(ValueError):
            Split18Panel(0x02800000)

    def test_color_and_interruption_reject_before_commit(self):
        for pair in ((1,0), (65535,0), (0,3), (65535,4)):
            panel = Split18Panel()
            self.window(panel)
            for value in pair:
                panel.write(panel.port+2, 2, value)
            panel.flush()
            self.assertEqual(panel.rejection, 'unproved-color-packing')
            self.assertEqual(panel.sequence, 0)
        panel = Split18Panel()
        self.window(panel)
        panel.write(panel.port+2, 2, 0)
        panel.write(panel.port, 2, 0x0800)
        self.assertEqual(panel.rejection, 'incomplete-window')

    def test_reset_drops_odd_data_and_stale_window(self):
        panel = self.full()
        self.window(panel, (0,0,7,15))
        panel.write(panel.port+2, 2, 0)
        panel.reset()
        self.assertFalse(panel.qualified)
        self.assertEqual(panel.frame, b'')
        panel.write(panel.port+2, 2, 0)
        self.assertEqual(panel.rejection, 'missing-window-or-cursor')
        panel.reset()
        self.window(panel)
        self.fill(panel, 20480)
        panel.flush()
        self.assertTrue(panel.qualified)

    def test_control_and_foreign_panel_do_not_erase_frame(self):
        panel = self.full()
        frame = panel.frame
        panel.write(panel.port, 2, 0x2201)
        panel.write(0x02800000, 1, 0)
        self.assertTrue(panel.qualified)
        self.assertEqual(panel.frame, frame)
        panel.write(panel.port+2, 2, 0)
        self.assertEqual(panel.rejection, 'missing-window-or-cursor')

    def test_source_binding_and_mutations(self):
        # Captured original Thumb producer, base construction and row/column loops.
        image = bytearray(256)
        image[0:8] = bytes.fromhex('0121c9028f033980')
        image[126:142] = bytes.fromhex('8700d459240c6c80d759bf07bf0f6f80')
        image[156:170] = bytes.fromhex('013101308028ecd30133a02be5d3')
        self.assertEqual(find_split18_port(bytes(image))[0], 0x02000000)
        for offset in (3, 130, 161, 166):
            changed = image.copy()
            changed[offset] ^= 1
            self.assertIsNone(find_split18_port(bytes(changed))[0])
        self.assertIsNone(find_split18_port(bytes(image+image))[0])
        self.assertIsNone(find_split18_port(b'')[0])
        self.assertIsNone(find_split18_port(b'x'+bytes(image))[0])

    def words(self, panel, values):
        for value in values:
            panel.write(panel.port+2, 2, value)

    def color_panel(self, pair=(0xfc00, 0)):
        panel = Split18Panel(color=True)
        self.window(panel)
        self.words(panel, pair*(128*160))
        panel.flush()
        self.assertTrue(panel.qualified)
        return panel

    def test_color_channels_and_partial_window(self):
        for pair, rgb in (((0xfc00, 0), (255, 0, 0)), ((0x03f0, 0), (0, 255, 0)),
                          ((0x000f, 3), (0, 0, 255)), ((0x0000, 1), (0, 0, 4))):
            self.assertEqual(self.color_panel(pair).frame, bytes(rgb)*(128*160))
        panel = self.color_panel()
        self.window(panel, (4,8,5,8))
        self.words(panel, (0x000f, 3, 0xffff, 3))
        panel.flush()
        offset = (8*128+4)*3
        self.assertEqual(panel.frame[offset-3:offset+9],
                         bytes((255,0,0, 0,0,255, 255,255,255, 255,0,0)))

    def test_color_panel_accepts_one_word_boot_frames(self):
        panel = Split18Panel(color=True)
        self.window(panel)
        self.words(panel, (0,)*(128*160))
        panel.flush()
        self.assertEqual(panel.sequence, 0)
        self.window(panel)
        self.assertEqual((panel.sequence, panel.rejection), (1, None))
        self.assertEqual(panel.frame, bytes(128*160*3))
        self.words(panel, (0xf800, 0x001f)*(64*160))
        panel.flush()
        self.assertEqual(panel.frame, bytes((255,0,0, 0,0,255))*(64*160))
        self.window(panel)
        self.words(panel, (0xffff, 3)*(128*160))
        panel.flush()
        self.assertEqual(panel.frame, b'\xff'*(128*160*3))

    def test_color_interruption_and_mixed_width_reject(self):
        panel = self.color_panel()
        self.window(panel, (0,0,7,7))
        self.words(panel, (0, 0, 0))
        panel.write(panel.port, 2, 0x0800)
        self.assertEqual(panel.rejection, 'incomplete-window')
        panel = self.color_panel()
        self.window(panel, (0,0,1,1))
        self.words(panel, (0, 0, 0, 0, 0, 4))
        self.assertEqual(panel.rejection, 'mixed-pixel-width')

    def test_color_source_binding_and_mutations(self):
        image = color_image()
        self.assertEqual(find_split18_color_port(bytes(image)),
                         (0x02000000, 'split18-color-producer-window-bound'))
        self.assertIsNone(find_split18_port(bytes(image))[0])
        # Bounds, stride, split shift, fill literal and window register opcodes.
        for offset in (0x104, 0x122, 0x156, 0x15e, 0x178, 0x4e, 0x52):
            changed = image.copy()
            changed[offset] ^= 1
            self.assertIsNone(find_split18_color_port(bytes(changed))[0], hex(offset))
        changed = image.copy()
        changed[0x136:0x13a] = call(0x136, 0x20)
        self.assertIsNone(find_split18_color_port(bytes(changed))[0])
        self.assertIsNone(find_split18_color_port(bytes(color_image(unlock=0x20)))[0])
        self.assertEqual(find_split18_color_port(bytes(image+image))[1], 'ambiguous-split18-writers')
        self.assertIsNone(find_split18_color_port(b'')[0])


if __name__ == '__main__':
    unittest.main()
