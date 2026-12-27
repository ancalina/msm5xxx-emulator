"""Window, counter and entry mode of the 16/17/21/22 graphic RAM panel."""
import struct
import unittest

from msm5xxx_emulator.detection.devices.display import gram_window_writer as writer
from msm5xxx_emulator.devices.display.gram_window import GramWindow
from thumb_image import ThumbImage

COMMAND, DATA = 0x02800000, 0x02800004


class PanelTest(unittest.TestCase):
    def setUp(self):
        self.panel = GramWindow(8, 4, 12, 6, COMMAND, DATA)

    def register(self, index, *values):
        frames = [self.panel.write(COMMAND, 2, index)[1]]
        frames += [self.panel.write(DATA, 2, value)[1] for value in values]
        return next((frame for frame in reversed(frames) if frame is not None), None)

    def lit(self, frame):
        return [divmod(at // 3, 8)[::-1] for at in range(0, len(frame), 3) if frame[at]]

    def test_window_wraps_and_publishes(self):
        self.register(0x16, 0x0302)
        self.register(0x17, 0x0201)
        self.register(0x21, 0x0102)
        frame = self.register(0x22, *(0xF800,) * 4)
        self.assertEqual(self.lit(frame), [(2, 1), (3, 1), (2, 2), (3, 2)])
        self.assertEqual((self.panel.x, self.panel.y), (2, 1))

    def test_column_first_glyphs_keep_the_counter(self):
        self.register(0x05, 0x38)
        self.register(0x16, 0x0500)
        self.register(0x17, 0x0100)
        self.register(0x21, 0)
        self.register(0x22, 0xFFFF, 0xFFFF)
        frame = self.register(0x22, 0xFFFF, 0xFFFF)
        self.assertEqual(self.lit(frame), [(0, 0), (0, 1)])
        self.assertEqual(self.lit(self.register(0x21)), [(0, 0), (1, 0), (0, 1), (1, 1)])

    def test_memory_outside_the_panel_is_not_shown(self):
        self.register(0x21, 0x0008)
        self.assertIsNone(self.register(0x22, 0xFFFF))
        self.assertEqual(self.panel.x, 9)
        self.assertEqual(self.panel.write(DATA + 4, 2, 1), (False, None))
        self.assertEqual(self.panel.write(DATA, 1, 1), (True, None))


def fixture():
    image = bytearray(0x1000)
    def half(at, *values):
        struct.pack_into(f"<{len(values)}H", image, at, *values)
    def call(at, target):
        offset = target - at - 4
        half(at, 0xF000 | offset >> 12 & 0x7FF, 0xF800 | offset >> 1 & 0x7FF)
    def literal(at, register, pool, value):
        half(at, 0x4800 | register << 8 | (pool - ((at + 4) & ~3)) // 4)
        struct.pack_into("<I", image, pool, value)
    fill, store, splash = 0x600, 0x700, 0x800
    for offset, word in writer._FILL.items():
        half(fill + offset, word)
    for offset, register in ((0x14, 7), (0x50, 0)):
        literal(fill + offset, register, fill + 0x6C, DATA)
    for offset in (0x0E, 0x22, 0x2A, 0x3C, 0x44, 0x52):
        call(fill + offset, store)
    image[store:store + 4] = writer._STORE
    # Index 01 = 0x313 (160 lines), then a 132 x 176 clear.
    half(0x400, 0x2101, 0x1F28)
    call(0x404, store)
    literal(0x408, 1, 0x440, 0x313)
    half(0x40A, 0x1C28)
    call(0x40C, store)
    half(0x420, 0x2F84, 0xDBF8, 0x3401, 0x2CB0, 0xDBF4)
    literal(splash, 2, splash + 0x20, 0xFFFF)
    half(splash + 2, 0x23A0, 0x9200, 0x2280, 0x2100, 0x2000)
    call(splash + 12, fill)
    return image


class DetectorTest(unittest.TestCase):
    def test_geometry_comes_from_the_boot_code(self):
        panel = writer.find_gram_window(bytes(fixture()))
        self.assertEqual([panel[key] for key in ("width", "height", "columns", "rows", "command_port", "data_port")],
                         [128, 160, 132, 176, COMMAND, DATA])

    def test_open_evidence_is_rejected(self):
        for name, offset, value in (("line count differs", 0x440, 0x312), ("other data port", 0x66C, DATA + 4), ("store routine", 0x700, 0x47707001),
                                    ("window register", 0x606, 0x20052118), ("splash height", 0x802, 0x920023B0)):
            image = fixture()
            struct.pack_into("<I", image, offset, value)
            self.assertIsNone(writer.find_gram_window(bytes(image)), name)
        for length in (0, 0x620, 0x6A0, 0x702, 0x804):
            self.assertIsNone(writer.find_gram_window(bytes(fixture()[:length])), length)


def called_fixture(entry_mode=0x30, start='0c020443', port='0227', width=0x80):
    """set(x0, y0, x1, y1) with r7 as the port, then a loop over the screen."""
    image = ThumbImage(0x600)
    def register(index, code):
        return f'{index:02x}243c80{code}7c80'
    image.code(0x100, 'f0b502273f06' + register(0x05, f'{entry_mode:02x}24') + register(0x16, '14020443')
               + register(0x17, '1c020c43') + register(0x21, start) + '22243c80f0bd')
    image.code(0x300, f'f0b5{port}3f06002500240020788001342404240c{width:02x}2cf9db01352d042d0ca02df2dbf0bd')
    return bytes(image)


def split_fixture(modes=(0x30,), corner='cc18013c24020c43', port='0227'):
    """The setter forms the port per register and takes a height; another routine sets the entry mode."""
    image = ThumbImage(0x600)
    def register(index, code):
        return f'{index:02x}24{port}3f063c80{code}7c80'
    image.code(0x100, 'f0b5' + register(0x16, '14020443') + register(0x17, corner) + register(0x21, '0c020443')
               + '22243c80f0bd')
    for index, mode in enumerate(modes):
        image.code(0x200 + index * 0x40, f'f0b502273f0605243c80{mode:02x}247c80f0bd')
    image.code(0x300, 'f0b502273f06002500240020788001342404240c802cf9db01352d042d0ca02df2dbf0bd')
    return bytes(image)


class CalledWindowDetectorTest(unittest.TestCase):
    def test_size_and_ports_come_from_code(self):
        panel = writer.find_called_gram_window(called_fixture())
        self.assertEqual([panel[key] for key in ("width", "height", "columns", "rows", "command_port", "data_port")],
                         [128, 160, 128, 160, 0x02000000, 0x02000002])

    def test_size_arguments_and_a_separate_mode_routine(self):
        panel = writer.find_called_gram_window(split_fixture())
        self.assertEqual([panel[key] for key in ("width", "height", "command_port")], [128, 160, 0x02000000])

    def test_unsettled_mode_or_window_is_rejected(self):
        for changes in ({'modes': ()}, {'modes': (0,)}, {'modes': (0x30, 0x38)}, {'corner': 'cc1824020c43'}, {'port': '0327'}):
            with self.subTest(changes):
                self.assertIsNone(writer.find_called_gram_window(split_fixture(**changes)))
        for size in (0x130, 0x20C, 0x310):
            self.assertIsNone(writer.find_called_gram_window(split_fixture()[:size]))

    def test_open_evidence_is_rejected(self):
        for image in (called_fixture(entry_mode=0), called_fixture(start='04021443'), called_fixture(port='0327'),
                      called_fixture(width=8), called_fixture()[:0x120], called_fixture()[:0x310], b'', None):
            self.assertIsNone(writer.find_called_gram_window(image))


if __name__ == "__main__":
    unittest.main()
