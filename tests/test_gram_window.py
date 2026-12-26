"""Window, counter and entry mode of the 16/17/21/22 graphic RAM panel."""
import struct
import unittest

from msm5xxx_emulator.detection.devices.display import gram_window_writer as writer
from msm5xxx_emulator.devices.display.gram_window import GramWindow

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


def row_clear_fixture(width=128, height=160, offset=0x39, window=(127, 159), data=0x02000040):
    image = bytearray(0x400)
    clear = struct.pack("<26H", 0xB4B0, 0x2722, 0x2200, 0x2401, 0x0664, 0x1DE3, 0x2521, 0x3300 | offset, 0x8025, 0x0211, 0x8019, 0x8027,
        0x2100, 0x8018, 0x3101, 0x0609, 0x0E09, 0x2900 | width, 0xDBF9, 0x3201, 0x0612, 0x0E12, 0x2A00 | height, 0xDBEF, 0xBCB0, 0x4770)
    full = struct.pack("<14HI", 0x2016, 0x2101, 0x0649, 0x8008, 0x2000 | window[0], 0x4A04, 0x0200, 0x8010, 0x2017, 0x8008,
        0x2000 | window[1], 0x0200, 0x8010, 0x4770, data)
    image[0x100:0x100 + len(clear)], image[0x200:0x200 + len(full)] = clear, full
    for at, target in ((0x40, 0x100), (0x44, 0x200)):
        struct.pack_into("<2H", image, at, 0xF000, 0xF800 | (target - at - 4) >> 1)
    return image


class RowClearTest(unittest.TestCase):
    def test_clear_and_full_window_give_the_panel(self):
        panel = writer.find_gram_window(bytes(row_clear_fixture()))
        self.assertEqual([panel[key] for key in ("width", "height", "columns", "rows", "command_port", "data_port")],
                         [128, 160, 128, 160, 0x02000000, 0x02000040])
        panel = writer.find_gram_window(bytes(row_clear_fixture(120, 144, 0x19, (119, 143), 0x02000020)))
        self.assertEqual((panel["width"], panel["height"], panel["data_port"]), (120, 144, 0x02000020))

    def test_disagreeing_code_is_rejected(self):
        for name, image in (("window width", row_clear_fixture(window=(126, 159))), ("window height", row_clear_fixture(window=(127, 160))),
                            ("data port", row_clear_fixture(data=0x02000042)), ("empty clear", row_clear_fixture(width=0))):
            self.assertIsNone(writer.find_gram_window(bytes(image)), name)
        image = row_clear_fixture()
        image[0x40:0x44] = bytes(4)
        image[0x300:0x310] = writer._VENEER + struct.pack("<I", 0x101)
        self.assertIsNone(writer.find_gram_window(bytes(image)), "clear is never called")
        struct.pack_into("<2H", image, 0x40, 0xF000, 0xF800 | (0x300 - 0x44) >> 1)
        self.assertIsNotNone(writer.find_gram_window(bytes(image)), "clear is called through a veneer")
        for length in (0, 0x120, 0x210, 0x21C):
            self.assertIsNone(writer.find_gram_window(bytes(row_clear_fixture()[:length])), length)


if __name__ == "__main__":
    unittest.main()
