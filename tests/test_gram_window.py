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

    def test_group_writes_skip_the_padding_columns(self):
        self.register(0x05, 0x230)
        self.register(0x16, 0x0501)
        self.register(0x17, 0x0100)
        self.register(0x21, 0)
        frame = self.register(0x22, *(0xF800,) * 8)
        self.assertEqual(self.lit(self.register(0x21) or frame), [(x, 0) for x in range(1, 6)])
        self.assertEqual((self.panel.x, self.panel.y), (0, 1))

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


def initializer(registers, pixels=128 * 143, data_offset=5):
    """Constant register writes through two one-register leaves, then a counted clear."""
    image = bytearray(0x1000)
    def half(at, *values):
        struct.pack_into(f"<{len(values)}H", image, at, *values)
    command, data, entry = 0x200, 0x208, 0x400
    for leaf, offset in ((command, 4), (data, data_offset)):
        half(leaf, 0x2101, 0x0649, 0x8008 | offset << 6, 0x4770)
    at, pool = entry, 0x700
    def emit(*values):
        nonlocal at
        half(at, *values)
        at += 2 * len(values)
    def call(target):
        offset = target - at - 4
        emit(0xF000 | offset >> 12 & 0x7FF, 0xF800 | offset >> 1 & 0x7FF)
    def load(register, value):
        nonlocal pool
        struct.pack_into("<I", image, pool, value)
        emit(0x4800 | register << 8 | (pool - (at + 4 & ~3)) // 4)
        pool += 4
    emit(0xB510)
    for index, value in registers:
        emit(0x2000 | index)
        call(command)
        load(0, value)
        call(data)
    emit(0x2022)
    call(command)
    emit(0x2200, 0x2000)
    call(data)
    emit(0x3201)
    load(3, pixels)
    emit(0x429A, 0xDBF8, 0xBD10)
    return bytes(image)


WINDOW = ((0x01, 0x0311), (0x05, 0x0230), (0x16, 0x7F00), (0x17, 0x8E00), (0x21, 0))


class InitializerTest(unittest.TestCase):
    def test_window_and_ports_come_from_the_initializer(self):
        panel = writer.find_gram_window(initializer(WINDOW))
        self.assertEqual([panel[key] for key in ("width", "height", "columns", "rows", "command_port", "data_port")],
                         [128, 143, 128, 144, 0x02000008, 0x0200000A])

    def test_open_evidence_is_rejected(self):
        def changed(index, value):
            return tuple((at, value if at == index else old) for at, old in WINDOW)
        cases = {"pixel count": initializer(WINDOW, 128 * 144), "line count": initializer(changed(0x01, 0x0313)),
                 "counter": initializer(changed(0x21, 1)), "direction": initializer(changed(0x05, 0x0220)),
                 "partial window": initializer(changed(0x16, 0x7F01)), "ports apart": initializer(WINDOW, data_offset=6),
                 "no line count": initializer(WINDOW[1:])}
        for name, image in cases.items():
            self.assertIsNone(writer.find_gram_window(image), name)
        for length in (0, 0x204, 0x20A, 0x420, 0x708):
            self.assertIsNone(writer.find_gram_window(initializer(WINDOW)[:length]), length)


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


if __name__ == "__main__":
    unittest.main()
