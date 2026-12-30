"""Regression tests for controller-proven display geometry."""
from __future__ import annotations
from corpus import snippet

from collections import Counter, deque
from types import SimpleNamespace
import threading
import unittest

from msm5xxx_emulator.qemu.decoder import QemuDecoder
from msm5xxx_emulator.detection.registry import device_domain
detect_lcd_width_hint = device_domain('display.rules').detect_lcd_width_hint
from msm5xxx_emulator.detection.registry import device_domain
find_dual_page_ports = device_domain('display.rules').find_dual_page_ports
find_paired_display_state_ports = device_domain('display.rules').find_paired_display_state_ports
find_packed_cursor_port = device_domain('display.rules').find_packed_cursor_port
detect_packed_selector_port = device_domain('display.rules').detect_packed_selector_port
from msm5xxx_emulator.devices.display.protocols.direct import _028_SPLIT16_PREFIX


class LCDGeometryTests(unittest.TestCase):
    def test_external_packed_pairs_publish_main_frame(self):
        from msm5xxx_emulator.devices.display.packed_pair import PackedPair
        emulator = self._routing_emulator(width=2, height=2)
        emulator.config.display_geometry_source = 'source-packed-pair'
        emulator._lcd_b0_source_page = PackedPair(2, 2)
        for command, arguments in ((0x75, (0, 1)), (0x15, (0, 0)), (0x5c, ())):
            emulator._lcd_write(None, 0, 0x1c000000, 1, command, None)
            for value in arguments:
                emulator._lcd_write(None, 0, 0x1c000002, 1, value, None)
        for value in (0xf0, 0, 0x0f, 0xf0, 0, 0x0f):
            emulator._lcd_write(None, 0, 0x1c000002, 1, value, None)
        self.assertEqual(emulator.display_frame, bytes.fromhex('ff00000000ffff00000000ff'))

    def test_secondary_observer_yields_only_after_primary_coverage(self):
        from msm5xxx_emulator.devices.display.window51 import Window51
        class Observer:
            window = None
            calls = 0
            def write(self, address, size, value):
                self.calls += 1
                return None
        emulator = self._routing_emulator()
        emulator._lcd_b0_source_page = Window51(2, 2, 0, 0, 'byte-pixels')
        observer = emulator._lcd_packed_window2 = Observer()
        emulator._lcd_write(None, 0, 0x1c000000, 1, 0x42, None)
        self.assertEqual(observer.calls, 1)
        emulator._lcd_b0_source_page.owns_primary = True
        emulator._lcd_write(None, 0, 0x1c000000, 1, 0x43, None)
        self.assertEqual(observer.calls, 1)

    def test_uniform_main_does_not_erase_visible_secondary(self):
        from msm5xxx_emulator.devices.display.window51 import Window51
        class Observer:
            window = None
            def write(self, address, size, value):
                return None
        emulator = self._routing_emulator(width=96, height=104)
        emulator.config.display_geometry_source = 'runtime:packed-window2'
        emulator._lcd_packed_window2 = Observer()
        page = emulator._lcd_b0_source_page = Window51(2, 2, 0, 0, 'byte-pixels')
        for value in (0x43, 0, 1, 0x42, 0, 1):
            emulator._lcd_write(None, 0, 0x1c000000, 1, value, None)
        for _ in range(8):
            emulator._lcd_write(None, 0, 0x1c000004, 1, 0, None)
        self.assertFalse(page.owns_primary)
        self.assertEqual(emulator.config.display_geometry_source, 'runtime:packed-window2')

    def test_source_selector_register_window_routes_addressed_pixels(self):
        emulator = self._routing_emulator(width=96, height=104)
        emulator.config.display_geometry_source = "source-selector-register-window"
        def register(command, value):
            for address, word in ((0x02000000, 0), (0x02000004, command),
                                  (0x02000000, 1), (0x02000004, value)):
                emulator._lcd_write(None, 0, address, 2, word, None)
        register(0x44, 0x5f00)
        register(0x45, 0x6700)
        register(0x21, 0x0200)
        register(0x22, 0xf800)
        self.assertEqual(emulator.framebuffer[2 * 96 * 3:2 * 96 * 3 + 3],
                         b'\xff\x00\x00')
        self.assertEqual(emulator.config.display_geometry_source,
                         "source-selector-register-window")

    def test_packed_selector_static_writer_requires_linked_records(self):
        import struct
        from msm5xxx_emulator.detection.registry import device_domain
        _SELECTOR_FULL = device_domain('display.rules')._SELECTOR_FULL
        _SELECTOR_PARTIAL = device_domain('display.rules')._SELECTOR_PARTIAL
        _SELECTOR_TAIL = device_domain('display.rules')._SELECTOR_TAIL

        def fixture(full=0x40, partial=0x200):
            image = bytearray(0x600)
            image[full:full + len(_SELECTOR_FULL)] = _SELECTOR_FULL
            image[partial:partial + len(_SELECTOR_PARTIAL)] = _SELECTOR_PARTIAL
            image[partial + 0xA8:partial + 0xD4] = _SELECTOR_TAIL
            def literal(pc, register, target, value):
                delta = target - ((pc + 4) & ~3)
                self.assertEqual(delta % 4, 0)
                struct.pack_into("<H", image, pc, 0x4800 | register << 8 | delta // 4)
                struct.pack_into("<I", image, target, value)
            literal(full + 2, 0, 0x420, 0x40000100)
            literal(full + 0x60, 0, 0x424, 0x03000600)
            literal(partial + 2, 0, 0x428, 0x40000100)
            literal(partial + 0x1A, 0, 0x42C, 0x40000200)
            for offset, register in ((0x34, 2), (0x4E, 2), (0x58, 3)):
                literal(partial + offset, register, 0x430, 0x047F)
            literal(partial + 0xBA, 1, 0x434, 0xC6BF)
            return image

        expected = (0x02000000, "temporary-static-writer-match")
        image = fixture()
        self.assertEqual(detect_packed_selector_port(image, 0x40000000, 0x1000), expected)
        self.assertEqual(detect_packed_selector_port(fixture(0x80, 0x240),
                                                   0x40000000, 0x1000), expected)
        for at, value in ((0x420, 0x40000104), (0x428, 0x40001000),
                          (0x42C, 0x40000FF8), (0x430, 0x047E)):
            bad = bytearray(image)
            struct.pack_into("<I", bad, at, value)
            self.assertIsNone(detect_packed_selector_port(bad, 0x40000000, 0x1000)[0])
        for at in (0x40 + 0x14, 0x40 + 0x5A, 0x200 + 0x70,
                   0x200 + 0xB0, 0x200 + 0xC0):
            bad = bytearray(image); bad[at] ^= 1
            self.assertIsNone(detect_packed_selector_port(bad, 0x40000000, 0x1000)[0])
        bad = bytearray(image)
        bad[0x100:0x100 + len(_SELECTOR_FULL)] = image[0x40:0x40 + len(_SELECTOR_FULL)]
        self.assertEqual(detect_packed_selector_port(bad, 0x40000000, 0x1000),
                         (None, "writer-signature-ambiguous"))
        self.assertIsNone(detect_packed_selector_port(image, 0x50000000, 0x1000)[0])
        bad = bytearray(image)
        struct.pack_into("<H", bad, 0x200 + 0xBA, 0x49FF)
        self.assertIsNone(detect_packed_selector_port(bad, 0x40000000, 0x1000)[0])

    def test_static_selector_survives_other_aperture_and_retains_partial(self):
        emulator = self._routing_emulator(width=128, height=160)
        emulator._lcd_selector_static_port = 0x02000000
        emulator._lcd_selector_static_reason = "temporary-static-writer-match"
        def write(address, value):
            emulator._lcd_write(None, 0, address, 2, value, None)
        # The unrelated aperture established parallel-2 before selector setup.
        write(0x02C00000, 5)
        self.assertEqual(emulator._lcd_protocol, "parallel-2")
        write(0x02000000, 0); write(0x02000004, 0x0D01)
        def window(bounds, pixels):
            write(0x02000000, 0)
            for word in (0x200 | bounds[0], 0x300 | bounds[1],
                         0x400 | bounds[2], 0x500 | bounds[3], 0x1500, 0x0E00):
                write(0x02000004, word)
            write(0x02000000, 1)
            for pixel in pixels: write(0x02000004, pixel)
        window((0, 0, 127, 159), [0x001F] * (128 * 160))
        window((1, 2, 2, 2), [0xF800, 0x07E0])
        offset = (2 * 128 + 1) * 3
        self.assertEqual(emulator.display_frame[offset:offset + 6],
                         bytes((255, 0, 0, 0, 255, 0)))
        self.assertEqual(emulator.display_frame[:3], bytes((0, 0, 255)))
        self.assertEqual(emulator._lcd_selector_full_transfers, 1)
        self.assertEqual(emulator._lcd_selector_partial_transfers, 1)
        fallback = self._routing_emulator(width=128, height=160)
        fallback._lcd_write(None, 0, 0x02C00000, 2, 5, None)
        fallback._lcd_write(None, 0, 0x02000000, 2, 0, None)
        self.assertEqual(fallback._lcd_protocol, "parallel-2")
        self.assertEqual(fallback._lcd_selector_full_transfers, 0)

    def test_proven_window_rejects_other_port_unframed_scanout(self):
        emulator = self._routing_emulator()
        for value in (0x43, 0, 127, 0x42, 0, 127):
            emulator._lcd_write(None, 0, 0x02800000, 2, value, None)
        for _ in range(128 * 128):
            emulator._lcd_write(None, 0, 0x02800004, 2, 0xF800, None)
        before = emulator.display_snapshot()
        sequence = emulator.frame_sequence
        # An unrelated FIFO length is not evidence of the same framebuffer.
        for _ in range(128 * 128):
            emulator._capture_raw_lcd_stream(0x02000004, 2, 0x001F)
        self.assertEqual(emulator.display_snapshot(), before)
        self.assertEqual(emulator.frame_sequence, sequence)
        self.assertEqual(emulator._lcd_raw_counts[(0x02000004, 2)], 128 * 128)
        fallback = self._routing_emulator()
        for _ in range(128 * 128):
            fallback._capture_raw_lcd_stream(0x02000004, 2, 0x001F)
        self.assertGreater(fallback.frame_sequence, 0)

    def test_028_window_survives_other_port_protocol_change(self):
        emulator = self._routing_emulator()
        def window(x0, x1, y0, y1):
            for value in (0x43, x0, x1, 0x42, y0, y1):
                emulator._lcd_write(None, 0, 0x02800000, 2, value, None)
        window(0, 127, 0, 127)
        for _ in range(128 * 128):
            emulator._lcd_write(None, 0, 0x02800004, 2, 0, None)
        self.assertTrue(emulator._lcd_028_window_fifo_qualified)
        before = emulator.frame_sequence
        emulator._lcd_write(None, 0, 0x02000000, 2, 0x2C, None)
        window(1, 1, 1, 1)
        emulator._lcd_write(None, 0, 0x02800004, 2, 0xF800, None)
        self.assertEqual(emulator.frame_sequence, before + 1)
        self.assertEqual(emulator.display_snapshot()[2][387:390], b'\xff\x00\x00')

    def test_static_fifo_size_waits_for_window_before_raw_publication(self):
        emulator = self._routing_emulator()
        emulator.config.display_geometry_source = "source-window-fifo-clear"
        protocol = emulator._lcd_protocol
        sequence = emulator.frame_sequence
        for _ in range(128 * 128):
            emulator._capture_raw_lcd_stream(0x02800004, 2, 0)
        self.assertEqual(emulator.frame_sequence, sequence)
        self.assertEqual(emulator._lcd_protocol, protocol)
        for value in (0x43, 0, 127, 0x42, 0, 127):
            emulator._lcd_write(None, 0, 0x02800000, 2, value, None)
        for _ in range(128 * 128):
            emulator._lcd_write(None, 0, 0x02800004, 2, 0xf800, None)
        self.assertTrue(emulator._lcd_028_window_fifo_qualified)
        self.assertEqual(emulator.display_snapshot()[2][:3], b'\xff\x00\x00')

    def test_packed_cursor_requires_linked_writer_and_mode(self):
        import struct
        image = bytearray(768)
        start, helper = 64, 32
        image[helper:helper + 4] = bytes.fromhex("01807047")
        for offset, fragment in {0: "f7b501240521cd05281c", 14: "2f1d381c4349",
                                 24: "1621281c", 32: "3f214902281d", 42: "1721281c",
                                 0x70: "152a23db062ce8db102ff2db2121281c",
                                 0xB8: "2221", 0x140: "034904480839"}.items():
            fragment = bytes.fromhex(fragment)
            image[start + offset:start + offset + len(fragment)] = fragment
        for offset in (10, 20, 28, 38, 46, 0xBC, 0x146):
            at = start + offset
            delta = helper - at - 4
            struct.pack_into('<HH', image, at, 0xF000 | ((delta >> 12) & 0x7FF),
                             0xF800 | ((delta >> 1) & 0x7FF))
        literal = ((start + 22) & ~3) + 0x43 * 4
        struct.pack_into('<I', image, literal, 0x1038)
        self.assertEqual(find_packed_cursor_port(bytes(image)), 0x02800000)
        self.assertEqual(find_packed_cursor_port(bytes(1024) + image), 0x02800000)
        for offset in (helper, literal, start + 0xB8, start + 0xBC):
            mutated = image.copy()
            mutated[offset] ^= 1
            self.assertIsNone(find_packed_cursor_port(bytes(mutated)))
        self.assertIsNone(find_packed_cursor_port(bytes(image[:start + 30])))

    def test_paired_state_requires_command_helper_and_shared_state_caller(self):
        import struct
        image = bytearray(256)
        helper = snippet("test_lcd_geometry", "lcd_helper")
        image[128:128 + len(helper)] = helper
        def call(at, target):
            delta = target - at - 4
            return struct.pack('<HH', 0xF000 | ((delta >> 12) & 0x7FF),
                               0xF800 | ((delta >> 1) & 0x7FF))
        image[32:48] = (bytes.fromhex('397d0020') + call(36, 128)
                        + bytes.fromhex('397d0120') + call(44, 128))
        self.assertEqual(find_paired_display_state_ports(bytes(image)),
                         (0x02800000, 0x02000000))
        for offset, value in ((40, 0x31), (42, 0), (45, 0),
                              (128 + 28, 0x98)):
            rejected = image.copy()
            rejected[offset] = value
            self.assertIsNone(find_paired_display_state_ports(bytes(rejected)))
        image[32:48] = bytes(16)
        self.assertIsNone(find_paired_display_state_ports(bytes(image)))

    def test_byte_raster_requires_all_160_rows_and_completion(self) -> None:
        emulator = self._blank_emulator(False)
        emulator._lcd_byte_raster_stage = ""
        emulator._lcd_byte_raster_row = 0
        emulator._lcd_byte_raster_pixels = bytearray()
        for row in range(160):
            for address, value in (
                    (0x02000000, 0x05), (0x02000002, row),
                    (0x02000000, 0x03), (0x02000002, 0),
                    (0x02000000, 0x0B)):
                self.assertFalse(emulator._lcd_byte_raster_write(address, 1, value))
            for _column in range(128):
                emulator._lcd_byte_raster_write(0x02000002, 1, 0xF8)
                emulator._lcd_byte_raster_write(0x02000002, 1, 0x00)
        self.assertEqual(emulator.frame_sequence, 7)
        emulator._lcd_byte_raster_write(0x02000000, 1, 0x2B)
        self.assertTrue(emulator._lcd_byte_raster_write(0x02000002, 1, 1))
        self.assertEqual((emulator.config.width, emulator.config.height), (128, 160))
        self.assertEqual(emulator.frame_sequence, 8)
        self.assertEqual(emulator._lcd_protocol, "byte-raster-rgb565")
        self.assertEqual(emulator.framebuffer[:3], b"\xff\0\0")

    def test_same_geometry_returns_before_scanning_framebuffer(self) -> None:
        class UnscannableFramebuffer:
            def __iter__(self):
                raise AssertionError("same geometry must not scan framebuffer")

        emulator = QemuDecoder.__new__(QemuDecoder)
        emulator.config = SimpleNamespace(width=128, height=160)
        emulator.framebuffer = UnscannableFramebuffer()
        emulator._set_display_geometry(128, 160, source="runtime:test")

    def test_geometry_visibility_check_uses_native_byte_count(self) -> None:
        class UniterableFramebuffer(bytearray):
            def __iter__(self):
                raise AssertionError("visibility check must not iterate in Python")

        emulator = self._blank_emulator(False)
        emulator.framebuffer = UniterableFramebuffer(emulator.framebuffer)

        emulator._set_display_geometry(128, 160, source="runtime:test")

        self.assertEqual((emulator.config.width, emulator.config.height), (128, 160))

    def test_pixel_writes_exact_rgb565_channels_without_touching_neighbours(self) -> None:
        emulator = QemuDecoder.__new__(QemuDecoder)
        emulator.config = SimpleNamespace(width=2, height=1)
        emulator.framebuffer = bytearray(b"\xaa" * 6)

        emulator._pixel(1, 0xF81F)
        self.assertEqual(emulator.framebuffer, b"\xaa\xaa\xaa\xff\x00\xff")
        emulator._pixel(2, 0)
        self.assertEqual(emulator.framebuffer, b"\xaa\xaa\xaa\xff\x00\xff")

    def test_full_zero_based_gram_window_proves_128_by_160(self) -> None:
        self.assertEqual(
            QemuDecoder._lcd_full_window_geometry([0, 127], [0, 159]),
            (128, 160),
        )

    def test_partial_or_offset_window_does_not_change_panel_geometry(self) -> None:
        self.assertIsNone(
            QemuDecoder._lcd_full_window_geometry([2, 127], [0, 159])
        )
        self.assertIsNone(
            QemuDecoder._lcd_full_window_geometry([0, 31], [0, 159])
        )

    def _blank_emulator(self, visible: bool, width: int = 176,
                        height: int = 220, model: str = "",
                        geometry_source: str | None = None) -> QemuDecoder:
        emulator = QemuDecoder.__new__(QemuDecoder)
        emulator.config = SimpleNamespace(
            width=width, height=height, model=model,
            display_geometry_source=(geometry_source if geometry_source is not None
                                     else ("auto-default" if (width, height) == (176, 220)
                                           else "external-config")),
        )
        emulator.framebuffer = bytearray(width * height * 3)
        if visible:
            emulator.framebuffer[0] = 1
        emulator.display_frame = bytes(emulator.framebuffer)
        emulator.frame_sequence = 7
        emulator._display_lock = threading.Lock()
        emulator._lcd_direct_calibrated = [False, False]
        emulator._lcd_raw_streams = {}
        emulator._lcd_raw_counts = Counter()
        emulator._lcd_raw_frames = Counter()
        emulator._lcd_raw_port = None
        emulator._lcd_raw_segment_streams = {}
        emulator._lcd_raw_segment_counts = Counter()
        emulator._lcd_recent_commands = deque(maxlen=8)
        emulator._lcd_lowbyte_page_stage = ""
        emulator._lcd_lowbyte_page_page = -1
        emulator._lcd_lowbyte_page_last = -1
        emulator._lcd_lowbyte_page_high = -1
        emulator._lcd_lowbyte_page_rows = 0
        emulator._lcd_lowbyte_page_words = []
        emulator._lcd_selector_registers = {}
        emulator._lcd_selector_words = []
        emulator._lcd_selector_expected = 0
        emulator._lcd_selector_window = None
        emulator._lcd_selector_format = None
        emulator._lcd_selector_reacquire_index = None
        emulator._lcd_selector_reacquire_words = []
        emulator._lcd_selector_reacquire_protocol = "unknown"
        emulator._lcd_selector_reacquire_replaying = False
        emulator._lcd_selector_transfers = deque(maxlen=32)
        emulator._lcd_selector_full_transfers = 0
        emulator._lcd_selector_partial_transfers = 0
        emulator._lcd_window_rgb565_header = []
        emulator._lcd_window_rgb565_window = None
        emulator._lcd_window_rgb565_pixels = []
        emulator._lcd_window_rgb565_high = None
        emulator._lcd_bgr444_command = None
        emulator._lcd_bgr444_axis_state = 0
        emulator._lcd_bgr444_cursor = [0, 0]
        emulator._lcd_bgr444_qualified = False
        emulator._lcd_bgr444_dirty = False
        emulator._lcd_bgr444_streamed_pixels = 0
        emulator._lcd_bgr444_run_origin = None
        emulator._lcd_bgr444_run_words = []
        emulator._lcd_bgr444_runs = []
        emulator._lcd_protocol = "selector-4"
        emulator._lcd_frame_protocol = "none"
        emulator._lcd_page_current = -1
        emulator._lcd_page_port = None
        emulator._lcd_page_column_high = None
        emulator._lcd_page_column_ready = False
        emulator._lcd_page_column = 0
        emulator._lcd_page_start_column = 0
        emulator._lcd_page_data_count = 0
        emulator._lcd_page_dirty = False
        emulator._lcd_page_row_bytes = 0
        emulator._lcd_page_width = 0
        emulator._lcd_page_height = 0
        emulator._lcd_page_bits_per_pixel = 1
        emulator._lcd_page_width_hint = 128
        emulator._lcd_page_geometry_rendered = False
        emulator._lcd_page_candidate_rows = 0
        emulator._lcd_page_last_finished = -1
        emulator._lcd_page_qualified = False
        emulator._lcd_page_seen = set()
        emulator._lcd_page_ram = bytearray(16 * 256)
        emulator._lcd_byte_020_row_probe = []
        emulator._lcd_byte_020_row_events = []
        emulator._lcd_byte_020_row_stage = ""
        emulator._lcd_byte_020_row_y = -1
        emulator._lcd_byte_020_row_words = []
        emulator._lcd_byte_raster_stage = ""
        emulator._lcd_byte_raster_row = 0
        emulator._lcd_byte_raster_pixels = bytearray()
        emulator._lcd_window_raw8_header = []
        emulator._lcd_window_raw8_payload = bytearray()
        emulator._lcd_window_raw8_window = None
        emulator._lcd_window_raw8_qualified = False
        emulator._lcd_window_raw8_ram = bytearray(128 * 128)
        emulator._lcd_window_raw8_mode_pending = False
        emulator._lcd_window_raw8_rgb332 = False
        emulator._lcd_window_raw8_column_major = False
        emulator._lcd_window_raw8_separate_events = []
        emulator._lcd_window_raw8_separate_stage = ""
        emulator._lcd_window_raw8_separate_axis = []
        emulator._lcd_window_raw8_separate_window = None
        emulator._lcd_window_raw8_separate_payload = bytearray()
        emulator._lcd_window_raw8_separate_qualified = False
        emulator._lcd_window_raw8_separate_ram = bytearray(64 * 96)
        return emulator

    def _routing_emulator(self, *, width: int = 128,
                          height: int = 128) -> QemuDecoder:
        emulator = self._blank_emulator(False, width, height)
        emulator.lcd_writes = 0
        emulator.lcd_port_writes = Counter()
        emulator._lcd_byte_rgb565_commands = bytearray()
        emulator._lcd_byte_rgb565_payload = None
        emulator._lcd_recent_commands = deque(maxlen=8)
        emulator._lcd_mode = 0
        emulator._lcd_command = 0
        emulator._lcd_args = []
        emulator._lcd_expected = 0
        emulator._lcd_streamed = 0
        emulator._lcd_data_byte_latch = {}
        emulator._lcd_028_direct_probe = []
        emulator._lcd_028_rgb444_qualified = False
        emulator._lcd_028_be_word_events = []
        emulator._lcd_028_be_word_qualified = False
        emulator._lcd_028_be_word_replaying = False
        emulator._lcd_028_split16_events = []
        emulator._lcd_028_split16_qualified = False
        emulator._lcd_028_split16_replaying = False
        emulator._lcd_028_split16_disabled = False
        emulator._lcd_028_split16_pending_x = None
        emulator._lcd_028_split16_window = None
        emulator._lcd_028_split16_expected = 0
        emulator._lcd_028_split16_streamed = 0
        emulator._lcd_028_split16_bootstrap_stage = 0
        emulator._lcd_028_split16_frame_ready = False
        emulator._lcd_028_split16_ram = bytearray(128 * 160 * 2)
        emulator._lcd_028_rgb332_probe = []
        emulator._lcd_028_rgb332_window = (0, 0, 0, 0)
        emulator._lcd_028_rgb332_qualified = False
        emulator._lcd_028_rgb332_mode_pending = 0
        emulator._lcd_028_rgb332_column_major = False
        emulator._lcd_direct_column_major = False
        emulator._lcd_direct_rgb444_shift = None
        emulator._lcd_028_window_fifo_qualified = False
        emulator._lg_pixels = []
        emulator._lcd_lgfa_window_order = []
        emulator._lcd_lgfa_window = None
        emulator._lcd_split_port_stage = 0
        emulator._lcd_split_port_variant = 0
        emulator._lcd_split_port_payload = bytearray()
        emulator._lcd_split_port_qualified = False
        emulator._lcd_x = [0, width - 1]
        emulator._lcd_y = [0, height - 1]
        emulator._lcd_window_axis_mask = 0
        emulator._lcd_020_compact_44 = None
        emulator._lcd_direct_cursor = [0, 0]
        emulator._lcd_direct_window = [width, height]
        emulator._lcd_direct_origin = [0, 0]
        emulator._lcd_cursor = [0, 0]
        emulator._lcd_gram_cursor = [0, 0]
        emulator._lcd_gram_addressed = False
        emulator._lcd_gram_dirty = False
        emulator._lcd_entry_column_major = False
        emulator._lcd_packed_21_state = 0
        return emulator

    def test_paired_rgb565_terminal_delimits_single_and_mixed_rows(self) -> None:
        from types import SimpleNamespace

        emulator = self._routing_emulator(width=120, height=160)
        emulator.config.model = None
        emulator.config.board_gpio_status_profile = (0x03000720, 1, 1)
        emulator.config.chipset = "MSM5100"
        emulator.config.board_status_input = SimpleNamespace(
            address=0x03000720, mask=1, default=1)
        for value in (0x0200, 0x0300, 0x0477, 0x059f):
            emulator._lcd_write(None, 0, 0x02000078, 2, value, None)
        emulator._lcd_write(None, 0, 0x020000fa, 2, 0, None)
        emulator._lcd_write(None, 0, 0x02000078, 2, 0x1002, None)
        self.assertNotEqual(emulator._lcd_frame_protocol, "window-paired-rgb565")
        for mode in ("single", "mixed", "paired"):
            for value in (0x0200, 0x0300, 0x0477, 0x059f):
                emulator._lcd_write(None, 0, 0x02000078, 2, value, None)
            for y in range(160):
                for _ in range(120):
                    if mode == "paired" or (mode == "mixed" and 14 <= y <= 141):
                        emulator._lcd_write(None, 0, 0x020000fa, 2, 3, None)
                    emulator._lcd_write(None, 0, 0x020000fa, 2, 0xeffe, None)
            emulator._lcd_write(None, 0, 0x02000078, 2, 0x1002, None)
            self.assertEqual(emulator._lcd_frame_protocol, "window-paired-rgb565")
            self.assertEqual(emulator.display_frame[:3], b"\xff\xff\xff")
            for y in (13, 14, 141, 142, 159):
                index = (y * 120 + 119) * 3
                self.assertEqual(emulator.display_frame[index:index + 3],
                                 b"\xff\xff\xff")

    def test_lg_paired_window_proves_geometry_before_complete_frame(self) -> None:
        emulator = self._routing_emulator(width=176, height=220)
        for value in (0x0200, 0x0300, 0x0477, 0x059F):
            emulator._lcd_write(None, 0, 0x02000078, 2, value, None)
        pixels = (0xF800, 0x07E0, 0x001F) + (0,) * (120 * 160 - 3)
        for pixel in pixels:
            first = ((pixel & 0xF800) | ((pixel & 0x07E0) >> 1)
                     | ((pixel & 0x001E) >> 1))
            emulator._lcd_write(None, 0, 0x020000FA, 2, first, None)
            emulator._lcd_write(
                None, 0, 0x020000FA, 2, (pixel & 1) << 1, None
            )

        self.assertEqual((emulator.config.width, emulator.config.height), (120, 160))
        self.assertEqual(emulator.frame_sequence, 8)
        self.assertEqual(emulator._lcd_frame_protocol, "lg-paired-rgb565")
        self.assertEqual(
            emulator.display_frame[:9],
            bytes((255, 0, 0, 0, 255, 0, 0, 0, 255)),
        )

        xy_window = self._routing_emulator(width=176, height=220)
        for value in (0x0800, 0x0977, 0x0A00, 0x0B9F):
            xy_window._lcd_write(None, 0, 0x02000078, 2, value, None)
        xy_window._lcd_write(None, 0, 0x020000FA, 2, 0, None)
        self.assertEqual((xy_window.config.width, xy_window.config.height),
                         (120, 160))

        xy_near_miss = self._routing_emulator(width=176, height=220)
        for value in (0x0801, 0x0977, 0x0A00, 0x0B9F):
            xy_near_miss._lcd_write(None, 0, 0x02000078, 2, value, None)
        xy_near_miss._lcd_write(None, 0, 0x020000FA, 2, 0, None)
        self.assertEqual(
            (xy_near_miss.config.width, xy_near_miss.config.height),
            (176, 220),
        )

        near_miss = self._routing_emulator(width=176, height=220)
        for value in (0x0201, 0x0300, 0x0477, 0x059F):
            near_miss._lcd_write(None, 0, 0x02000078, 2, value, None)
        near_miss._lcd_write(None, 0, 0x020000FA, 2, 0, None)
        self.assertEqual((near_miss.config.width, near_miss.config.height), (176, 220))

    @staticmethod
    def _write_split_port_word(emulator: QemuDecoder,
                               address: int, value: int) -> None:
        for lane in (value >> 8, value & 0xFF):
            emulator._lcd_write(None, 0, address, 2, lane, None)

    def _start_split_port_frame(self, emulator: QemuDecoder) -> None:
        for command, argument in ((0x16, 0x7F00), (0x17, 0x7F00),
                                  (0x21, 0x0000)):
            self._write_split_port_word(emulator, 0x02000000, command)
            self._write_split_port_word(emulator, 0x02200000, argument)
        self._write_split_port_word(emulator, 0x02000000, 0x22)

    def _start_split_port_init_frame(self, emulator: QemuDecoder) -> None:
        for command, argument in ((0x16, 0x7F00), (0x17, 0x7F00),
                                  (0x20, 0x0000), (0x21, 0x0000)):
            self._write_split_port_word(emulator, 0x02000000, command)
            self._write_split_port_word(emulator, 0x02200000, argument)
        self._write_split_port_word(emulator, 0x02000000, 0x22)

    def test_split_port_rgb565_requires_exact_full_frame(self) -> None:
        emulator = self._routing_emulator(width=176, height=220)
        self._start_split_port_frame(emulator)
        pixels = (0xF800, 0x07E0, 0x001F) + (0,) * (128 * 128 - 3)
        for pixel in pixels[:-1]:
            self._write_split_port_word(emulator, 0x02200000, pixel)

        self.assertEqual(emulator.frame_sequence, 7)
        self.assertFalse(any(emulator.framebuffer))
        emulator._lcd_write(None, 0, 0x02200000, 2, 0, None)
        self.assertEqual(emulator.frame_sequence, 7)
        emulator._lcd_write(None, 0, 0x02200000, 2, 0, None)

        self.assertTrue(emulator._lcd_split_port_qualified)
        self.assertEqual((emulator.config.width, emulator.config.height), (128, 128))
        self.assertEqual(emulator.frame_sequence, 8)
        self.assertEqual(emulator._lcd_frame_protocol, "split-byte-rgb565")
        self.assertEqual(emulator.display_frame[:9],
                         bytes((255, 0, 0, 0, 255, 0, 0, 0, 255)))
        routed = []
        emulator._lcd_route_write = lambda *event: routed.append(event[2:5])
        emulator._lcd_write(None, 0, 0x02200000, 2, 0xFF, None)
        self.assertEqual(emulator.frame_sequence, 8)
        self.assertEqual(routed, [(0x02200000, 2, 0xFF)])
        self._start_split_port_frame(emulator)
        self.assertEqual(routed, [(0x02200000, 2, 0xFF)])

    def test_split_port_rgb565_accepts_exact_init_prefix(self) -> None:
        emulator = self._routing_emulator(width=176, height=220)
        self._start_split_port_init_frame(emulator)
        for _ in range(128 * 128):
            self._write_split_port_word(emulator, 0x02200000, 0xFFFF)

        self.assertTrue(emulator._lcd_split_port_qualified)
        self.assertEqual((emulator.config.width, emulator.config.height), (128, 128))
        self.assertEqual(emulator.frame_sequence, 8)
        self.assertEqual(emulator._lcd_frame_protocol, "split-byte-rgb565")
        self.assertEqual(emulator.display_frame, b"\xff" * (128 * 128 * 3))

    def test_split_port_rgb565_rejects_mutated_init_prefix(self) -> None:
        emulator = self._routing_emulator(width=176, height=220)
        for command, argument in ((0x16, 0x7F00), (0x17, 0x7F00),
                                  (0x20, 0x0001), (0x21, 0x0000)):
            self._write_split_port_word(emulator, 0x02000000, command)
            self._write_split_port_word(emulator, 0x02200000, argument)
        self._write_split_port_word(emulator, 0x02000000, 0x22)
        for _ in range(128 * 128):
            self._write_split_port_word(emulator, 0x02200000, 0xFFFF)

        self.assertFalse(emulator._lcd_split_port_qualified)
        self.assertEqual((emulator.config.width, emulator.config.height), (176, 220))
        self.assertEqual(emulator.frame_sequence, 7)

    @staticmethod
    def _write_028_split16_packet(emulator: QemuDecoder,
                                  command: int, value: int,
                                  high_lane_low: int = 0) -> None:
        high = ((value & 0xF800) | ((value & 0x07FF) >> 1)
                if command == 0x22 else value & 0xFF00 | high_lane_low)
        for address, packed in (
                (0x02800000, 0), (0x02800000, command << 8),
                (0x02800080, high),
                (0x02800080, value << 8 & 0xFF00)):
            emulator._lcd_write(None, 0, address, 2, packed, None)

    def test_028_split16_requires_exact_init_and_full_physical_raster(self) -> None:
        emulator = self._routing_emulator(width=176, height=220)
        for command, value in _028_SPLIT16_PREFIX:
            self._write_028_split16_packet(emulator, command, value)
        for _ in range(4 * 160):
            self._write_028_split16_packet(emulator, 0x22, 0)
        for command, value in ((0x44, 0x7F7C), (0x45, 0x9F00), (0x21, 0x007C)):
            self._write_028_split16_packet(emulator, command, value)
        for _ in range(4 * 160):
            self._write_028_split16_packet(emulator, 0x22, 0)
        for command, value in ((0x44, 0x7B04), (0x45, 0x9F00), (0x21, 0x0004)):
            self._write_028_split16_packet(emulator, command, value)
        for index in range(120 * 160 - 1):
            self._write_028_split16_packet(
                emulator, 0x22,
                (0xF800, 0x07E0, 0x001F, 0xFFFF)[index] if index < 4 else 0,
            )

        self.assertEqual(emulator.frame_sequence, 7)
        self.assertEqual((emulator.config.width, emulator.config.height), (176, 220))
        self._write_028_split16_packet(emulator, 0x22, 0)
        self.assertTrue(emulator._lcd_028_split16_qualified)
        self.assertEqual((emulator.config.width, emulator.config.height), (120, 160))
        self.assertEqual(emulator._lcd_frame_protocol, "split-halfword-rgb565")
        self.assertEqual(emulator.frame_sequence, 8)
        colors = bytes((255, 0, 0, 0, 255, 0, 0, 0, 255, 255, 255, 255))
        self.assertEqual(emulator.display_frame[:12], colors)

        # Later rectangle updates use the pixel transform, not control packing.
        for command, value in ((0x44, 0x0704), (0x45, 0x0101), (0x21, 0x0004)):
            self._write_028_split16_packet(emulator, command, value)
        for value in (0xF800, 0x07E0, 0x001F, 0xFFFF):
            self._write_028_split16_packet(emulator, 0x22, value)
        self.assertEqual(emulator.display_frame[120 * 3:120 * 3 + 12], colors)
        self.assertEqual(emulator.display_frame[:12], colors)

        near_miss = self._routing_emulator(width=176, height=220)
        self._write_028_split16_packet(near_miss, 0x00, 0x0002)
        self.assertFalse(near_miss._lcd_028_split16_qualified)
        self.assertEqual((near_miss.config.width, near_miss.config.height),
                         (176, 220))
        self.assertEqual(near_miss.frame_sequence, 7)
        self.assertEqual(near_miss._lcd_raw_counts[(0x02800080, 2)], 2)

        for name, bad_slot in (("nonzero-packet-head", 0),
                               ("dirty-command-low-byte", 1),
                               ("dirty-data-low-low-byte", 3)):
            with self.subTest(name=name):
                malformed = self._routing_emulator(width=176, height=220)
                for index, (command, value) in enumerate(_028_SPLIT16_PREFIX):
                    packet = [
                        (0x02800000, 0),
                        (0x02800000, command << 8),
                        (0x02800080, value & 0xFF00),
                        (0x02800080, value << 8 & 0xFF00),
                    ]
                    if index == 0:
                        address, packed = packet[bad_slot]
                        packet[bad_slot] = (address, packed | 1)
                    for address, packed in packet:
                        malformed._lcd_write(
                            None, 0, address, 2, packed, None
                        )
                self.assertFalse(malformed._lcd_028_split16_qualified)
                self.assertEqual(
                    (malformed.config.width, malformed.config.height),
                    (176, 220),
                )

    def test_split_port_rgb565_rejects_near_misses(self) -> None:
        cases = (
            ("nonzero-command-prefix", ((0x02000000, 2, 1),)),
            ("reversed-window", (
                (0x02000000, 2, 0), (0x02000000, 2, 0x16),
                (0x02200000, 2, 0), (0x02200000, 2, 0x7F),
            )),
            ("out-of-range-window", (
                (0x02000000, 2, 0), (0x02000000, 2, 0x16),
                (0x02200000, 2, 0x80), (0x02200000, 2, 0),
            )),
            ("wrong-command", (
                (0x02000000, 2, 0), (0x02000000, 2, 0x17),
            )),
            ("wide-lane", (
                (0x02000000, 2, 0), (0x02000000, 2, 0x16),
                (0x02200000, 2, 0x100),
            )),
            ("intervening-port", (
                (0x02000000, 2, 0), (0x02000000, 2, 0x16),
                (0x02800000, 2, 0),
            )),
        )
        for name, events in cases:
            with self.subTest(name=name):
                emulator = self._routing_emulator(width=176, height=220)
                for event in events:
                    emulator._lcd_write(None, 0, *event, None)
                self.assertEqual(emulator._lcd_split_port_stage, 0)
                self.assertFalse(emulator._lcd_split_port_qualified)
                self.assertEqual(emulator.frame_sequence, 7)

        incomplete = self._routing_emulator(width=176, height=220)
        self._start_split_port_frame(incomplete)
        incomplete._lcd_write(None, 0, 0x02200000, 2, 0xF8, None)
        incomplete._lcd_write(None, 0, 0x02000004, 2, 0, None)
        self.assertEqual(incomplete._lcd_split_port_stage, 0)
        self.assertEqual(incomplete._lcd_split_port_payload, bytearray())
        self.assertEqual(incomplete.frame_sequence, 7)

        interrupted = self._routing_emulator(width=176, height=220)
        self._start_split_port_frame(interrupted)
        interrupted._lcd_write(None, 0, 0x02200000, 2, 0xF8, None)
        self._write_split_port_word(interrupted, 0x02000000, 0x16)
        self.assertEqual(interrupted._lcd_split_port_stage, 2)
        self.assertEqual(interrupted._lcd_split_port_payload, bytearray())
        self.assertEqual(interrupted.frame_sequence, 7)

    def test_black_provisional_frames_can_be_replaced_by_proven_geometry(self) -> None:
        emulator = self._blank_emulator(visible=False)

        emulator._set_display_geometry(128, 160, source="runtime:test")

        self.assertEqual((emulator.config.width, emulator.config.height), (128, 160))
        self.assertEqual(len(emulator.display_frame), 128 * 160 * 3)

    def test_visible_frame_is_not_reinterpreted_without_force(self) -> None:
        emulator = self._blank_emulator(visible=True)

        emulator._set_display_geometry(128, 160, source="runtime:test")

        self.assertEqual((emulator.config.width, emulator.config.height), (176, 220))

    def test_full_gram_window_replaces_only_generic_fallback(self) -> None:
        emulator = self._blank_emulator(visible=False)
        emulator._lcd_x, emulator._lcd_y = [0, 127], [0, 159]

        emulator._lcd_promote_gram_geometry()

        self.assertEqual((emulator.config.width, emulator.config.height), (128, 160))
        self.assertEqual(emulator.config.display_geometry_source, "runtime:gram")

    def test_explicit_default_geometry_is_not_runtime_replaceable(self) -> None:
        emulator = self._blank_emulator(
            visible=False, geometry_source="override"
        )
        emulator._lcd_x, emulator._lcd_y = [0, 127], [0, 159]

        emulator._lcd_promote_gram_geometry()

        self.assertEqual((emulator.config.width, emulator.config.height), (176, 220))
        self.assertEqual(emulator.config.display_geometry_source, "override")

    def test_descriptor_geometry_is_not_force_replaceable(self) -> None:
        emulator = self._blank_emulator(
            visible=False, width=120, height=160,
            geometry_source="framebuffer-descriptor",
        )

        emulator._set_display_geometry(
            128, 160, source="runtime:test", force=True
        )

        self.assertEqual((emulator.config.width, emulator.config.height), (120, 160))
        self.assertEqual(emulator.config.display_geometry_source,
                         "framebuffer-descriptor")

    def test_same_geometry_promotes_auto_provenance_only(self) -> None:
        emulator = self._blank_emulator(visible=False)

        emulator._set_display_geometry(
            176, 220, source="runtime:test"
        )

        self.assertEqual(emulator.config.display_geometry_source, "runtime:test")

    def test_full_gram_window_does_not_replace_nondefault_geometry(self) -> None:
        emulator = self._blank_emulator(visible=False, width=120, height=160)
        emulator._lcd_x, emulator._lcd_y = [0, 175], [0, 219]

        emulator._lcd_promote_gram_geometry()

        self.assertEqual((emulator.config.width, emulator.config.height), (120, 160))

    def test_packed_selector_registers_prove_rgb666_frame(self) -> None:
        emulator = self._blank_emulator(visible=False)
        emulator.frame_sequence = 0
        for command in (0x0D00, 0x0200, 0x0300, 0x047F, 0x059F):
            self.assertFalse(emulator._lcd_selector_begin_command(2, command))
        self.assertTrue(emulator._lcd_selector_begin_command(2, 0x0E00))

        words = [3, 0xF000, 0, 0x0FC0, 0, 0x003F]
        words.extend([0, 0] * (128 * 160 - 3))
        for word in words:
            self.assertTrue(emulator._lcd_selector_feed(2, word))

        self.assertEqual((emulator.config.width, emulator.config.height), (128, 160))
        self.assertEqual(emulator._lcd_protocol, "selector-rgb666")
        self.assertEqual(emulator._lcd_frame_protocol, "selector-rgb666")
        self.assertEqual(emulator.display_frame[:9],
                         bytes((255, 0, 0, 0, 255, 0, 0, 0, 255)))

    def test_selector_stream_requires_mode_and_valid_rgb666_high_words(self) -> None:
        emulator = self._blank_emulator(visible=False)
        for command in (0x0200, 0x0300, 0x047F, 0x059F):
            emulator._lcd_selector_begin_command(2, command)
        self.assertFalse(emulator._lcd_selector_begin_command(2, 0x0E00))

        emulator._lcd_selector_begin_command(2, 0x0D00)
        self.assertTrue(emulator._lcd_selector_begin_command(2, 0x0E00))
        self.assertFalse(emulator._lcd_selector_feed(2, 4))
        self.assertEqual(emulator.frame_sequence, 7)

    def test_packed_selector_rgb565_updates_exact_rectangle(self) -> None:
        emulator = self._blank_emulator(visible=False, width=128, height=160)
        for command in (0x0D01, 0x0201, 0x0302, 0x0402, 0x0502):
            self.assertFalse(emulator._lcd_selector_begin_command(2, command))
        self.assertTrue(emulator._lcd_selector_begin_command(2, 0x0E00))
        self.assertTrue(emulator._lcd_selector_feed(2, 0xF800))
        self.assertTrue(emulator._lcd_selector_feed(2, 0x07E0))

        offset = (2 * 128 + 1) * 3
        self.assertEqual(emulator.display_frame[offset:offset + 6],
                         bytes((255, 0, 0, 0, 255, 0)))
        self.assertEqual(emulator._lcd_frame_protocol, "selector-rgb565")
        self.assertEqual(emulator._lcd_selector_telemetry(), {
            "static_port": None,
            "static_reason": "writer-signature-not-found",
            "full_transfers": 0,
            "partial_transfers": 1,
            "recent": [{
                "window": [1, 2, 2, 2],
                "format": "rgb565",
                "words": 2,
                "full_screen": False,
                "instructions": 0,
                "frame_sequence": emulator.frame_sequence,
            }],
        })

    def test_proven_selector_reacquires_bus_after_parallel_traffic(self) -> None:
        emulator = self._routing_emulator(width=128, height=160)
        emulator._lcd_selector_full_transfers = 1
        emulator._lcd_selector_registers[0x0D] = 1
        emulator._lcd_protocol = "direct"
        port = (0x02000004, 2)
        pixels = emulator.config.width * emulator.config.height
        emulator._lcd_raw_streams[port] = deque([1] * (pixels - 1),
                                                 maxlen=pixels)
        emulator._lcd_raw_counts[port] = pixels - 1

        emulator._lcd_write(None, 0, 0x02000000, 2, 0, None)
        for command in (0x0201, 0x0302, 0x0402, 0x0502, 0x1500, 0x0E00):
            emulator._lcd_write(None, 0, 0x02000004, 2, command, None)
        self.assertEqual(emulator._lcd_protocol, "direct")
        self.assertEqual(emulator._lcd_selector_expected, 0)
        self.assertEqual(emulator._lcd_raw_counts[port], pixels - 1)
        self.assertFalse(emulator._lcd_raw_frames)
        emulator._lcd_write(None, 0, 0x02000000, 2, 1, None)
        for pixel in (0xF800, 0x07E0):
            emulator._lcd_write(None, 0, 0x02000004, 2, pixel, None)

        offset = (2 * 128 + 1) * 3
        self.assertEqual(
            emulator.display_frame[offset:offset + 6],
            bytes((255, 0, 0, 0, 255, 0)),
        )
        self.assertEqual(emulator._lcd_frame_protocol, "selector-rgb565")
        self.assertFalse(emulator._lcd_raw_frames)

    def test_proven_selector_does_not_capture_parallel_zero_command(self) -> None:
        emulator = self._routing_emulator(width=128, height=160)
        emulator._lcd_selector_full_transfers = 1
        emulator._lcd_protocol = "parallel-2"

        emulator._lcd_write(None, 0, 0x02000000, 2, 0, None)
        emulator._lcd_write(None, 0, 0x02000004, 2, 0x1234, None)

        self.assertEqual(emulator._lcd_protocol, "parallel-2")
        self.assertIsNone(emulator._lcd_selector_reacquire_index)
        self.assertEqual(
            emulator._lcd_raw_counts[(0x02000004, 2)], 1
        )

    def test_byte_window_rgb565_requires_exact_large_rectangle(self) -> None:
        emulator = self._routing_emulator(width=176, height=220)
        for address, value in zip(range(0x0200001A, 0x0200001E), (0, 0, 127, 63)):
            emulator._lcd_write(None, 0, address, 1, value, None)
        for index in range(128 * 64):
            pixel = 0xF800 if index == 0 else 0x07E0
            emulator._lcd_write(None, 0, 0x02000010, 1, pixel >> 8, None)
            emulator._lcd_write(None, 0, 0x02000011, 1, pixel & 0xFF, None)

        self.assertEqual(emulator._lcd_protocol, "window-byte-rgb565")
        self.assertEqual(emulator._lcd_frame_protocol, "window-byte-rgb565")
        self.assertEqual(emulator.display_frame[:6], bytes((255, 0, 0, 0, 255, 0)))

    @staticmethod
    def _write_byte_row_packet(emulator: QemuDecoder,
                               command: int, word: int) -> None:
        for address, value in ((0x02000000, 0), (0x02000000, command),
                               (0x02000002, word >> 8),
                               (0x02000002, word & 0xFF)):
            emulator._lcd_write(None, 0, address, 1, value, None)

    def _byte_page_setup(self, emulator, address=1):
        for command, word in ((0x05, 20), (0x10, 0), (0x11, address)):
            self._write_byte_row_packet(emulator, command, word)

    def test_byte_page_2bpp_unpacks_eight_vertical_pixels_lsb_first(self) -> None:
        emulator = self._routing_emulator(width=128, height=160)
        self._byte_page_setup(emulator)
        # Four levels repeated twice, with distinct high and low bytes.
        for x in range(128):
            self._write_byte_row_packet(emulator, 0x12, 0x1BE4 if x == 0 else 0)
        self.assertEqual(emulator.frame_sequence, 8)
        self.assertEqual(emulator._lcd_protocol, "byte-page-2bpp")
        for y, level in enumerate((0, 85, 170, 255, 255, 170, 85, 0)):
            offset = y * 128 * 3
            self.assertEqual(emulator.display_frame[offset:offset + 3],
                             bytes((level,)) * 3)
        self.assertFalse(any(emulator.display_frame[8 * 128 * 3:]))

    def test_byte_page_2bpp_reuses_setup_for_next_page(self) -> None:
        emulator = self._routing_emulator(width=128, height=160)
        self._byte_page_setup(emulator)
        for _ in range(128):
            self._write_byte_row_packet(emulator, 0x12, 0xFFFF)
        self._write_byte_row_packet(emulator, 0x11, 2)
        for _ in range(128):
            self._write_byte_row_packet(emulator, 0x12, 0xAAAA)
        self.assertEqual(emulator.frame_sequence, 9)
        self.assertEqual(emulator.display_frame[:8 * 128 * 3],
                         bytes((255,)) * (8 * 128 * 3))
        self.assertEqual(emulator.display_frame[8 * 128 * 3:16 * 128 * 3],
                         bytes((170,)) * (8 * 128 * 3))
        self.assertEqual(emulator._lcd_byte_020_row_events, [])

    def test_byte_page_2bpp_partial_runs_and_packed_column_address(self) -> None:
        for boundary in ((0x11, (9 << 5) | 20), (0x05, 20)):
            emulator = self._routing_emulator(width=128, height=160)
            self._byte_page_setup(emulator, (7 << 5) | 20)
            for _ in range(2):
                self._write_byte_row_packet(emulator, 0x12, 0xFFFF)
            self.assertEqual(emulator.frame_sequence, 7)
            self._write_byte_row_packet(emulator, *boundary)
            self.assertEqual(emulator.frame_sequence, 8)
            for y in range(152, 160):
                offset = (y * 128 + 7) * 3
                self.assertEqual(emulator.display_frame[offset - 3:offset + 9],
                                 bytes(3) + bytes((255,)) * 6 + bytes(3))
            # The boundary packet remains buffered and is replayed only once.
            replayed = []
            emulator._lcd_route_write = lambda *event: replayed.append(event[2:5])
            self._write_byte_row_packet(emulator, 0x06, 0)
            self.assertEqual(len(replayed), 8)

    def test_byte_page_2bpp_tail_at_last_column_publishes(self) -> None:
        emulator = self._routing_emulator(width=128, height=160)
        self._byte_page_setup(emulator, (127 << 5) | 20)
        self._write_byte_row_packet(emulator, 0x12, 0x5555)
        self.assertEqual(emulator.frame_sequence, 8)
        for y in range(152, 160):
            offset = (y * 128 + 127) * 3
            self.assertEqual(emulator.display_frame[offset:offset + 3], bytes((85,)) * 3)

    def test_byte_page_2bpp_unterminated_run_does_not_change_frame(self) -> None:
        emulator = self._routing_emulator(width=128, height=160)
        self._byte_page_setup(emulator)
        for _ in range(127):
            self._write_byte_row_packet(emulator, 0x12, 0xFFFF)
        self.assertEqual(emulator.frame_sequence, 7)
        self.assertFalse(any(emulator.framebuffer))

    def test_byte_page_2bpp_requires_setup_and_valid_address(self) -> None:
        for setup in ((), ((0x10, 0),), ((0x05, 20),),
                      ((0x05, 19), (0x10, 0)), ((0x05, 20), (0x10, 1))):
            emulator = self._routing_emulator(width=128, height=160)
            for packet in setup:
                self._write_byte_row_packet(emulator, *packet)
            self._write_byte_row_packet(emulator, 0x11, 1)
            for _ in range(128):
                self._write_byte_row_packet(emulator, 0x12, 0xFFFF)
            self.assertEqual(emulator.frame_sequence, 7)
            self.assertFalse(any(emulator.framebuffer))
        for address in (0, 21, (128 << 5) | 1):
            emulator = self._routing_emulator(width=128, height=160)
            self._byte_page_setup(emulator, address)
            for _ in range(128):
                self._write_byte_row_packet(emulator, 0x12, 0xFFFF)
            self.assertEqual(emulator.frame_sequence, 7)

    def test_byte_page_2bpp_interleaving_replays_and_resets(self) -> None:
        emulator = self._routing_emulator(width=128, height=160)
        self._byte_page_setup(emulator)
        for _ in range(7):
            self._write_byte_row_packet(emulator, 0x12, 0xFFFF)
        replayed = []
        emulator._lcd_route_write = lambda *event: replayed.append(event[2:5])
        emulator._lcd_write(None, 0, 0x02000004, 1, 0, None)
        self.assertEqual(len(replayed), 41)
        self.assertEqual(emulator.frame_sequence, 7)
        self.assertFalse(any(emulator.framebuffer))
        self.assertEqual(emulator._lcd_byte_020_row_stage, "")

    def test_byte_page_2bpp_malformed_packet_replays_each_event_once(self) -> None:
        for wrong in ((0x02000002, 2, 0), (0x02000002, 1, 256),
                      (0x02000004, 1, 0)):
            emulator = self._routing_emulator(width=128, height=160)
            replayed = []
            emulator._lcd_route_write = lambda *event: replayed.append(event[2:5])
            events = [(0x02000000, 1, 0), (0x02000000, 1, 5), wrong]
            for event in events:
                emulator._lcd_byte_020_row_write(*event)
            self.assertEqual(replayed, events)
            self.assertEqual(emulator._lcd_byte_020_row_stage, "")

    def test_byte_page_2bpp_zero_page_clears_published_pixels(self) -> None:
        emulator = self._routing_emulator(width=128, height=160)
        self._byte_page_setup(emulator)
        for word in (0xFFFF, 0):
            if word == 0:
                self._write_byte_row_packet(emulator, 0x11, 1)
            for _ in range(128):
                self._write_byte_row_packet(emulator, 0x12, word)
        self.assertEqual(emulator.display_frame[:8 * 128 * 3], bytes(8 * 128 * 3))
        self.assertEqual(emulator.frame_sequence, 9)

    def test_byte_page_2bpp_geometry_respects_explicit_override(self) -> None:
        for source, expected in (("auto-default", (128, 160)),
                                 ("override", (176, 220)),
                                 ("runtime:unrelated", (176, 220))):
            emulator = self._routing_emulator(width=176, height=220)
            emulator.config.display_geometry_source = source
            self._byte_page_setup(emulator)
            for _ in range(128):
                self._write_byte_row_packet(emulator, 0x12, 0xFFFF)
            self.assertEqual((emulator.config.width, emulator.config.height), expected)
            self.assertEqual(emulator.frame_sequence, 8 if source == "auto-default" else 7)

    def test_cursor_bgr444_sequence_updates_exact_horizontal_run(self) -> None:
        emulator = self._blank_emulator(visible=False, width=128, height=160)
        for command, argument in ((0x03, 1), (0x05, 2)):
            self.assertTrue(emulator._lcd_bgr444_begin_command(2, command))
            self.assertTrue(emulator._lcd_bgr444_feed(2, argument))
        self.assertTrue(emulator._lcd_bgr444_begin_command(2, 0x0B))
        self.assertTrue(emulator._lcd_bgr444_feed(2, 0x00FF))
        self.assertTrue(emulator._lcd_bgr444_feed(2, 0x0000))
        self.assertFalse(emulator._lcd_bgr444_begin_command(2, 0x2B))

        offset = (2 * 128 + 1) * 3
        self.assertEqual(emulator.display_frame[offset:offset + 6],
                         bytes((0, 255, 255, 0, 0, 0)))
        self.assertEqual(emulator._lcd_frame_protocol, "cursor-bgr444")

    def test_cursor_bgr444_full_raster_proves_unknown_geometry(self) -> None:
        emulator = self._blank_emulator(visible=False)
        emulator.frame_sequence = 0
        for y in range(160):
            for command, argument in ((0x03, 0), (0x05, y)):
                self.assertTrue(emulator._lcd_bgr444_begin_command(2, command))
                self.assertTrue(emulator._lcd_bgr444_feed(2, argument))
            self.assertTrue(emulator._lcd_bgr444_begin_command(2, 0x0B))
            for _ in range(128):
                self.assertTrue(emulator._lcd_bgr444_feed(2, 0x00FF))
        self.assertFalse(emulator._lcd_bgr444_begin_command(2, 0x2B))

        self.assertEqual((emulator.config.width, emulator.config.height), (128, 160))
        self.assertEqual(emulator.display_frame[:3], bytes((0, 255, 255)))

    def test_cursor_bgr444_replaces_chunk_flushed_gram_fallback(self) -> None:
        emulator = self._blank_emulator(
            visible=True, geometry_source="runtime:gram"
        )
        for y in range(160):
            for command, argument in ((0x03, 0), (0x05, y)):
                self.assertTrue(
                    emulator._lcd_bgr444_begin_command(2, command)
                )
                self.assertTrue(emulator._lcd_bgr444_feed(2, argument))
            self.assertTrue(emulator._lcd_bgr444_begin_command(2, 0x0B))
            for _ in range(128):
                self.assertTrue(emulator._lcd_bgr444_feed(2, 0x00FF))
        self.assertFalse(emulator._lcd_bgr444_begin_command(2, 0x2B))

        self.assertEqual(
            (emulator.config.width, emulator.config.height), (128, 160)
        )
        self.assertEqual(
            emulator.config.display_geometry_source,
            "runtime:cursor-bgr444",
        )
        self.assertEqual(emulator.display_frame[:3], bytes((0, 255, 255)))

    def test_cursor_bgr444_uses_rgb_nibble_order(self) -> None:
        emulator = self._blank_emulator(visible=False)

        self.assertEqual(emulator._lcd_bgr444_rgb565(0x0F00), 0xF800)
        self.assertEqual(emulator._lcd_bgr444_rgb565(0x000F), 0x001F)

    def test_page_lcd_publish_records_proven_protocol(self) -> None:
        emulator = self._blank_emulator(visible=False)
        emulator._lcd_protocol = "direct"
        emulator._lcd_page_bits_per_pixel = 1
        emulator._lcd_page_port = 0x02000000
        emulator._lcd_page_current = 0
        emulator._lcd_page_column_ready = True
        emulator._lcd_page_qualified = True
        renders = []
        emulator._lcd_page_render_current = lambda: renders.append(1) or True

        self.assertTrue(emulator._lcd_page_feed_data(0x02000004, 1, 1))
        emulator._lcd_page_flush_current()
        emulator._lcd_page_flush_current()

        self.assertEqual(emulator._lcd_frame_protocol, "page-1bpp")
        self.assertEqual(renders, [1])

    def test_page_lcd_metadata_supplies_only_an_unambiguous_width(self) -> None:
        self.assertEqual(
            detect_lcd_width_hint(b"m.LCD_PIXEL\0" b"128112\0"), 128
        )
        self.assertIsNone(detect_lcd_width_hint(
            b"m.LCD_PIXEL\0" b"128112\0"
            b"m.LCD_PIXEL\0" b"176202\0"
        ))

    def test_page_lcd_layout_separates_two_planes_from_physical_width(self) -> None:
        self.assertEqual(QemuDecoder._lcd_page_layout(256, 128), (128, 2))
        self.assertEqual(QemuDecoder._lcd_page_layout(128, 128), (128, 1))
        self.assertEqual(QemuDecoder._lcd_page_layout(256, None), (256, 1))

    def test_page_descriptor_width_requires_consistent_plane_extent(self) -> None:
        image = bytearray(snippet("test_lcd_geometry", "page_initializer"))
        image.extend(bytes(0x7C - len(image)))
        image[0x78:0x7C] = (0x01180000).to_bytes(4, "little")
        self.assertEqual(detect_lcd_width_hint(image), 128)
        self.assertEqual(detect_lcd_width_hint(
            image + b"m.LCD_PIXEL\0" b"176220\0"), 176)
        image[18] = 13  # Plane extent no longer agrees with viewport height.
        self.assertIsNone(detect_lcd_width_hint(image))
        image[18] = 14
        image[0x78:0x7C] = (0x03000000).to_bytes(4, "little")
        self.assertIsNone(detect_lcd_width_hint(image))
        image[0x78:0x7C] = (0x02000000 - 0x2C).to_bytes(4, "little")
        self.assertIsNone(detect_lcd_width_hint(image))

    def test_dual_page_ports_require_shared_initializer_and_buffer_extent(self) -> None:
        image = bytearray(0x200)
        image[:54] = snippet("test_lcd_geometry", "page_initializer")
        image[0x78:0x7C] = (0x01180000).to_bytes(4, "little")
        start = 0x100
        image[start:start + 34] = bytes.fromhex(
            "004f0021381c00000000004b391c00201a1f00000000"
            "004b01201a1f004900000000")
        for offset, literal, value in (
                (0, 0x180, 0x011A0000), (10, 0x184, 0x02800004),
                (22, 0x188, 0x02000004), (28, 0x18C, 0x011A0E00)):
            position = start + offset
            image[position] = (literal - ((position + 4) & ~3)) // 4
            image[literal:literal + 4] = value.to_bytes(4, "little")
        for offset in (18, 30):
            position = start + offset
            delta = -(position + 4) & 0x7FFFFF
            image[position:position + 4] = (
                (0xF000 | (delta >> 12)).to_bytes(2, "little")
                + (0xF800 | ((delta >> 1) & 0x7FF)).to_bytes(2, "little"))
        self.assertEqual(find_dual_page_ports(image), (0x02800000, 0x02000000))
        for position, replacement in (
                (start + 30, b"\0\0\0\0"),  # No shared initializer.
                (0x18C, (0x011A0D00).to_bytes(4, "little")),
                (0x188, (0x02800004).to_bytes(4, "little")),
                (0x188, (0x02200004).to_bytes(4, "little")),
                (0x188, (0x02C00004).to_bytes(4, "little")),
                (0x188, (0x03000004).to_bytes(4, "little"))):
            with self.subTest(position=position, replacement=replacement):
                changed = image.copy()
                changed[position:position + 4] = replacement
                self.assertIsNone(find_dual_page_ports(changed))

    def test_page_lcd_two_planes_render_msb_then_lsb_as_four_grays(self) -> None:
        emulator = self._blank_emulator(visible=False, width=128, height=128)
        emulator._lcd_page_width = 128
        emulator._lcd_page_height = 128
        emulator._lcd_page_bits_per_pixel = 2
        emulator._lcd_page_ram = bytearray(16 * 256)
        emulator._lcd_page_ram[:8] = bytes((1, 0, 0, 1, 1, 1, 0, 0))

        self.assertTrue(emulator._lcd_page_render_all())

        self.assertEqual(
            emulator.framebuffer[:12],
            bytes((170, 170, 170, 85, 85, 85, 255, 255, 255, 0, 0, 0)),
        )

    def test_page_lcd_cached_shades_match_all_two_plane_bytes(self) -> None:
        emulator = self._blank_emulator(visible=False, width=1, height=8)
        emulator._lcd_page_width = 1
        emulator._lcd_page_height = 8
        emulator._lcd_page_bits_per_pixel = 2
        emulator._lcd_page_ram = bytearray(16 * 256)

        for first in range(256):
            for second in range(256):
                emulator._lcd_page_ram[:2] = bytes((first, second))
                emulator._lcd_page_render_column(0, 0)
                expected = bytes(
                    channel
                    for bit in range(8)
                    for channel in (((((first >> bit) & 1) << 1)
                                      | ((second >> bit) & 1)) * 85,) * 3
                )
                self.assertEqual(emulator.framebuffer, expected)

        self.assertEqual(len(emulator._lcd_page_shade_cache), 1024)
        self.assertFalse(emulator._lcd_page_render_column(0, 0))

    def test_low_byte_strh_page_scan_is_2bpp_without_raw_takeover(self) -> None:
        emulator = self._routing_emulator()
        first_row = bytes((1, 0, 0, 1, 1, 1, 0, 0)) + bytes(248)
        for page in range(2, 16):
            for command in (0xB0 + page, 0x10, 0x00):
                emulator._lcd_write(None, 0, 0x02800000, 2, command, None)
            for value in first_row if page == 2 else bytes(256):
                emulator._lcd_write(None, 0, 0x02800004, 2, value, None)
        emulator._lcd_write(None, 0, 0x02800000, 2, 0xB2, None)

        self.assertTrue(emulator._lcd_page_qualified)
        self.assertEqual(emulator._lcd_page_bits_per_pixel, 2)
        self.assertEqual(
            emulator.display_frame[16 * 128 * 3:16 * 128 * 3 + 12],
            bytes((170, 170, 170, 85, 85, 85, 255, 255, 255, 0, 0, 0)),
        )
        self.assertFalse(emulator._lcd_raw_frames)

        count = emulator._lcd_page_data_count
        ram = bytes(emulator._lcd_page_ram)
        emulator._lcd_write(None, 0, 0x02800000, 2, 0x01B2, None)
        emulator._lcd_write(None, 0, 0x02800004, 2, 0x0101, None)
        self.assertEqual(emulator._lcd_page_data_count, count)
        self.assertEqual(bytes(emulator._lcd_page_ram), ram)

    def test_rendered_page_rejects_other_aperture_unframed_scanout(self) -> None:
        emulator = self._routing_emulator()
        first_row = bytes((1, 0, 0, 1, 1, 1, 0, 0)) + bytes(248)
        for page in range(2, 16):
            for command in (0xB0 + page, 0x10, 0x00):
                emulator._lcd_write(None, 0, 0x02800000, 2, command, None)
            for value in first_row if page == 2 else bytes(256):
                emulator._lcd_write(None, 0, 0x02800004, 2, value, None)
        emulator._lcd_write(None, 0, 0x02800000, 2, 0xB2, None)
        self.assertTrue(emulator._lcd_page_qualified)
        self.assertTrue(emulator._lcd_page_geometry_rendered)
        self.assertEqual(emulator._lcd_page_bits_per_pixel, 2)
        self.assertEqual(emulator._lcd_frame_protocol, "page-2bpp")
        ram = bytes(emulator._lcd_page_ram)
        before = emulator.display_snapshot()
        sequence = emulator.frame_sequence

        for _ in range(128 * 128):
            emulator._lcd_write(None, 0, 0x02000004, 2, 0x001F, None)

        self.assertEqual(bytes(emulator._lcd_page_ram), ram)
        self.assertEqual(emulator.display_snapshot(), before)
        self.assertEqual(emulator.frame_sequence, sequence)
        self.assertEqual(emulator._lcd_frame_protocol, "page-2bpp")
        port = (0x02000004, 2)
        self.assertEqual(emulator._lcd_raw_counts[port], 128 * 128)
        self.assertEqual(tuple(emulator._lcd_raw_streams[port]),
                         (0x001F,) * (128 * 128))
        self.assertEqual(emulator._lcd_raw_frames[port], 0)

    def test_028_parallel_window_promotes_complete_direct_grammar(self) -> None:
        emulator = self._routing_emulator(width=2, height=2)
        emulator._lcd_protocol = "parallel-2"
        for address, value in (
            (0x02800000, 0x75),
            (0x02800004, 0x00),
            (0x02800004, 0x01),
            (0x02800000, 0x15),
            (0x02800004, 0x00),
            (0x02800004, 0x01),
        ):
            emulator._lcd_write(None, 0, address, 2, value, None)

        self.assertEqual(emulator._lcd_protocol, "parallel-2")
        self.assertEqual(emulator._lcd_command, 0)
        self.assertEqual(emulator._lcd_args, [])
        for address, value in (
            (0x02800000, 0x5C),
            (0x02800004, 0xF800),
            (0x02800004, 0x07E0),
            (0x02800004, 0x001F),
            (0x02800004, 0xFFFF),
        ):
            emulator._lcd_write(None, 0, address, 2, value, None)

        self.assertEqual(emulator._lcd_protocol, "direct")
        self.assertEqual(emulator._lcd_028_direct_probe, [])
        self.assertEqual(
            emulator.display_frame,
            bytes((255, 0, 0, 0, 255, 0, 0, 0, 255, 255, 255, 255)),
        )

    def test_028_full_raster_promotes_left_aligned_rgb444(self) -> None:
        emulator = self._routing_emulator(width=120, height=160)
        emulator.config.display_geometry_source = "auto-default"
        emulator._lcd_protocol = "parallel-2"
        for address, value in (
            (0x02800000, 0x75), (0x02800004, 0),
            (0x02800004, 159), (0x02800000, 0x15),
            (0x02800004, 0), (0x02800004, 119),
            (0x02800000, 0x5C),
        ):
            emulator._lcd_write(None, 0, address, 2, value, None)
        payload = [0xF000, 0x0F00, 0x00F0, 0x25F0]
        payload += [(value << 12) | (value << 8) | (value << 4)
                    for value in range(16)]
        payload += [0xFFF0] * (120 * 160 - len(payload))
        for value in payload:
            emulator._lcd_write(None, 0, 0x02800004, 2, value, None)

        self.assertTrue(emulator._lcd_028_rgb444_qualified)
        self.assertEqual(emulator._lcd_frame_protocol, "direct-rgb444")
        self.assertEqual(emulator.config.display_geometry_source,
                         "runtime:direct-rgb444")
        self.assertEqual(emulator.display_frame[:12], bytes((
            255, 0, 0, 0, 255, 0, 0, 0, 255, 33, 85, 255,
        )))

    def test_028_rgb444_qualification_follows_low_information_frame(self) -> None:
        emulator = self._routing_emulator(width=120, height=160)
        emulator.config.display_geometry_source = "auto-default"
        emulator._lcd_protocol = "parallel-2"

        def frame(payload: list[int]) -> None:
            for address, value in (
                (0x02800000, 0x75), (0x02800004, 0),
                (0x02800004, 159), (0x02800000, 0x15),
                (0x02800004, 0), (0x02800004, 119),
                (0x02800000, 0x5C),
            ):
                emulator._lcd_write(None, 0, address, 2, value, None)
            for value in payload:
                emulator._lcd_write(None, 0, 0x02800004, 2, value, None)

        frame([0xFFF0] * (120 * 160))
        self.assertEqual(emulator.frame_sequence, 8)
        self.assertEqual(emulator._lcd_frame_protocol, "direct")
        self.assertFalse(emulator._lcd_028_rgb444_qualified)
        self.assertEqual(emulator._lcd_028_direct_probe, [])

        varied = [0xF000, 0x0F00, 0x00F0, 0x25F0]
        varied += [(value << 12) | (value << 8) | (value << 4)
                   for value in range(16)]
        frame(varied + [0xFFF0] * (120 * 160 - len(varied)))
        self.assertEqual(emulator.frame_sequence, 9)
        self.assertEqual(emulator._lcd_frame_protocol, "direct-rgb444")
        self.assertTrue(emulator._lcd_028_rgb444_qualified)
        self.assertEqual(emulator._lcd_028_direct_probe, [])

    def test_byte_command_datctl_selects_halfword_rgb444(self) -> None:
        for setup, expected in (([0x0D, 0x20, 0x0C, 0], True),
                                ([0x0D, 0x20, 0x0C, 1], False),
                                ([0x0D, 0x20, 0x0C, 0, 0], False)):
            emulator = self._routing_emulator(width=3, height=1)

            def write(command: bool, value: int, size: int = 1) -> None:
                address = 0x02000000 if command else 0x02000002
                emulator._lcd_write(None, 0, address, size, value, None)

            write(True, 0xCA)
            for value in setup:
                write(False, value)
            write(True, 0xBC)
            for value in (1, 0, 2):
                write(False, value)
            self.assertEqual(getattr(emulator, "_lcd_020_rgb444", False), expected)
            for command, values in ((0x15, (0, 2)), (0x75, (0, 0)), (0x5C, ())):
                write(True, command)
                for value in values:
                    write(False, value)
            write(False, 0xF000, 2)
            write(False, 0x00F0, 2)
            write(False, 0x01A0, 2)
            if expected:
                self.assertEqual(emulator.display_frame[:9],
                                 bytes((255, 0, 0, 0, 0, 255, 0, 17, 170)))
                write(True, 0xCA)
                write(True, 0xBC)
                self.assertTrue(emulator._lcd_020_rgb444)
                for value in (1, 0, 0):
                    write(False, value)
                self.assertFalse(emulator._lcd_020_rgb444)

    def test_028_bc_selects_rgb444_nibble_and_column_major(self) -> None:
        emulator = self._routing_emulator(width=120, height=160)
        emulator.config.display_geometry_source = "runtime:direct-window"

        def write(command: bool, value: int) -> None:
            address = 0x02800000 if command else 0x02800004
            emulator._lcd_write(None, 0, address, 2, value, None)

        def window(x0: int, x1: int, y0: int, y1: int) -> None:
            write(True, 0x75)
            write(False, y0)
            write(False, y1)
            write(True, 0x15)
            write(False, x0)
            write(False, x1)
            write(True, 0x5C)

        write(True, 0xBC)
        write(False, 2)
        write(False, 1)
        write(False, 2)
        window(0, 1, 0, 0)
        write(False, 0xF000)
        write(False, 0x00F0)
        self.assertEqual(emulator.display_frame[:6], bytes((255, 0, 0, 0, 0, 255)))

        write(True, 0xBC)
        write(False, 2)
        write(False, 1)
        write(False, 4)
        window(0, 1, 1, 1)
        write(False, 0x0F00)
        write(False, 0x000F)
        row = 120 * 3
        self.assertEqual(emulator.display_frame[row:row + 6],
                         bytes((255, 0, 0, 0, 0, 255)))

        write(True, 0xBC)
        write(False, 6)
        write(False, 1)
        write(False, 4)
        window(2, 3, 4, 6)
        for value in (0x0F00, 0x00F0, 0x0FF0, 0x000F, 0x0F0F, 0x00FF):
            write(False, value)
        rgb = ((255, 0, 0), (0, 255, 0), (255, 255, 0),
               (0, 0, 255), (255, 0, 255), (0, 255, 255))
        actual = tuple(
            tuple(emulator.display_frame[(y * 120 + x) * 3:(y * 120 + x) * 3 + 3])
            for x in range(2, 4) for y in range(4, 7)
        )
        self.assertEqual(actual, rgb)

    def test_028_be_word_packets_require_initializer_and_stream_22(self) -> None:
        def packet(target: QemuDecoder, command: int, data: int) -> None:
            for address, value in (
                    (0x02800000, command >> 8),
                    (0x02800000, command & 0xFF),
                    (0x02800002, data >> 8),
                    (0x02800002, data & 0xFF)):
                target._lcd_write(None, 0, address, 1, value, None)

        miss = self._routing_emulator(width=176, height=220)
        packet(miss, 0, 2)
        self.assertFalse(miss._lcd_028_be_word_qualified)
        self.assertEqual(miss._lcd_028_be_word_events, [])

        emulator = self._routing_emulator(width=176, height=220)
        for command, data in ((0, 1), (3, 0x6478), (12, 1),
                              (4, 0x0648), (3, 0x6C78)):
            packet(emulator, command, data)
        self.assertTrue(emulator._lcd_028_be_word_qualified)
        for command, data in ((0x16, 0x7F00), (0x17, 0x8E00),
                              (0x21, 0), (0x22, 0xF800),
                              (0x22, 0x07E0), (0x07, 0)):
            packet(emulator, command, data)

        self.assertEqual((emulator.config.width, emulator.config.height),
                         (128, 143))
        self.assertEqual(emulator.display_frame[:6],
                         bytes((255, 0, 0, 0, 255, 0)))

    def test_028_byte_rgb332_requires_complete_full_window(self) -> None:
        emulator = self._routing_emulator(width=176, height=220)

        def frame(target: QemuDecoder, x1: int, payload: bytes) -> None:
            for address, value in ((0x02800000, 0x75), (0x02800004, 0),
                                   (0x02800004, 159), (0x02800000, 0x15),
                                   (0x02800004, 0), (0x02800004, x1),
                                   (0x02800000, 0x5C)):
                target._lcd_write(None, 0, address, 1, value, None)
            for value in payload:
                target._lcd_write(None, 0, 0x02800004, 1, value, None)

        frame(emulator, 119, bytes((0xFD,)) * (120 * 160))
        self.assertEqual((emulator.config.width, emulator.config.height), (120, 160))
        self.assertEqual(emulator._lcd_protocol, "direct-rgb332")
        self.assertEqual(emulator.display_frame[:3], bytes((255, 255, 85)))
        self.assertEqual(emulator.frame_sequence, 8)

        for address, value in ((0x02800000, 0x75), (0x02800004, 2),
                               (0x02800004, 2), (0x02800000, 0x15),
                               (0x02800004, 1), (0x02800004, 1),
                               (0x02800000, 0x5C), (0x02800004, 0xFF)):
            emulator._lcd_write(None, 0, address, 1, value, None)
        pixel = (2 * 120 + 1) * 3
        self.assertEqual(emulator.display_frame[pixel:pixel + 3], b"\xff\xff\xff")

        for address, value in ((0x02800000, 0x75), (0x02800004, 3),
                               (0x02800004, 3), (0x02800000, 0x15),
                               (0x02800004, 2), (0x02800004, 2),
                               (0x02800000, 0x5C), (0x02800004, 0xE3)):
            emulator._lcd_write(None, 0, address, 2, value, None)
        pixel = (3 * 120 + 2) * 3
        self.assertEqual(emulator.display_frame[pixel:pixel + 3], b"\xff\x00\xff")
        self.assertEqual(emulator._lcd_protocol, "direct-rgb332")

        for address, value in ((0x02800000, 0x75), (0x02800004, 4),
                               (0x02800004, 4), (0x02800000, 0x15),
                               (0x02800004, 3), (0x02800004, 3),
                               (0x02800000, 0x5C), (0x02800004, 0xF800)):
            emulator._lcd_write(None, 0, address, 2, value, None)
        pixel = (4 * 120 + 3) * 3
        self.assertEqual(emulator.display_frame[pixel:pixel + 3], b"\xff\x00\x00")
        self.assertEqual(emulator._lcd_protocol, "direct")

        near_miss = self._routing_emulator(width=176, height=220)
        frame(near_miss, 62, bytes((0xFF,)) * (63 * 160))
        self.assertEqual((near_miss.config.width, near_miss.config.height), (176, 220))
        self.assertFalse(near_miss._lcd_028_rgb332_qualified)

    def test_qualified_rgb332_interrupted_window_preserves_pixel_prefix(self) -> None:
        emulator = self._routing_emulator(width=120, height=160)
        emulator._lcd_028_rgb332_qualified = True
        def write(address, value):
            emulator._lcd_write(None, 0, address, 2, value, None)
        def window(y0, y1, x0, x1):
            for address, value in ((0, 0x75), (4, y0), (4, y1),
                                   (0, 0x15), (4, x0), (4, x1), (0, 0x5c)):
                write(0x02800000 + address, value)
        window(11, 84, 0, 119)
        for _ in range(121):
            write(0x02800004, 0xdc)
        # Status refresh preempts an incomplete body; its command also starts
        # a new RGB332 window rather than entering the RGB565 fallback.
        window(0, 0, 0, 1)
        write(0x02800004, 0xe0)
        write(0x02800004, 0x03)
        pixels = emulator.display_frame
        self.assertEqual(pixels[:6], bytes((255, 0, 0, 0, 0, 255)))
        first = 11 * 120 * 3
        self.assertEqual(pixels[first:first + 121 * 3], bytes((218, 255, 0)) * 121)
        self.assertEqual(pixels[first + 121 * 3:first + 122 * 3], bytes(3))
        self.assertEqual(emulator._lcd_protocol, "direct-rgb332")
        self.assertFalse(emulator._lcd_028_rgb332_probe)

    def test_rgb332_command_width_change_keeps_qualified_partial_pixels(self) -> None:
        for first_size, next_size in ((1, 2), (2, 1)):
            emulator = self._routing_emulator(width=120, height=160)
            emulator._lcd_028_rgb332_qualified = True
            def window(y, size):
                for address, value in ((0, 0x75), (4, y), (4, y),
                                       (0, 0x15), (4, 0), (4, 2), (0, 0x5c)):
                    emulator._lcd_write(None, 0, 0x02800000 + address, size, value, None)
            window(11, first_size)
            emulator._lcd_write(None, 0, 0x02800004, first_size, 0xdc, None)
            window(0, next_size)
            for value in (0xe0, 0x1c, 0x03):
                emulator._lcd_write(None, 0, 0x02800004, next_size, value, None)
            offset = 11 * 120 * 3
            self.assertEqual(emulator.display_frame[offset:offset + 3], bytes((218, 255, 0)))
            self.assertEqual(emulator.display_frame[:9], bytes((255, 0, 0, 0, 255, 0, 0, 0, 255)))
            self.assertEqual(emulator._lcd_protocol, "direct-rgb332")

    def test_unknown_rgb332_partial_window_does_not_qualify(self) -> None:
        emulator = self._routing_emulator(width=120, height=160)
        for address, value in ((0, 0x75), (4, 0), (4, 159),
                               (0, 0x15), (4, 0), (4, 119), (0, 0x5c),
                               (4, 0xdc), (0, 0x75)):
            emulator._lcd_write(None, 0, 0x02800000 + address, 1, value, None)
        self.assertFalse(emulator._lcd_028_rgb332_qualified)
        self.assertNotEqual(emulator.display_frame[:3], bytes((218, 255, 0)))

    def test_rgb332_partial_column_window_commits_before_bc_mode_change(self) -> None:
        emulator = self._routing_emulator(width=120, height=160)
        emulator._lcd_028_rgb332_qualified = True
        emulator._lcd_028_rgb332_column_major = True
        for address, value in ((0, 0x75), (4, 4), (4, 6),
                               (0, 0x15), (4, 2), (4, 3), (0, 0x5c),
                               (4, 0xe0), (4, 0x1c), (0, 0xbc), (4, 0x2a)):
            emulator._lcd_write(None, 0, 0x02800000 + address, 1, value, None)
        for x, y, color in ((2, 4, (255, 0, 0)), (2, 5, (0, 255, 0))):
            offset = (y * 120 + x) * 3
            self.assertEqual(emulator.display_frame[offset:offset + 3], bytes(color))
        self.assertFalse(emulator._lcd_028_rgb332_column_major)

    def test_rgb332_bc_traversal_preserves_asymmetric_window(self) -> None:
        emulator = self._routing_emulator(width=120, height=160)
        emulator._lcd_028_rgb332_qualified = True

        def write(address: int, value: int, size: int = 1) -> None:
            emulator._lcd_write(None, 0, address, size, value, None)

        colors = (0xE0, 0x1C, 0x03, 0xFF, 0x00, 0xFC)
        rgb = [bytes(((v >> 5) * 255 // 7,
                     (v >> 2 & 7) * 255 // 7, (v & 3) * 255 // 3))
               for v in colors]
        for mode, order in ((0x2E, (0, 3, 1, 4, 2, 5)),
                            (0x2A, (0, 1, 2, 3, 4, 5)),
                            (0x6E, (0, 1, 2, 3, 4, 5))):
            write(0x02800000, 0xBC)
            write(0x02800004, mode)
            # Further BC parameters must not overwrite its first argument.
            write(0x02800004, 1)
            for address, value in ((0x02800000, 0x75), (0x02800004, 4),
                                   (0x02800004, 6), (0x02800000, 0x15),
                                   (0x02800004, 2), (0x02800004, 3),
                                   (0x02800000, 0x5C)):
                write(address, value)
            for value in colors:
                write(0x02800004, value)
            actual = b"".join(emulator.display_frame[(y * 120 + x) * 3:
                                                   (y * 120 + x) * 3 + 3]
                              for y in range(4, 7) for x in range(2, 4))
            self.assertEqual(actual, b"".join(rgb[i] for i in order))
        write(0x02800000, 0xBC)
        write(0x02800004, 0x2E, size=2)
        self.assertFalse(emulator._lcd_028_rgb332_column_major)
        write(0x02800000, 0xBC)
        write(0x02800000, 0x75)
        write(0x02800004, 0x2E)
        self.assertFalse(emulator._lcd_028_rgb332_column_major)

    def test_qualified_packed_21_cursor_keeps_xy(self) -> None:
        def write(emulator: QemuDecoder, command: int, value: int) -> None:
            emulator._lcd_write(None, 0, 0x02000000, 2, command, None)
            emulator._lcd_write(None, 0, 0x02000002, 2, value, None)

        emulator = self._routing_emulator(width=128, height=160)
        for command, value in ((0x16, 0x7F00), (0x17, 0x9F00),
                               (0x05, 0x0230), (0x20, 0)):
            write(emulator, command, value)
        write(emulator, 0x21, 0x2006)
        emulator._lcd_write(None, 0, 0x02000000, 2, 0x22, None)
        for _ in range(6):
            emulator._lcd_write(None, 0, 0x02000002, 2, 0xFFFF, None)

        expected = (0x20 * 128 + 6) * 3
        self.assertEqual(emulator.framebuffer[expected:expected + 18],
                         b"\xff" * 18)
        self.assertEqual(emulator.framebuffer[6 * 128 * 3:6 * 128 * 3 + 18],
                         b"\0" * 18)

        legacy = self._routing_emulator(width=128, height=160)
        write(legacy, 0x20, 0)
        write(legacy, 0x21, 0x2006)
        self.assertEqual(legacy._lcd_gram_cursor, [0, 6])

    def test_parallel_44_45_window_promotes_full_geometry(self) -> None:
        emulator = self._routing_emulator(width=176, height=220)
        for command, value in ((0x44, 0x7F00), (0x45, 0x9F00)):
            emulator._lcd_write(None, 0, 0x02000000, 2, command, None)
            emulator._lcd_write(None, 0, 0x02000002, 2, value, None)
        emulator._lcd_write(None, 0, 0x02000000, 2, 0x22, None)

        self.assertEqual((emulator.config.width, emulator.config.height),
                         (128, 160))
        self.assertEqual(emulator.config.display_geometry_source,
                         "runtime:direct-window")
        self.assertEqual(emulator._lcd_expected, 128 * 160)

        near_miss = self._routing_emulator(width=176, height=220)
        for command, value in ((0x44, 0x7E00), (0x45, 0x9F00)):
            near_miss._lcd_write(None, 0, 0x02000000, 2, command, None)
            near_miss._lcd_write(None, 0, 0x02000002, 2, value, None)
        near_miss._lcd_write(None, 0, 0x02000000, 2, 0x22, None)
        self.assertEqual((near_miss.config.width, near_miss.config.height),
                         (176, 220))
        self.assertEqual(near_miss._lcd_window_axis_mask, 0)

    def test_parallel_subwindow_beats_stale_gram_cursor(self) -> None:
        emulator = self._routing_emulator(width=6, height=4)
        emulator._lcd_protocol = "parallel-2"
        emulator._lcd_x, emulator._lcd_y = [1, 2], [0, 1]
        emulator._lcd_gram_addressed = True
        emulator._lcd_gram_cursor = [5, 3]

        emulator._lcd_begin_command(0x22)
        for pixel in (0xF800, 0x07E0, 0x001F, 0xFFFF):
            emulator._lcd_feed_parallel_data(0x02800002, 2, pixel)

        self.assertEqual(emulator.display_frame[3:6], bytes((255, 0, 0)))
        self.assertEqual(emulator.display_frame[6:9], bytes((0, 255, 0)))
        self.assertEqual(emulator.display_frame[21:24], bytes((0, 0, 255)))
        self.assertEqual(emulator.display_frame[24:27], b"\xff" * 3)
        self.assertEqual(emulator.display_frame[-3:], b"\0\0\0")

    def test_028_direct_probe_replays_parallel_page_near_miss(self) -> None:
        emulator = self._routing_emulator()
        emulator._lcd_protocol = "parallel-2"
        for address, value in (
            (0x02800000, 0x75),
            (0x02800004, 0x00),
            (0x02800002, 0x0000),
            (0x02800000, 0xB2),
            (0x02800000, 0x10),
            (0x02800000, 0x00),
            (0x02800004, 0x01),
        ):
            emulator._lcd_write(None, 0, address, 2, value, None)

        self.assertEqual(emulator._lcd_protocol, "parallel-2")
        self.assertEqual(emulator._lcd_028_direct_probe, [])
        self.assertEqual(emulator._lcd_page_current, 2)
        self.assertTrue(emulator._lcd_page_column_ready)
        self.assertEqual(emulator._lcd_page_data_count, 1)

    def test_word_page_packets_do_not_join_raw_raster(self) -> None:
        emulator = self._routing_emulator()
        port = (0x02000004, 2)
        for page in (2, 3):
            for command in (0xB0 + page, 0x12, 0x00):
                emulator._lcd_write(None, 0, 0x02000000, 2, command, None)
            for _ in range(96):
                emulator._lcd_write(None, 0, 0x02000004, 2, 0x001F, None)

        self.assertEqual(emulator.frame_sequence, 7)
        self.assertEqual(emulator._lcd_raw_frames[port], 0)
        self.assertEqual(emulator._lcd_raw_counts[port], 0)
        self.assertEqual(len(emulator._lcd_raw_streams[port]), 0)
        self.assertEqual(emulator.lcd_port_writes[port], 192)
        self.assertFalse(emulator._lcd_page_qualified)
        self.assertIsNone(emulator._lcd_page_port)

    def test_lowbyte_page_packets_do_not_join_raw_raster(self) -> None:
        emulator = self._routing_emulator(width=128, height=160)
        port = (0x02000004, 2)
        for page in range(8):
            for command in (0xB0 + page, 0x10, 0x04):
                emulator._lcd_write(None, 0, 0x02000000, 1, command, None)
            for _ in range(96):
                emulator._lcd_write(None, 0, 0x02000004, 2, 0x001F, None)

        self.assertEqual(emulator.frame_sequence, 7)
        self.assertEqual(emulator._lcd_raw_frames[port], 0)
        self.assertEqual(emulator._lcd_raw_counts[port], 0)
        self.assertEqual(len(emulator._lcd_raw_streams.get(port, ())), 0)
        self.assertEqual(emulator.lcd_port_writes[(0x02000000, 1)], 24)
        self.assertEqual(emulator.lcd_port_writes[port], 768)

    def test_lowbyte_sidecar_requires_two_adjacent_rows_before_suppression(self) -> None:
        emulator = self._routing_emulator(width=128, height=160)
        port = (0x02000004, 2)
        for page in (0, 1):
            for command in (0xB0 + page, 0x10, 0x04):
                emulator._lcd_write(None, 0, 0x02000000, 1, command, None)
            for _ in range(96):
                emulator._lcd_write(None, 0, 0x02000004, 2, 0x001F, None)
            if page == 0:
                self.assertEqual(emulator._lcd_lowbyte_page_rows, 1)
                self.assertEqual(len(emulator._lcd_lowbyte_page_words), 96)
                self.assertEqual(emulator._lcd_raw_counts[port], 0)

        self.assertEqual(emulator._lcd_lowbyte_page_rows, 2)
        self.assertEqual(emulator._lcd_lowbyte_page_words, [])
        self.assertEqual(emulator._lcd_raw_counts[port], 0)
        self.assertEqual(emulator.frame_sequence, 7)
        self.assertEqual(emulator._lcd_protocol, "parallel-2")

    def test_lowbyte_sidecar_replays_wrong_column_and_wide_word(self) -> None:
        wrong_column = self._routing_emulator(width=128, height=160)
        port = (0x02000004, 2)
        for command in (0xB0, 0x10, 0x05):
            wrong_column._lcd_write(None, 0, 0x02000000, 1, command, None)
        for _ in range(96):
            wrong_column._lcd_write(None, 0, 0x02000004, 2, 0x001F, None)
        self.assertEqual(wrong_column._lcd_raw_counts[port], 96)

        wide_word = self._routing_emulator(width=128, height=160)
        for command in (0xB0, 0x10, 0x04):
            wide_word._lcd_write(None, 0, 0x02000000, 1, command, None)
        for _ in range(95):
            wide_word._lcd_write(None, 0, 0x02000004, 2, 0x001F, None)
        wide_word._lcd_write(None, 0, 0x02000004, 2, 0x0101, None)
        self.assertEqual(wide_word._lcd_raw_counts[port], 96)
        self.assertEqual(wide_word._lcd_lowbyte_page_stage, "")

    def test_lowbyte_sidecar_replays_on_size2_base_or_other_port(self) -> None:
        size2_base = self._routing_emulator(width=128, height=160)
        port = (0x02000004, 2)
        size2_base._lcd_write(None, 0, 0x02000000, 1, 0xB0, None)
        size2_base._lcd_write(None, 0, 0x02000000, 2, 0x10, None)
        size2_base._lcd_write(None, 0, 0x02000000, 1, 0x04, None)
        for _ in range(96):
            size2_base._lcd_write(None, 0, 0x02000004, 2, 0x001F, None)
        self.assertEqual(size2_base._lcd_raw_counts[port], 96)

        other_port = self._routing_emulator(width=128, height=160)
        for command in (0xB0, 0x10, 0x04):
            other_port._lcd_write(None, 0, 0x02000000, 1, command, None)
        for _ in range(95):
            other_port._lcd_write(None, 0, 0x02000004, 2, 0x001F, None)
        other_port._lcd_write(None, 0, 0x02000002, 2, 0x001F, None)
        self.assertEqual(other_port._lcd_raw_counts[port], 95)
        self.assertEqual(other_port._lcd_raw_counts[(0x02000002, 2)], 1)
        self.assertEqual(other_port._lcd_lowbyte_page_stage, "")

    def test_byte_020_page_scan_requires_zero_column_byte_grammar(self) -> None:
        def page_scan(emulator: QemuDecoder, size: int,
                      column_high: int = 0x10, include_low: bool = True) -> None:
            for page in range(16):
                commands = (0xB0 + page, column_high)
                if include_low:
                    commands += (0x00,)
                for command in commands:
                    emulator._lcd_write(None, 0, 0x02000000, size, command, None)
                values = bytes((1,)) + bytes(255) if page == 0 else bytes(256)
                for value in values:
                    emulator._lcd_write(None, 0, 0x02000004, size, value, None)
            emulator._lcd_write(None, 0, 0x02000000, size, 0xB0, None)

        emulator = self._routing_emulator(width=176, height=220)
        emulator._lcd_page_width_hint = None
        page_scan(emulator, 1)
        self.assertTrue(emulator._lcd_page_qualified)
        self.assertEqual((emulator.config.width, emulator.config.height), (256, 128))
        self.assertEqual(emulator._lcd_page_bits_per_pixel, 1)
        self.assertEqual(emulator._lcd_frame_protocol, "page-1bpp")
        self.assertTrue(any(emulator.display_frame))

        near_miss = self._routing_emulator(width=176, height=220)
        near_miss._lcd_page_width_hint = None
        page_scan(near_miss, 1, column_high=0x11)
        self.assertFalse(near_miss._lcd_page_qualified)
        self.assertEqual((near_miss.config.width, near_miss.config.height), (176, 220))

        missing_low = self._routing_emulator(width=176, height=220)
        missing_low._lcd_page_width_hint = None
        page_scan(missing_low, 1, include_low=False)
        self.assertFalse(missing_low._lcd_page_qualified)
        self.assertEqual((missing_low.config.width, missing_low.config.height), (176, 220))

        wide = self._routing_emulator(width=176, height=220)
        wide._lcd_page_width_hint = None
        page_scan(wide, 2)
        self.assertFalse(wide._lcd_page_qualified)
        self.assertEqual((wide.config.width, wide.config.height), (176, 220))

    def test_qualified_byte_020_page_scan_accepts_halfword_continuation(self) -> None:
        emulator = self._routing_emulator(width=176, height=220)
        emulator._lcd_page_width_hint = None

        for size, first in ((1, 1), (2, 2)):
            for page in range(16):
                for command in (0xB0 + page, 0x10, 0x00):
                    emulator._lcd_write(
                        None, 0, 0x02000000, size, command, None
                    )
                values = bytes((first,)) + bytes(255) if page == 0 else bytes(256)
                for value in values:
                    emulator._lcd_write(
                        None, 0, 0x02000004, size, value, None
                    )
            emulator._lcd_write(None, 0, 0x02000000, size, 0xB0, None)

        self.assertEqual(emulator._lcd_frame_protocol, "page-1bpp")
        self.assertEqual(emulator._lcd_raw_counts[(0x02000004, 2)], 0)
        self.assertEqual(emulator.display_frame[:3], b"\0\0\0")
        self.assertEqual(emulator.display_frame[256 * 3:256 * 3 + 3], b"\xff" * 3)

    def test_unqualified_all_low_byte_raw_raster_still_publishes(self) -> None:
        emulator = self._blank_emulator(visible=False, width=128, height=128)
        port = (0x02000004, 2)
        for _ in range(128 * 128):
            emulator._capture_raw_lcd_stream(0x02000004, 2, 0x001F)

        self.assertEqual(emulator.frame_sequence, 8)
        self.assertEqual(emulator._lcd_raw_frames[port], 1)

    def test_paired_fifo_rgb565_requires_every_word_pair(self) -> None:
        def write_pair(target: QemuDecoder, pixel: int) -> None:
            target._capture_raw_lcd_stream(
                0x02000080, 2, (pixel & 0xF800) | ((pixel & 0x07FF) >> 1)
            )
            target._capture_raw_lcd_stream(0x02000080, 2, pixel << 1 & 0xFFFF)

        emulator = self._routing_emulator(width=176, height=220)
        emulator.frame_sequence = 0
        for index in range(120 * 160):
            write_pair(emulator, (0xF81F, 0x07E0)[index & 1])

        self.assertEqual((emulator.config.width, emulator.config.height), (120, 160))
        self.assertEqual(emulator._lcd_frame_protocol, "paired-fifo-rgb565")
        self.assertEqual(emulator.display_frame[:6], b"\xff\0\xff\0\xff\0")

        first_sequence = emulator.frame_sequence
        for _ in range(120 * 160):
            write_pair(emulator, 0x001F)
        self.assertEqual(emulator.frame_sequence, first_sequence + 1)
        self.assertEqual(emulator._lcd_frame_protocol, "paired-fifo-rgb565")
        self.assertEqual(emulator.display_frame[:3], b"\0\0\xff")

        # A command that relabels the protocol must not split later pairs into two pixels.
        emulator._lcd_protocol = "command-relabelled"
        for _ in range(120 * 160):
            write_pair(emulator, 0xFFFF)
        self.assertEqual(emulator.frame_sequence, first_sequence + 2)
        self.assertEqual(emulator.display_frame[:6], b"\xff" * 6)

        near_miss = self._routing_emulator(width=176, height=220)
        near_miss.frame_sequence = 0
        for index in range(120 * 160):
            pixel = 0x001F
            first = (pixel & 0xF800) | ((pixel & 0x07FF) >> 1)
            second = pixel << 1 & 0xFFFF
            near_miss._capture_raw_lcd_stream(0x02000080, 2, first)
            near_miss._capture_raw_lcd_stream(
                0x02000080, 2, second ^ (4 if index == 120 * 160 - 1 else 0)
            )

        self.assertEqual((near_miss.config.width, near_miss.config.height), (160, 240))
        self.assertEqual(near_miss._lcd_frame_protocol, "raw-fifo@0x02000080")

    def test_shifted_pair_fifo_rgb565_requires_full_relation(self) -> None:
        pixels = 176 * 220

        def write_pair(target: QemuDecoder, address: int,
                       pixel: int) -> None:
            target._capture_raw_lcd_stream(
                address, 2,
                ((pixel >> 8) & 0x7) | ((pixel >> 7) & 0x1F0),
            )
            target._capture_raw_lcd_stream(
                address, 2, pixel << 1 & 0xFFFF
            )

        for address in (0x02000002, 0x0200007A):
            with self.subTest(address=address):
                emulator = self._routing_emulator(width=176, height=220)
                first_sequence = emulator.frame_sequence
                for index in range(pixels):
                    write_pair(emulator, address, (0xF81F, 0x07E0)[index & 1])
                    if index + 1 == pixels // 2:
                        self.assertEqual(emulator.frame_sequence, first_sequence)

                self.assertEqual(emulator.frame_sequence, first_sequence + 1)
                self.assertEqual(
                    emulator.config.display_geometry_source,
                    "runtime:shifted-pair-fifo-rgb565",
                )
                self.assertEqual(
                    emulator._lcd_frame_protocol,
                    "shifted-pair-fifo-rgb565",
                )
                self.assertEqual(
                    emulator.display_frame[:6], b"\xff\0\xff\0\xff\0"
                )

                for _ in range(pixels):
                    write_pair(emulator, address, 0x001F)
                self.assertEqual(emulator.frame_sequence, first_sequence + 2)
                self.assertEqual(emulator.display_frame[:3], b"\0\0\xff")

        near_miss = self._routing_emulator(width=176, height=220)
        first_sequence = near_miss.frame_sequence
        for index in range(pixels // 2):
            pixel = 0xF81F
            near_miss._capture_raw_lcd_stream(
                0x0200007A, 2,
                ((pixel >> 8) & 0x7) | ((pixel >> 7) & 0x1F0),
            )
            near_miss._capture_raw_lcd_stream(
                0x0200007A, 2,
                (pixel << 1 & 0xFFFF) ^ (1 if index + 1 == pixels // 2 else 0),
            )
        self.assertEqual(near_miss.frame_sequence, first_sequence + 1)
        self.assertEqual(
            near_miss.config.display_geometry_source, "auto-default"
        )
        self.assertEqual(
            near_miss._lcd_frame_protocol, "raw-fifo@0x0200007A"
        )

    def test_shifted_pair_segment_ignores_rolling_prefix(self) -> None:
        emulator = self._routing_emulator(width=176, height=220)
        emulator._lcd_write(None, 0, 0x02000000, 2, 0x0E, None)
        emulator._lcd_write(None, 0, 0x02000002, 2, 0x1234, None)
        emulator._lcd_write(None, 0, 0x02000000, 2, 0x44, None)
        for index in range(176 * 220):
            pixel = (0xF81F, 0x07E0)[index & 1]
            for value in (
                    ((pixel >> 8) & 0x7) | ((pixel >> 7) & 0x1F0),
                    pixel << 1 & 0xFFFF):
                emulator._lcd_write(
                    None, 0, 0x02000002, 2, value, None
                )
        emulator._lcd_write(None, 0, 0x02000000, 2, 0, None)

        self.assertEqual(
            emulator.config.display_geometry_source,
            "runtime:shifted-pair-fifo-rgb565",
        )
        self.assertEqual(
            emulator._lcd_frame_protocol, "shifted-pair-fifo-rgb565"
        )
        self.assertEqual(emulator.display_frame[:6], b"\xff\0\xff\0\xff\0")
        self.assertEqual(emulator._lcd_raw_counts[(0x02000002, 2)], 0)

    def test_shifted_pair_rolling_publish_is_not_repeated_at_segment_end(self) -> None:
        emulator = self._routing_emulator(width=176, height=220)
        sequence = emulator.frame_sequence
        pixel = 0x001F
        pair = (
            ((pixel >> 8) & 0x7) | ((pixel >> 7) & 0x1F0),
            pixel << 1 & 0xFFFF,
        )
        for _ in range(176 * 220):
            for value in pair:
                emulator._capture_raw_lcd_stream(0x02000002, 2, value)

        self.assertEqual(emulator.frame_sequence, sequence + 1)
        emulator._finish_020_raw_segment(0)
        self.assertEqual(emulator.frame_sequence, sequence + 1)

    def test_raw_lcd_capture_has_a_global_port_bound(self) -> None:
        emulator = self._routing_emulator(width=176, height=220)
        owner = (0x02000000, 2)
        emulator._lcd_raw_port = owner
        for offset in range(0, 0x1000, 2):
            emulator._capture_raw_lcd_stream(0x02000000 + offset, 2, offset)

        self.assertLessEqual(len(emulator._lcd_raw_streams), 32)
        self.assertIn(owner, emulator._lcd_raw_streams)

    def test_shifted_pair_owner_rejects_foreign_direct_subwindow(self) -> None:
        emulator = self._routing_emulator(width=176, height=220)
        emulator._lcd_protocol = "parallel-2"
        emulator._lcd_x[:] = [0, 1]
        emulator._lcd_y[:] = [0, 0]
        emulator._lcd_begin_command(0x22)
        emulator._lcd_feed_parallel_data(0x02800002, 2, 0x001F)
        self.assertEqual((emulator._lcd_expected, emulator._lcd_streamed), (2, 1))

        for _ in range(176 * 220):
            emulator._capture_raw_lcd_stream(0x02000002, 2, 0x01F0)
            emulator._capture_raw_lcd_stream(0x02000002, 2, 0xF03E)
        sequence = emulator.frame_sequence
        frame = emulator.display_frame
        self.assertEqual((emulator._lcd_expected, emulator._lcd_streamed), (0, 0))
        emulator._lcd_begin_command(0)
        self.assertEqual(emulator.frame_sequence, sequence)

        emulator._lcd_protocol = "parallel-2"
        emulator._lcd_x[:] = [0, 0]
        emulator._lcd_y[:] = [0, 0]
        emulator._lcd_begin_command(0x22)
        emulator._lcd_feed_parallel_data(0x02800002, 2, 0x001F)

        self.assertEqual(emulator.frame_sequence, sequence)
        self.assertEqual(emulator.display_frame, frame)
        self.assertEqual(emulator._lcd_streamed, 0)

        emulator._lcd_begin_command(0x22)
        emulator._lcd_feed_parallel_data(0x02000002, 2, 0x001F)
        self.assertEqual(emulator.frame_sequence, sequence + 1)
        self.assertEqual(emulator.display_frame[:3], b"\0\0\xff")

    def test_020_raw_120x160_requires_full_word_terminator(self) -> None:
        def write_frame(target: QemuDecoder, pixel: int) -> None:
            for _ in range(120 * 160):
                target._lcd_write(None, 0, 0x02000002, 2, pixel, None)
            target._lcd_write(None, 0, 0x02000000, 2, 0x1002, None)

        emulator = self._routing_emulator(width=176, height=220)
        write_frame(emulator, 0)
        self.assertEqual((emulator.config.width, emulator.config.height), (176, 220))
        self.assertEqual(emulator.frame_sequence, 7)

        write_frame(emulator, 0xF81F)
        self.assertEqual((emulator.config.width, emulator.config.height), (120, 160))
        self.assertEqual(emulator._lcd_frame_protocol, "raw-fifo@0x02000002")
        self.assertEqual(emulator.display_frame[:3], b"\xff\0\xff")

        # An incomplete scanout must not shift the next one.
        sequence = emulator.frame_sequence
        for _ in range(100):
            emulator._lcd_write(None, 0, 0x02000002, 2, 0xF800, None)
        emulator._lcd_write(None, 0, 0x02000000, 2, 0x0E00, None)
        for _ in range(120 * 160):
            emulator._lcd_write(None, 0, 0x02000002, 2, 0x001F, None)
        self.assertEqual(emulator.frame_sequence, sequence)
        emulator._lcd_write(None, 0, 0x02000000, 2, 0x1002, None)
        self.assertEqual(emulator.frame_sequence, sequence + 1)
        self.assertEqual(emulator.display_frame, b"\0\0\xff" * (120 * 160))

        # Once qualified, a blank scanout clears the panel.
        for _ in range(120 * 160):
            emulator._lcd_write(None, 0, 0x02000002, 2, 0, None)
        emulator._lcd_write(None, 0, 0x02000000, 2, 0x1002, None)
        self.assertEqual(emulator.display_frame, bytes(3 * 120 * 160))

        near_miss = self._routing_emulator(width=176, height=220)
        for _ in range(120 * 160 - 1):
            near_miss._lcd_write(None, 0, 0x02000002, 2, 0xF81F, None)
        near_miss._lcd_write(None, 0, 0x02000000, 2, 0x1002, None)
        self.assertEqual((near_miss.config.width, near_miss.config.height), (176, 220))
        self.assertEqual(near_miss.frame_sequence, 7)

    def test_packed_fifo_rgb666_requires_two_bit_first_word(self) -> None:
        def write_pair(target: QemuDecoder, pixel: int) -> None:
            target._capture_raw_lcd_stream(0x02000080, 2, pixel >> 16)
            target._capture_raw_lcd_stream(0x02000080, 2, pixel & 0xFFFF)

        emulator = self._routing_emulator(width=176, height=220)
        emulator.frame_sequence = 0
        pixels = (0x3F000, 0x00FC0, 0x0003F)
        for index in range(120 * 160):
            write_pair(emulator, pixels[index % len(pixels)])

        self.assertEqual((emulator.config.width, emulator.config.height), (120, 160))
        self.assertEqual(emulator._lcd_frame_protocol, "packed-fifo-rgb666")
        self.assertEqual(emulator.display_frame[:9], b"\xff\0\0\0\xff\0\0\0\xff")

        first_sequence = emulator.frame_sequence
        for _ in range(120 * 160):
            write_pair(emulator, 0x0003F)
        self.assertEqual(emulator.frame_sequence, first_sequence + 1)
        self.assertEqual(emulator._lcd_frame_protocol, "packed-fifo-rgb666")
        self.assertEqual(emulator.display_frame[:3], b"\0\0\xff")

        near_miss = self._routing_emulator(width=176, height=220)
        near_miss.frame_sequence = 0
        for index in range(120 * 160):
            pixel = pixels[index % len(pixels)]
            write_pair(near_miss, pixel | (0x40000 if index == 0 else 0))

        self.assertEqual((near_miss.config.width, near_miss.config.height), (160, 240))
        self.assertEqual(near_miss._lcd_frame_protocol, "raw-fifo@0x02000080")

    @staticmethod
    def _write_window_raw8_separate(emulator: QemuDecoder,
                                    x0: int, x1: int, y0: int, y1: int,
                                    payload: bytes) -> None:
        for command, values in ((0x07, (x0, x1)), (0x06, (y0, y1)),
                                (0x08, payload)):
            emulator._lcd_write(None, 0, 0x02000000, 1, command, None)
            for value in values:
                emulator._lcd_write(None, 0, 0x02200002, 1, value, None)

    def test_window_raw8_separate_requires_full_panel_before_publish(self) -> None:
        emulator = self._routing_emulator(width=176, height=220)
        self._write_window_raw8_separate(emulator, 0, 1, 0, 1,
                                         b"\xff\xff\xff\xff")
        self.assertEqual((emulator.config.width, emulator.config.height), (176, 220))
        self.assertEqual(emulator.frame_sequence, 7)

        payload = bytearray(64 * 96)
        payload[0] = 0xFF
        payload[2 * 64 + 3] = 0x7F
        self._write_window_raw8_separate(emulator, 0, 63, 0, 95, payload)
        self.assertEqual((emulator.config.width, emulator.config.height), (64, 96))
        self.assertEqual(emulator.config.display_geometry_source, "runtime:window-raw8")
        self.assertEqual(emulator.frame_sequence, 8)
        self.assertEqual(emulator._lcd_frame_protocol, "window-raw8-gray")
        self.assertEqual(emulator.framebuffer[:3], b"\xff\xff\xff")
        offset = (2 * 64 + 3) * 3
        self.assertEqual(emulator.framebuffer[offset:offset + 3],
                         b"\x7f\x7f\x7f")

        self._write_window_raw8_separate(emulator, 1, 2, 3, 4,
                                         b"\x20\x40\x60\x80")
        self.assertEqual(emulator.frame_sequence, 9)
        offset = (3 * 64 + 1) * 3
        self.assertEqual(emulator.framebuffer[offset:offset + 3],
                         b"\x20\x20\x20")

        mismatch = self._routing_emulator(width=176, height=220)
        mismatch._lcd_write(None, 0, 0x02000000, 1, 0x07, None)
        mismatch._lcd_write(None, 0, 0x02200000, 1, 0, None)
        self.assertEqual((mismatch.config.width, mismatch.config.height),
                         (176, 220))
        self.assertEqual(mismatch.frame_sequence, 7)

    def test_window_raw8_separate_replays_invalid_endpoint(self) -> None:
        emulator = self._routing_emulator(width=176, height=220)
        replayed = []
        emulator._lcd_route_write = (
            lambda _uc, _access, address, size, value, _data:
            replayed.append((address, size, value))
        )
        for address, value in ((0x02000000, 0x07), (0x02200002, 63),
                               (0x02200002, 64)):
            emulator._lcd_write(None, 0, address, 1, value, None)

        self.assertEqual(replayed, [
            (0x02000000, 1, 0x07), (0x02200002, 1, 63),
            (0x02200002, 1, 64),
        ])
        self.assertEqual(emulator._lcd_window_raw8_separate_stage, "")
        self.assertFalse(emulator._lcd_window_raw8_separate_events)

    def test_window_raw8_requires_full_frame_then_accepts_subwindows(self) -> None:
        emulator = self._routing_emulator(width=176, height=220)

        for value in (0x31, 0, 127, 0x21, 0, 127):
            emulator._lcd_write(None, 0, 0x02000000, 1, value, None)
        for index in range(128 * 128):
            if index == 10:
                emulator._lcd_write(
                    None, 0, 0x02000000, 1, 0x0E, None
                )
            emulator._lcd_write(
                None, 0, 0x02000002, 1, index & 0xFF, None
            )

        self.assertEqual((emulator.config.width, emulator.config.height),
                         (128, 128))
        self.assertEqual(emulator._lcd_frame_protocol,
                         "window-raw8-preview")
        self.assertEqual(emulator.display_frame[3:6], b"\x01\x01\x01")

        for value in (0x31, 0, 5, 0x21, 32, 47):
            emulator._lcd_write(None, 0, 0x02000000, 1, value, None)
        for _ in range(16 * 6):
            emulator._lcd_write(None, 0, 0x02000002, 1, 0xE0, None)
        offset = 32 * 128 * 3
        self.assertEqual(emulator.display_frame[offset:offset + 3],
                         b"\xE0\xE0\xE0")

        for value in (0x21, 0, 10, 0x31, 0, 127):
            emulator._lcd_write(None, 0, 0x02000000, 1, value, None)
        payload = bytearray(b"\xff" * (128 * 11))
        payload[0], payload[1], payload[127], payload[128] = (
            0xE0, 0x1C, 0x03, 0x00
        )
        for packed in payload:
            emulator._lcd_write(None, 0, 0x02000002, 1, packed, None)
        self.assertEqual(emulator.frame_sequence, 10)
        self.assertEqual(emulator._lcd_frame_protocol, "window-raw8-rgb332")
        self.assertEqual(emulator.display_frame[:6], b"\xff\0\0\0\xff\0")
        self.assertEqual(emulator.display_frame[127 * 3:128 * 3], b"\0\0\xff")
        self.assertEqual(emulator.display_frame[128 * 3:129 * 3], b"\0\0\0")

        mismatch = self._routing_emulator(width=176, height=220)
        replayed = []
        mismatch._lcd_route_write = (
            lambda _uc, _access, address, size, value, _data:
            replayed.append((address, size, value))
        )
        for value in (0x31, 0, 127, 0x20):
            self.assertTrue(mismatch._lcd_window_raw8_write(
                0x02000000, 1, value
            ))
        self.assertEqual(replayed, [
            (0x02000000, 1, 0x31), (0x02000000, 1, 0),
            (0x02000000, 1, 127), (0x02000000, 1, 0x20),
        ])

    def test_window_raw8_command7_selects_rgb332_and_scan(self) -> None:
        emulator = self._routing_emulator(width=176, height=220)

        def write(address: int, value: int) -> None:
            emulator._lcd_write(None, 0, address, 1, value, None)

        write(0x02000000, 0x07)
        write(0x02000000, 0x2D)
        for value in (0x31, 0, 127, 0x21, 0, 127):
            write(0x02000000, value)
        payload = bytearray(128 * 128)
        payload[0], payload[1], payload[128] = 0xE0, 0x1C, 0x03
        for packed in payload:
            write(0x02000002, packed)
        self.assertEqual((emulator.config.width, emulator.config.height),
                         (128, 128))
        self.assertEqual(emulator._lcd_frame_protocol, "window-raw8-rgb332")
        # 0x2D walks Y first: index 1 is (0,1), index 128 is (1,0).
        self.assertEqual(emulator.display_frame[:3], b"\xff\0\0")
        self.assertEqual(emulator.display_frame[128 * 3:128 * 3 + 3],
                         b"\0\xff\0")
        self.assertEqual(emulator.display_frame[3:6], b"\0\0\xff")

        write(0x02000000, 0x07)
        write(0x02000000, 0x0D)
        for value in (0x31, 0, 5, 0x21, 32, 47):
            write(0x02000000, value)
        row = bytes((0xE0, 0x1C, 0x03, 0, 0, 0))
        for packed in row * 16:
            write(0x02000002, packed)
        origin = 32 * 128 * 3
        self.assertEqual(emulator.display_frame[origin:origin + 9],
                         b"\xff\0\0\0\xff\0\0\0\xff")
        self.assertEqual(
            emulator.display_frame[(33 * 128) * 3:(33 * 128) * 3 + 3],
            b"\xff\0\0",
        )

    def test_020_byte_5c_rgb332_keeps_one_byte_per_pixel(self) -> None:
        emulator = self._routing_emulator(width=176, height=220)

        def write(address: int, value: int) -> None:
            emulator._lcd_write(None, 0, address, 1, value, None)

        write(0x02000000, 0x75)
        write(0x02000002, 0)
        write(0x02000002, 159)
        write(0x02000000, 0x15)
        write(0x02000002, 0)
        write(0x02000002, 119)
        write(0x02000000, 0xBC)
        write(0x02000002, 0x52)
        write(0x02000002, 1)
        write(0x02000000, 0x5C)
        payload = bytearray(120 * 160)
        payload[0] = 0xE0
        payload[1] = 0x1C
        payload[120] = 0x03
        for value in payload:
            write(0x02000002, value)
        self.assertEqual((emulator.config.width, emulator.config.height),
                         (120, 160))
        self.assertEqual(emulator.display_frame[:6], b"\xff\0\0\0\xff\0")
        self.assertEqual(emulator.display_frame[120 * 3:120 * 3 + 3],
                         b"\0\0\xff")

    def test_entry_mode_am_walks_direct_window_column_major(self) -> None:
        emulator = self._routing_emulator(width=128, height=160)

        def write(command: int, value: int) -> None:
            emulator._lcd_write(None, 0, 0x02000000, 2, command, None)
            emulator._lcd_write(None, 0, 0x02000002, 2, value, None)

        write(0x05, 0x0108)
        write(0x16, 0x7F7A)
        write(0x17, 0x7F70)
        emulator._lcd_write(None, 0, 0x02000000, 2, 0x22, None)
        for value in (0xF800, 0x07E0, 0x001F):
            emulator._lcd_write(None, 0, 0x02000002, 2, value, None)
        origin = (112 * 128 + 122) * 3
        self.assertTrue(emulator._lcd_entry_column_major)
        self.assertEqual(emulator.framebuffer[origin:origin + 3], b"\xff\0\0")
        self.assertEqual(
            emulator.framebuffer[origin + 128 * 3:origin + 128 * 3 + 3],
            b"\0\xff\0",
        )
        self.assertEqual(
            emulator.framebuffer[origin + 256 * 3:origin + 256 * 3 + 3],
            b"\0\0\xff",
        )

    def test_entry_mode_am_ignores_unrelated_command_5(self) -> None:
        emulator = self._routing_emulator(width=128, height=160)
        emulator._lcd_write(None, 0, 0x02000000, 2, 0x05, None)
        emulator._lcd_write(None, 0, 0x02C00004, 1, 14, None)
        self.assertFalse(emulator._lcd_entry_column_major)
        emulator._lcd_write(None, 0, 0x02000000, 2, 0x05, None)
        emulator._lcd_write(None, 0, 0x02000004, 2, 0x0100, None)
        self.assertFalse(emulator._lcd_entry_column_major)

    def test_gram_cursor_wraps_inside_programmed_window(self) -> None:
        emulator = self._routing_emulator(width=128, height=160)

        def write(command: int, value: int) -> None:
            emulator._lcd_write(None, 0, 0x02000000, 2, command, None)
            emulator._lcd_write(None, 0, 0x02000002, 2, value, None)

        write(0x16, 0x7F00)
        write(0x17, 0x9F00)
        write(0x21, 0x9F7F)
        emulator._lcd_write(None, 0, 0x02000000, 2, 0x22, None)
        emulator._lcd_write(None, 0, 0x02000002, 2, 0xF800, None)
        emulator._lcd_write(None, 0, 0x02000002, 2, 0x001F, None)
        last = (159 * 128 + 127) * 3
        self.assertEqual(emulator.framebuffer[last:last + 3], b"\xff\0\0")
        self.assertEqual(emulator.framebuffer[:3], b"\0\0\xff")


if __name__ == "__main__":
    unittest.main()
