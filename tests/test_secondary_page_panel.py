"""Descriptor-bound secondary scanout and lossless candidate rejection."""
from corpus import snippet
from collections import Counter
import struct
import unittest
from threading import Event, Lock, Thread
from types import SimpleNamespace

from msm5xxx_emulator.devices.display.controller import DisplayControllerMixin
from msm5xxx_emulator.devices.display.page_panel import PagePanel
from msm5xxx_emulator.detection.registry import device_domain
find_byte_main_page_secondary = device_domain('display.rules').find_byte_main_page_secondary


class SecondaryPagePanelTests(unittest.TestCase):
    def test_halfword_setup_ignores_early_aperture_and_main_initialization(self):
        controller, fallback = self.controller()
        panel = PagePanel(0x02800000, data_offset=2, await_setup=True)
        controller._lcd_secondary_panel = panel
        initial = [(panel.port, 2, 0), (0x02000000, 2, 2),
                   (0x02000002, 2, 1)]
        for address, size, value in initial:
            controller._lcd_write(None, 0, address, size, value, None)
        self.assertEqual(fallback, initial)
        self.assertIsNone(panel.rejection)
        self.assertTrue(panel.await_setup)
        for value in (0xAE, 0x40, 0xA1, 0x10, 0, 0x81, 0x23):
            controller._lcd_write(None, 0, panel.port, 2, value, None)
        for page in range(3):
            for value in (0xB0 + page, 0x10, 4):
                controller._lcd_write(None, 0, panel.port, 2, value, None)
            for _ in range(96):
                controller._lcd_write(None, 0, panel.port + 2, 2, 0x55, None)
        self.assertTrue(panel.committed)
        self.assertIsNone(panel.rejection)
        self.assertEqual(fallback, initial)
        for value in (0xAF, 0):
            controller._lcd_write(None, 0, panel.port, 2, value, None)
        self.assertIsNone(panel.rejection)
        self.assertEqual(panel.column, 0)

    def test_mixed_command_data_widths_keep_main_fallback_independent(self):
        controller, fallback = self.controller()
        panel = PagePanel(0x02000000, independent_ports=True)
        controller._lcd_secondary_panel = panel
        controller._lcd_secondary_reason = 'synthetic-mixed-page'
        controller.frame_sequence = 0
        for page in range(3):
            for value in (0xb0 + page, 0x12, 0):
                controller._lcd_write(None, 0, panel.port, 1, value, None)
            for _ in range(96):
                controller._lcd_write(None, 0, panel.port + 4, 2, 0x55, None)
        panel.flush()
        snapshot = controller.secondary_display_snapshot()
        self.assertTrue(snapshot['qualified'])
        self.assertEqual(snapshot['column_offset'], 32)
        self.assertGreater(snapshot['sequence'], 0)
        self.assertFalse(fallback)
        self.assertEqual(controller.frame_sequence, 0)
        main = (0x02800000, 1, 0x75)
        controller._lcd_write(None, 0, *main, None)
        self.assertEqual(fallback, [main])

    def test_halfword_data_lane_and_secondary_publication_count(self):
        controller, fallback = self.controller()
        panel = PagePanel(0x02800000, data_offset=2)
        controller._lcd_secondary_panel = panel
        controller._lcd_secondary_reason = 'synthetic-halfword-page'
        controller.frame_sequence = 0
        for page in range(3):
            for value in (0xb0 + page, 0x10, 4):
                controller._lcd_write(None, 0, panel.port, 2, value, None)
            for _ in range(96):
                controller._lcd_write(None, 0, panel.port + 2, 2, 0x55, None)
        panel.flush()
        snapshot = controller.secondary_display_snapshot()
        self.assertTrue(snapshot['qualified'])
        self.assertEqual(snapshot['column_offset'], 4)
        self.assertGreater(snapshot['sequence'], 0)
        sequence = snapshot['sequence']
        panel.flush()
        self.assertEqual(panel.sequence, sequence)
        self.assertEqual(controller.frame_sequence, 0)
        self.assertFalse(fallback)
        self.assertFalse(panel.write(panel.port + 4, 2, 0))

    def test_color_byte_page_contract_requires_shared_object_and_unique_links(self):
        # Synthetic instructions and relocated links, not a firmware fixture.
        image = bytearray(0x1000)
        descriptor = 0x01002000
        def put(address, hexbytes):
            value = bytes.fromhex(hexbytes)
            image[address:address + len(value)] = value
        def bl(address, target):
            delta = target - address - 4
            struct.pack_into('<HH', image, address,
                             0xf000 | ((delta >> 12) & 0x7ff),
                             0xf800 | ((delta >> 1) & 0x7ff))
        def literal(address, register, slot, value=descriptor):
            delta = slot - ((address + 4) & ~3)
            struct.pack_into('<H', image, address, 0x4800 | register << 8 | delta // 4)
            struct.pack_into('<I', image, slot, value)
        command, data, window = 0x40, 0x50, 0x60
        selector, setup, caller, byte, color = 0x100, 0x200, 0x300, 0x400, 0x700
        put(command, '0121490608807047')
        put(data, '0121490688807047')
        put(window, snippet("test_secondary_page_panel", "window_writer").hex())
        put(selector, '80b5002817d10527ff0500290e480bd02c21398000000000512038800b480000000080bc08bc184750213980000000002d203880f5e7002901d0af2000e0ae2000000000ede7')
        bl(selector + 0x40, command)
        put(0x380, '397d002000000000397d012000000000')
        bl(0x384, selector)
        bl(0x38c, selector)
        put(setup, '80b5ae2000000000402000000000a02000000000102000000000002000000000a62000000000a32000000000c820000000002c20000000007d27ff00381c000000002e2000000000381c000000002f2000000000381c0000000024200000000081200000000023200000000006490320886200224a625f200862ca610000000080bc08bc1847')
        for offset in (4, 10, 16, 22, 28, 34, 40, 46, 52, 68, 80, 92, 98, 104):
            bl(setup + offset, command)
        literal(setup + 0x6c, 1, 0x2a0)
        bl(setup + 0x7c, byte)
        put(caller, '064a042010805160012000000000')
        literal(caller, 2, 0x320)
        bl(caller + 10, setup)
        put(byte, 'f0b5004c004fe0690028')
        literal(byte + 2, 4, 0x600)
        put(byte + 0x18, '206a5f2806dd')
        put(byte + 0x28, '5f202062606a0028')
        put(byte + 0x40, 'a06a032806dd')
        put(byte + 0x50, '0320a062')
        for offset in (0x70, 0x7a, 0x84):
            bl(byte + offset, command)
        put(byte + 0x88, 'e8690204120c60247c4307e068682018805c0000000001321204120c286a824201dc602af2db01373f043f0ca86a874201dc042fd0db')
        bl(byte + 0x9a, data)
        put(color - 0xc0, snippet("test_secondary_page_panel", "color_clamp").hex())
        put(color, '004c3a1ca068e1686369000000007820a168784340184000e11d273140180523db057821491b490009e02a1c03e0068802309e80')
        literal(color, 4, 0x800)
        bl(color + 10, window)
        expected = (0x02000000, 'temporary-color-page-consumer-awaiting-runtime')
        self.assertEqual(find_byte_main_page_secondary(bytes(image)), expected)
        for label, address, replacement in (
                ('shared-object', 0x800, struct.pack('<I', descriptor + 4)),
                ('page-bound', byte + 0x42, bytes.fromhex('0728')),
                ('setup-consumer', setup + 0x7c, bytes(4)),
                ('selector-leaf', selector + 0x40, bytes(4))):
            with self.subTest(label=label):
                broken = image.copy()
                broken[address:address + len(replacement)] = replacement
                self.assertEqual(find_byte_main_page_secondary(bytes(broken)),
                                 (None, 'temporary-color-page-contract-rejected'))
        duplicate = image.copy()
        duplicate[0x900:0x900 + 14] = image[caller:caller + 14]
        # Relocated duplicate valid caller and its object link is ambiguous.
        delta = setup - 0x90a - 4
        struct.pack_into('<HH', duplicate, 0x90a, 0xf000 | ((delta >> 12) & 0x7ff),
                         0xf800 | ((delta >> 1) & 0x7ff))
        struct.pack_into('<H', duplicate, 0x900, 0x4a07)
        struct.pack_into('<I', duplicate, 0x920, descriptor)
        self.assertEqual(find_byte_main_page_secondary(bytes(duplicate)),
                         (None, 'temporary-color-page-contract-rejected'))
        self.assertEqual(find_byte_main_page_secondary(bytes(0x100)),
                         (None, 'mixed-descriptor-missing-or-ambiguous'))
        # Existing descriptor admission/rejection takes precedence over this class.
        put(0xa00, 'b0b5141c1f1c0028004d0fd17820288395206883122028844b221202081ce962ff21'
                   '00000000ac60ef60b0bd6020a8834020e8830820288669632c616f61')
        self.assertEqual(find_byte_main_page_secondary(bytes(image)),
                         (None, 'mixed-initializer-clear-unproven'))

    @staticmethod
    def mixed_image(main='7820288395206883122028844b221202', extra='', size=0x4B00):
        """Synthetic installer, setup and byte-page consumer with relocated links."""
        image = bytearray(0x1000)
        descriptor, main_buffer = 0x01002000, 0x01010000

        def put(address, hexbytes):
            value = bytes.fromhex(hexbytes)
            image[address:address + len(value)] = value

        def bl(address, target):
            delta = target - address - 4
            struct.pack_into('<HH', image, address, 0xf000 | delta >> 12 & 0x7ff, 0xf800 | delta >> 1 & 0x7ff)

        def literal(address, register, slot, value):
            struct.pack_into('<H', image, address, 0x4800 | register << 8 | (slot - (address + 4 & ~3)) // 4)
            struct.pack_into('<I', image, slot, value)
        installer, setup, writer, caller = 0x100, 0x200, 0x300, 0x500
        clear, delay, data = 0x600, 0x700, 0x780
        put(installer, 'b0b5141c1f1c002800000fd1' + main + '081ce962ff2100000000'
            'ac60ef60b0bd6020a8834020e883082028866963' + extra + '2c616f61')
        literal(installer + 8, 5, 0x180, descriptor)
        bl(installer + 0x22, clear)
        bl(installer + 0x3e + len(extra) // 2, setup)
        put(setup, '90b5ae2001277f06387040203870a02038701020387000243c70a6203870a3203870c82038702c2038707d20c000'
            '000000002e2038707d20c000000000002f2038707d20c000000000002420387081203870232038700000'
            '07210166c4655f218165446500000000' '90bd')
        for offset in (0x2e, 0x3a, 0x46):
            bl(setup + offset, delay)
        literal(setup + 0x56, 0, 0x280, descriptor)
        bl(setup + 0x64, writer)
        put(writer, 'f0b500000025706d002800da7565b06d5f2801dd5f20b065f06d002800daf565306e072801dd07203066f06d22e0'
            '01204006f91da9310170716d20310911102319430170716d20310907090f0170706d08e0b18b381c4843716b4018005d'
            '00000000601c0404b06d240c844201dc602cefdb781c0704306e3f0c874201dc082fd5db5f207065f065b5653566f0bd')
        literal(writer + 2, 6, 0x400, descriptor)
        bl(writer + 0x5e, data)
        put(caller, '000000201a1f0000000000000000' '01201a1f0000')
        for offset, port, buffer, slot in ((0, 0x02800004, main_buffer, 0x540),
                                           (12, 0x02000004, main_buffer + size, 0x548)):
            literal(caller + offset, 3, slot, port)
            literal(caller + offset + 6, 1, slot + 4, buffer)
            bl(caller + offset + 8, installer)
        put(clear, '8446830705d0521e12d30170401c8307f9d1083a07d30b0219430b0419430b1c0ac0083afcd2d21d02d38154521efcd26046f746')
        put(delay + 2, '152201e00a8032383228fbdc002806dd1b2358432d3000d53f3080110880f746')
        literal(delay, 1, 0x740, 0x03000000)
        put(data, '012149068880f746')
        return image

    def test_mixed_descriptor_accepts_other_main_buffer_sizes(self):
        expected = (0x02000000, 'temporary-mixed-descriptor-consumer-awaiting-runtime')
        narrow = dict(main='80202883752068830e2028847522d201', extra='0020a863', size=0x3A80)
        self.assertEqual(find_byte_main_page_secondary(bytes(self.mixed_image())), expected)
        self.assertEqual(find_byte_main_page_secondary(bytes(self.mixed_image(**narrow))), expected)
        # A clear shorter than the declared raster, and a second buffer inside the first.
        short = dict(narrow, main='80202883752068830e20288474229201')
        self.assertEqual(find_byte_main_page_secondary(bytes(self.mixed_image(**short))),
                         (None, 'mixed-main-buffer-unproven'))
        overlap = dict(narrow, size=0x3A00)
        self.assertEqual(find_byte_main_page_secondary(bytes(self.mixed_image(**overlap))),
                         (None, 'mixed-caller-missing-or-ambiguous'))
        other_port = self.mixed_image(**narrow)
        struct.pack_into('<I', other_port, 0x548, 0x02000002)
        self.assertEqual(find_byte_main_page_secondary(bytes(other_port)),
                         (None, 'mixed-caller-missing-or-ambiguous'))

    def test_primary_power_requires_qualified_complete_transaction_and_retains_ram(self):
        controller, fallback = self.controller()
        controller._lcd_primary_page_port = 0x02800000
        controller._lcd_primary_power_commands = []
        controller._lcd_primary_power_argument = False
        controller._lcd_primary_enabled = None
        controller._lcd_page_qualified = True
        controller._display_lock = Lock()
        controller.config = SimpleNamespace(width=1, height=1)
        controller.display_frame = b'\x55\xaa\xff'
        controller.framebuffer = bytearray(controller.display_frame)
        panel = controller._lcd_secondary_panel
        def commands(values):
            for value in values:
                controller._lcd_write(None, 0, 0x02800000, 2, value, None)
        off = [0xAE, 0x2D, 0x2C, 0x28]
        on = [0x2C, 0x2E, 0x2F, 0xAF]
        commands(off)  # No committed secondary class: native fallback.
        self.assertIsNone(controller._lcd_primary_enabled)
        panel.rejection = None
        panel.committed = True
        commands([0x81] + off)  # AE is a contrast argument, not power.
        self.assertIsNone(controller._lcd_primary_enabled)
        commands([0x81])
        controller._lcd_write(None, 0, panel.port, 2, 0xAF, None)
        commands(off)  # Other controller writes cannot consume that argument.
        self.assertIsNone(controller._lcd_primary_enabled)
        commands(off[:2])
        controller._lcd_write(None, 0, 0x02800004, 2, 0, None)
        commands(off[2:])
        self.assertIsNone(controller._lcd_primary_enabled)
        commands(off)
        self.assertEqual(controller.display_snapshot(), (1, 1, bytes(3)))
        self.assertEqual(controller.framebuffer, b'\x55\xaa\xff')
        self.assertEqual(controller.display_frame, b'\x55\xaa\xff')
        commands(on)
        self.assertEqual(controller.display_snapshot()[2], controller.display_frame)
        commands(off)
        panel.rejection = 'unsupported command'
        self.assertEqual(controller.display_snapshot()[2], controller.display_frame)
        self.assertTrue(fallback)  # Power observation never consumes primary writes.

    def test_helper_bound_paired_state_preserves_frame_and_rejects_arguments(self):
        controller, fallback = self.controller()
        controller._lcd_paired_state_ports = (0x02800000, 0x02000000)
        controller._lcd_paired_state_candidate = None
        controller._lcd_paired_state_arguments = set()
        controller._lcd_paired_state_enabled = None
        controller._lcd_secondary_panel = None
        controller._lcd_page_qualified = True
        controller._lcd_frame_protocol = 'page-2bpp'
        controller.config = SimpleNamespace(width=1, height=1)
        controller._display_lock = Lock()
        controller.display_frame = b'\x55\xaa\xff'
        def write(port, value, size=2):
            controller._lcd_write(None, 0, port, size, value, None)
        main, sub = controller._lcd_paired_state_ports
        write(main, 0xAE)
        self.assertIsNone(controller._lcd_paired_state_enabled)
        write(sub + 4, 0)
        write(sub, 0xAE)
        self.assertIsNone(controller._lcd_paired_state_enabled)
        write(main, 0x81)
        write(sub, 0xAE)
        write(main, 0xAE)  # A command-port contrast argument, not OFF.
        self.assertIsNone(controller._lcd_paired_state_enabled)
        for value in (0xAE, 0x2D, 0x2C, 0x28):
            write(main, value)
        self.assertIsNone(controller._lcd_paired_state_enabled)
        write(main, 0xAE, 1)
        write(sub, 0xAE)
        self.assertIsNone(controller._lcd_paired_state_enabled)
        write(main, 0xE3)
        write(main, 0xAE)
        write(sub, 0xAE)
        self.assertEqual(controller.display_snapshot()[2], bytes(3))
        self.assertEqual(controller.display_frame, b'\x55\xaa\xff')
        write(main, 0xAF)
        self.assertEqual(controller.display_snapshot()[2], bytes(3))
        write(sub, 0xAF)
        self.assertEqual(controller.display_snapshot()[2], controller.display_frame)
        write(main, 0xAE)
        write(sub, 0xAE)
        controller._lcd_frame_protocol = 'direct'
        self.assertEqual(controller.display_snapshot()[2], controller.display_frame)
        self.assertEqual(len(fallback), controller.lcd_writes)

    def test_mixed_power_pairs_preserve_pixels_and_reject_interrupted_commands(self):
        controller, fallback = self.controller()
        controller._lcd_mixed_primary_power_port = port = 0x02800000
        controller._lcd_primary_enabled = None
        controller.config = SimpleNamespace(width=1, height=1)
        controller.display_frame = b'\x55\xaa\xff'
        controller.framebuffer = bytearray(controller.display_frame)
        panel = controller._lcd_secondary_panel
        panel.committed = True
        def write(value, address=port, size=2):
            controller._lcd_write(None, 0, address, size, value, None)
        write(0xAE)
        self.assertIsNone(controller._lcd_primary_enabled)
        write(0x95, port + 4)  # Data must never complete a power pair.
        write(0x95)
        self.assertIsNone(controller._lcd_primary_enabled)
        write(0xAE, size=1)
        write(0x95)
        self.assertIsNone(controller._lcd_primary_enabled)
        write(0xAE)
        write(0x95)
        self.assertEqual(controller.display_snapshot()[2], bytes(3))
        self.assertEqual(controller.framebuffer, b'\x55\xaa\xff')
        controller.display_frame = b'\x11\x22\x33'  # Guest rendering continues while off.
        write(0x94)
        self.assertEqual(controller.display_snapshot()[2], bytes(3))
        write(0xAF)
        self.assertEqual(controller.display_snapshot()[2], controller.display_frame)
        panel.rejection = 'unsupported command'
        write(0xAE)
        write(0x95)
        self.assertTrue(controller._lcd_primary_enabled)
        self.assertEqual(len(fallback), controller.lcd_writes)

    def controller(self):
        controller = DisplayControllerMixin()
        controller._display_lock = Lock()
        controller._lcd_secondary_panel = PagePanel(0x02000000)
        controller._audio_transport_owns_write = lambda *args: False
        controller._lcd_observe_shifted_orientation = lambda *args: None
        controller._lcd_packed_window_observe = lambda *args: None
        controller.lcd_writes = 0
        controller.lcd_port_writes = Counter()
        fallback = []
        controller._lcd_write_fallback = lambda uc, access, address, size, value, data: fallback.append((address, size, value))
        return controller, fallback

    def test_secondary_snapshot_waits_for_complete_write(self):
        controller, _ = self.controller()
        panel = controller._lcd_secondary_panel
        panel.committed = True
        entered, release, reading, done = (Event() for _ in range(4))
        frame = bytes([255]) * len(panel.frame)
        snapshots = []
        def write(*args):
            panel.enabled = True
            entered.set()
            release.wait(2)
            panel.frame = frame
            return True
        panel.write = write
        def read():
            reading.set()
            snapshots.append(controller.secondary_display_snapshot())
            done.set()
        writer = Thread(target=controller._lcd_write,
                        args=(None, 0, panel.port, 2, 0xAF, None))
        reader = Thread(target=read)
        writer.start()
        try:
            self.assertTrue(entered.wait(1))
            reader.start()
            self.assertTrue(reading.wait(1))
            self.assertFalse(done.wait(.05))
        finally:
            release.set()
            writer.join(2)
            if reader.ident is not None:
                reader.join(2)
        self.assertEqual(snapshots[0]['frame'], frame)
        self.assertTrue(snapshots[0]['enabled'])

    def test_qualified_panel_keeps_primary_writes_and_power_independent(self):
        controller, fallback = self.controller()
        panel = controller._lcd_secondary_panel
        def write(address, value):
            controller._lcd_write(None, 0, address, 2, value, None)
        write(panel.port, 0xAE)
        for page in range(3):
            for command in (0xB0 + page, 0x12, 0):
                write(panel.port, command)
            for column in range(96):
                write(panel.port + 4, 1 if column == 0 else 0)
        panel.flush()
        write(0x02800000, 0xAF)
        snapshot = controller.secondary_display_snapshot()
        self.assertTrue(snapshot['qualified'])
        self.assertEqual(snapshot['column_offset'], 32)
        self.assertFalse(snapshot['enabled'])
        self.assertEqual(snapshot['frame'][:6], b'\xff\xff\xff\0\0\0')
        self.assertEqual(fallback, [(0x02800000, 2, 0xAF)])
        write(panel.port, 0xAF)
        self.assertTrue(controller.secondary_display_snapshot()['enabled'])
        write(panel.port, 0xFF)  # Unknown command must never pollute primary.
        self.assertFalse(controller.secondary_display_snapshot()['qualified'])
        write(panel.port + 4, 0x1234)
        self.assertEqual(fallback, [(0x02800000, 2, 0xAF)])
        self.assertEqual(panel.pending, [])

    def test_rejected_candidate_replays_interleaved_writes_exactly_once(self):
        controller, fallback = self.controller()
        writes = [(0x02000000, 2, 0xAE), (0x02800000, 1, 0xB0),
                  (0x02000004, 2, 0x1234), (0x02800004, 1, 7)]
        for address, size, value in writes:
            controller._lcd_write(None, 0, address, size, value, None)
        self.assertEqual(fallback, writes)
        self.assertEqual(controller.lcd_writes, len(writes))
        self.assertFalse(controller.secondary_display_snapshot()['qualified'])
        self.assertEqual(controller._lcd_secondary_panel.pending, [])
        self.assertEqual(controller._lcd_secondary_panel.rejection,
                         'interleaved ports before page qualification')

    def test_rejection_at_second_row_boundary_does_not_commit_ownership(self):
        controller, fallback = self.controller()
        writes = []
        for page in range(2):
            writes.extend((0x02000000, 2, value)
                          for value in (0xB0 + page, 0x12, 0))
            writes.extend([(0x02000004, 2, 0)] * 96)
        writes.extend([(0x02000000, 2, 0xFF), (0x02000000, 2, 0xAF)])
        for address, size, value in writes:
            controller._lcd_write(None, 0, address, size, value, None)
        self.assertEqual(fallback, writes)
        self.assertFalse(controller._lcd_secondary_panel.committed)
        self.assertFalse(controller.secondary_display_snapshot()['qualified'])


if __name__ == '__main__':
    unittest.main()
