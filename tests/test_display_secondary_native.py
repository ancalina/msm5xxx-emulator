"""Exact generic PagePanel native runs; source-specialized panels stay Python."""
import copy
import ctypes
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest
import zlib

from msm5xxx_emulator.devices.display.page_panel import PagePanel
from msm5xxx_emulator.devices.display.arm_page_panel import ArmPagePanel
from msm5xxx_emulator.qemu.display_fast import LocalDisplayFast, NativeDisplayWire, seed_for
from test_display_fast_native import record, state, transport

NATIVE = Path(__file__).resolve().parents[1] / 'native/qemu'


def secondary(*, bias=4, size=1, offset=4, panel_type=PagePanel):
    t = transport(128, 160)
    p = panel_type(0x02000000)
    p.data_offset = offset
    p.independent_ports = True
    p.committed = True
    p.bias = p.start = p.column = bias
    p.page = 0
    t.decoder._lcd_secondary_panel = p
    t.decoder._lcd_fast_write = (p.port + offset, size, t.decoder._lcd_fast_secondary_data)
    return t


def complete_state(t):
    p = t.decoder._lcd_secondary_panel
    fields = ('page', 'high', 'column', 'start', 'count', 'last_row', 'bias',
              'committed', 'enabled', 'argument', 'dirty', 'frame', 'sequence',
              'rejection', 'pending')
    return state(t), bytes(p.ram), tuple(copy.copy(getattr(p, name)) for name in fields)


class NativeSecondaryDisplayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.library = str(Path(cls.tmp.name) / 'secondary.so')
        cls.common = ['cc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror',
                      '-pedantic', '-I', str(NATIVE)]
        subprocess.run(cls.common + ['-fPIC', '-shared', str(NATIVE / 'msm5xxx-display-fast.c'),
                                    '-o', cls.library], check=True, capture_output=True)

    def compare(self, records, *, setup=None, chunk=37, **options):
        a, b = secondary(**options), secondary(**options)
        if setup:
            setup(a.decoder._lcd_secondary_panel)
            setup(b.decoder._lcd_secondary_panel)
        b._display_local = LocalDisplayFast(self.library, verify=True)
        for pos in range(0, len(records), chunk):
            data = b''.join(records[pos:pos + chunk])
            a._replay_records(memoryview(data))
            b._replay_records(memoryview(data))
            self.assertEqual(complete_state(a), complete_state(b), f'record {pos}')
        return a, b

    def test_all_pages_bias_widths_commands_power_and_partial_telemetry(self):
        for bias in (0, 4, 32, 160):
            for size, offset in ((1, 4), (2, 2)):
                with self.subTest(bias=bias, size=size, offset=offset):
                    records = []
                    port, data = 0x02000000, 0x02000000 + offset
                    for page in range(8):
                        records += [record(port, command, size) for command in (
                            0xb0 + page, 0x10 | (bias >> 4), bias & 15)]
                        for x in range(96):
                            records.append(record(data, (x*37+page*17)&255, size))
                            if x in (0, 23, 95):
                                records.append(record(kind=2))
                    for command in (0xae, 0xaf, 0x81, 0x23, 0xb0, 0x10, 0):
                        records.append(record(port, command, size))
                    records += [record(data, 0, size)]*24 + [record(port, 0xaf, size)]
                    a, b = self.compare(records, bias=bias, size=size, offset=offset)
                    self.assertGreater(b._display_local.records, 600)
                    self.assertTrue(b.decoder.secondary_display_snapshot()['enabled'])
                    self.assertEqual(a.decoder.frame_sequence, b.decoder.frame_sequence)

    def test_unchanged_data_still_publishes_and_command_finishes_row(self):
        records = []
        for index in range(4):
            records += [record(0x02000000, value, 1) for value in (0xb0, 0x10, 4)]
            records += [record(0x02000004, 0, 1)] * 12
            # Alternate telemetry and command publication. Each dirty flush
            # increments the secondary sequence even though every pixel is zero.
            records.append(record(kind=2) if index & 1 else record(0x02000000, 0xaf, 1))
        a, b = self.compare(records, chunk=11)
        p = b.decoder._lcd_secondary_panel
        self.assertEqual(p.sequence, 4)
        self.assertEqual(p.frame, bytes(96*64*3))
        self.assertGreater(b._display_local.records, 0)

    def test_other_dirty_pages_are_rendered_and_raw_data_invalidates_cache(self):
        def setup(p):
            p.ram[7*256 + p.bias] = 0xff
            p.ram[2*256 + p.bias + 95] = 0x55
            p.dirty = True
        a, b = secondary(), secondary()
        setup(a.decoder._lcd_secondary_panel); setup(b.decoder._lcd_secondary_panel)
        fast = LocalDisplayFast(self.library, verify=True)
        data = b''.join(record(0x02000004, 0xf0, 1) for _ in range(17))
        a._replay_records(memoryview(data))
        self.assertEqual(fast.consume(b.decoder, data), len(data))
        self.assertIsNotNone(b.decoder._lcd_secondary_panel._native_frame)
        # A data-width change returns to the ordinary PagePanel.write path.
        raw = record(0x02000004, 0x33, 2)
        a._replay_record(raw); b._replay_record(raw)
        self.assertIsNone(b.decoder._lcd_secondary_panel._native_frame)
        a._replay_record(record(kind=2)); b._replay_record(record(kind=2))
        self.assertEqual(complete_state(a), complete_state(b))
        self.assertEqual(b.decoder._lcd_secondary_panel.frame[56*96*3], 255)
        # Direct external RAM edits also invalidate use of a prepared scanout,
        # through exact RAM comparison at the original flush boundary.
        data = record(0x02000004, 0, 2)
        a._replay_record(data)
        self.assertEqual(fast.consume(b.decoder, data), 16)
        for t in (a, b):
            t.decoder._lcd_secondary_panel.ram[6*256+4] = 0xff
            t._replay_record(record(kind=2))
        self.assertEqual(complete_state(a), complete_state(b))

    def test_column_overflow_and_wide_values_stop_before_rejection(self):
        for size, value in ((1, 256), (2, 256), (1, 0xffffffff)):
            with self.subTest(size=size, value=value):
                records = [record(0x02000004, 1, size),
                           record(0x02000004, value, size), record(kind=2)]
                a, b = self.compare(records, size=size, chunk=3)
                self.assertEqual(b._display_local.records, 1)
                self.assertEqual(b.decoder._lcd_secondary_panel.rejection, 'non-byte page transfer')
        def setup(p):
            p.column = 254
        records = [record(0x02000004, 0xff, 1)]*3 + [record(kind=2)]
        a, b = self.compare(records, setup=setup, chunk=4)
        self.assertEqual(b._display_local.records, 2)
        self.assertEqual(b.decoder._lcd_secondary_panel.column, 256)
        self.assertEqual(b.decoder._lcd_secondary_panel.rejection, 'data without bounded page/column')

    def test_source_profiles_subclasses_and_unsafe_states_stay_python(self):
        class CustomPagePanel(PagePanel):
            pass
        for panel_type in (ArmPagePanel, CustomPagePanel):
            with self.subTest(panel_type=panel_type):
                records = [record(0x02000004, value, 1) for value in range(16)]
                records.append(record(kind=2))
                a, b = self.compare(records, panel_type=panel_type)
                self.assertEqual(b._display_local.records, 0)
        for name, value in (('source_profile', {}), ('bias', None), ('bias', 161),
                            ('committed', False), ('rejection', 'rejected'),
                            ('column', None), ('column', 256), ('page', -1), ('page', 8)):
            with self.subTest(field=name, value=value):
                t = secondary()
                setattr(t.decoder._lcd_secondary_panel, name, value)
                self.assertIsNone(seed_for(t.decoder))
        t = secondary()
        t.decoder._lcd_secondary_panel.write = lambda *args: True
        self.assertIsNone(seed_for(t.decoder))

    def test_secondary_shadow_checks_internal_ram(self):
        a, b = secondary(), secondary()
        b.decoder._lcd_secondary_panel.ram[77] = 1
        with self.assertRaisesRegex(RuntimeError, 'secondary.ram'):
            LocalDisplayFast(self.library).check(a.decoder, b.decoder, 11)

    def test_secondary_wire_parser_preserves_primary_and_secondary_snapshots(self):
        for compressed in (False, True):
            with self.subTest(compressed=compressed):
                a, b = secondary(bias=160), secondary(bias=160)
                sent = []
                b.lcd_socket = type('Socket', (), {'sendall': lambda _, data: sent.append(data)})()
                wire = NativeDisplayWire(b)
                wire.feed(bytearray(struct.pack('<BBHIII', 0xe0, 1, 0, 23, int(compressed), 0)))
                seed = zlib.decompress(sent[0][16:]) if sent[0][:4] == b'M5Z1' else sent[0][16:]
                self.assertEqual(struct.unpack_from('<I', seed, 8)[0], 4)
                fast = LocalDisplayFast(self.library)
                core = fast.lib.msm5xxx_display_fast_new(seed, len(seed))
                self.assertTrue(core)
                data = b''.join(record(0x02000004, x*37&255, 1) for x in range(96))
                try:
                    self.assertEqual(fast.lib.msm5xxx_display_fast_consume(core, data, len(data)), len(data))
                    length = fast.lib.msm5xxx_display_fast_result(core, None, 0)
                    buffer = ctypes.create_string_buffer(length)
                    fast.lib.msm5xxx_display_fast_result(core, buffer, length)
                    payload = buffer.raw
                finally:
                    fast.lib.msm5xxx_display_fast_free(core)
                encoded = zlib.compress(payload, 1) if compressed else payload
                envelope = (struct.pack('<BBHIII', 0xe1, 2 if compressed else 1, 0,
                                        len(encoded), 23, len(payload) if compressed else 0)
                            + encoded + bytes((-len(encoded)) % 16) + record(kind=2))
                pending = bytearray()
                for pos in range(0, len(envelope), 31):
                    pending.extend(envelope[pos:pos + 31])
                    wire.feed(pending)
                a._replay_records(memoryview(data + record(kind=2)))
                self.assertEqual(complete_state(a), complete_state(b))
                self.assertEqual((wire.results, wire.records), (1, 96))
                self.assertFalse(pending)

    def test_secondary_core_sanitizers(self):
        executable = Path(self.tmp.name) / 'secondary-sanitized'
        fixture = Path(__file__).resolve().parent / 'fixtures/display-secondary-driver.c'
        subprocess.run(self.common + ['-fsanitize=address,undefined', '-fno-omit-frame-pointer',
                                      str(fixture), str(NATIVE / 'msm5xxx-display-fast.c'),
                                      '-o', str(executable)], check=True, capture_output=True)
        result = subprocess.run([str(executable)], check=True, capture_output=True,
                                env=dict(os.environ, ASAN_OPTIONS='detect_leaks=0'))
        self.assertEqual(result.stdout.strip(), b'secondary display C self-check: ok')


if __name__ == '__main__':
    unittest.main()
