"""Synthetic differential tests of pixel handoff; no firmware/traces required."""
from collections import Counter
import ctypes
from pathlib import Path
import random
import struct
import subprocess
import tempfile
import unittest

from msm5xxx_emulator.qemu.display_fast import (
    LocalDisplayFast, NativeDisplayWire, apply_result, seed_for,
)
from msm5xxx_emulator.qemu.transport import Transport
import test_lcd_geometry as display_helpers

NATIVE = Path(__file__).resolve().parents[1] / 'native/qemu'


def record(address=0, value=0, size=2, kind=1):
    return struct.pack('<BBHIII', kind, size, 0, address, value, 0)


def transport(width=128, height=64):
    t = object.__new__(Transport)
    t.decoder = display_helpers.LCDGeometryTests()._routing_emulator(width=width, height=height)
    t.decoder.firmware_frame_sequence = 0
    t.decoder._lcd_indexed_dirty = False
    t.decoder._lcd_page_source_profile = None
    t.config = t.decoder.config
    t._display_local = None
    return t


def state(t):
    d = t.decoder
    return (d.display_snapshot(), d.secondary_display_snapshot(), d.frame_sequence,
            d.firmware_frame_sequence, d.lcd_writes, dict(d.lcd_port_writes),
            d._lcd_protocol, d._lcd_frame_protocol, bytes(d.framebuffer),
            bytes(d._lcd_page_ram), d._lcd_page_column, d._lcd_page_data_count,
            tuple(d._lcd_gram_cursor), d._lcd_gram_dirty,
            tuple(d._lcd_direct_cursor), d._lcd_expected, d._lcd_streamed)


class DisplayFastTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.library = str(Path(cls.tmp.name) / 'display.so')
        subprocess.run(['cc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror',
                        '-pedantic', '-fPIC', '-shared', str(NATIVE / 'msm5xxx-display-fast.c'),
                        '-o', cls.library], check=True, capture_output=True)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def compare(self, records, width=128, height=64, setup=None, chunk=256):
        a, b = transport(width, height), transport(width, height)
        if setup:
            setup(a.decoder); setup(b.decoder)
        b._display_local = LocalDisplayFast(self.library, verify=True)
        for pos in range(0, len(records), chunk):
            batch = b''.join(records[pos:pos + chunk])
            a._replay_records(memoryview(batch)); b._replay_records(memoryview(batch))
            self.assertEqual(state(a), state(b), f'logical record {pos + len(batch)//16}')
        return a, b

    def test_page_bitplanes_partial_flush_overflow_and_foreign_records(self):
        for bpp in (1, 2):
            for size in (1, 2):
                with self.subTest(bpp=bpp, size=size):
                    records = []
                    for frame in range(3):
                        for page in range(8):
                            records += [record(0x02800000, v, size) for v in (0xB0+page, 0x10, 0)]
                            for x in range(128*bpp):
                                records.append(record(0x02800004, (x*37+page*17+frame)&255, size))
                                if x in (43, 91):
                                    records.append(record(kind=2))
                    records += [record(0x02800000, v, size) for v in (0xB0, 0x10, 0)]
                    records += [record(0x02800004, x&255, size) for x in range(278)]
                    records += [record(kind=2), record(kind=3), record(0x02800000, 0xAF, size)]
                    def setup(d):
                        d._lcd_page_width_hint = 128
                    a, b = self.compare(records, setup=setup, chunk=137)
                    self.assertGreater(b._display_local.records, 200)

    def test_direct_rgb565_rgb444_origins_and_column_order(self):
        rng = random.Random(5500)
        for column in (False, True):
            for shift in (None, 0, 4):
                with self.subTest(column=column, shift=shift):
                    records = [record(0x02800000, 0x22 if shift is None else 0x5C)]
                    records += [record(0x02800002, rng.randrange(1<<32)) for _ in range(3000)]
                    records += [record(kind=2), record(0x02800000, 0xAF)]
                    def setup(d):
                        d._lcd_protocol = 'parallel-2'
                        d._lcd_entry_column_major = column
                        d._lcd_direct_rgb444_shift = shift
                        d._lcd_x[:] = [8, 39]; d._lcd_y[:] = [4, 35]
                    a, b = self.compare(records, width=64, height=64, setup=setup, chunk=73)
                    self.assertGreater(b._display_local.records, 500)

    def test_gram_cursor_wrap_dirty_and_telemetry(self):
        rng = random.Random(6050)
        for column in (False, True):
            records = [record(0x02800002, rng.randrange(1<<32)) for _ in range(1027)]
            records[323:323] = [record(kind=2), record(kind=3)]
            records += [record(kind=2), record(0x02800000, 0x20)]
            def setup(d):
                d._lcd_protocol = 'parallel-2'; d._lcd_command = 0x22
                d._lcd_gram_addressed = True; d._lcd_gram_cursor[:] = [79, 74]
                d._lcd_x[:] = [3, 49]; d._lcd_y[:] = [2, 47]
                d._lcd_entry_column_major = column
            a, b = self.compare(records, width=64, height=64, setup=setup, chunk=91)
            self.assertGreater(b._display_local.records, 900)

    def test_cached_page_compares_pixels_after_foreign_indexed_write(self):
        def setup(d):
            d._lcd_page_qualified = True
            d._lcd_page_column_ready = True
            d._lcd_page_geometry_rendered = True
            d._lcd_page_port = 0x02000000
            d._lcd_page_current = 0
            d._lcd_page_width, d._lcd_page_height = 128, 64
            d._lcd_page_column = d._lcd_page_data_count = 1
            d._lcd_page_bits_per_pixel = 1
            d._lcd_fast_write = (0x02000004, 1, d._lcd_page_feed_data)
            d._lcd_index = 0

        # The native data byte leaves a black page unchanged at handoff time.
        # An independent indexed port then paints the first pixel red. The
        # telemetry flush must compare against that current red pixel and
        # publish the restored black page, as the Python renderer does.
        records = [record(0x02000004, 0, 1),
                   record(0x02800016, 0xF800), record(kind=2)]
        a, b = self.compare(records, setup=setup, chunk=1)
        self.assertEqual(b._display_local.records, 1)
        self.assertEqual(a.decoder.frame_sequence, 9)
        self.assertEqual(a.decoder.display_snapshot()[2][:3], b'\0\0\0')

    def test_unknown_record_stops_before_consumption_and_invalid_seed(self):
        t = transport(64, 64); d = t.decoder
        d._lcd_protocol = 'parallel-2'; d._lcd_command = 0x22
        d._lcd_gram_addressed = True
        d._lcd_fast_write = (0x02800002, 2, d._lcd_fast_parallel_data)
        fast = LocalDisplayFast(self.library)
        before = state(t)
        self.assertEqual(fast.consume(d, record(kind=2)), 0)
        self.assertEqual(state(t), before)
        seed = seed_for(d)
        for offset, value in ((0, 0), (20, 0), (8, 7), (92, 1)):
            bad = bytearray(seed); struct.pack_into('<I', bad, offset, value)
            raw = bytes(bad)
            self.assertFalse(fast.lib.msm5xxx_display_fast_new(raw, len(raw)))

    def test_fragmented_wire_and_result_validation_is_atomic(self):
        a, b = transport(64,64), transport(64,64)
        for t in (a,b):
            d=t.decoder; d._lcd_protocol='parallel-2';d._lcd_command=0x22
            d._lcd_gram_addressed=True
            d._lcd_fast_write=(0x02800002,2,d._lcd_fast_parallel_data)
        sent=[]
        b.lcd_socket=type('Socket',(),{'sendall':lambda _self,data:sent.append(data)})()
        wire=NativeDisplayWire(b);pending=bytearray()
        checkpoint=struct.pack('<BBHIII',0xE0,1,0,17,0,0)
        for byte in checkpoint:
            pending.append(byte);wire.feed(pending)
        self.assertEqual(len(sent),1)
        seed=sent[0][16:];fast=LocalDisplayFast(self.library)
        core=fast.lib.msm5xxx_display_fast_new(seed,len(seed))
        data=b''.join(record(0x02800002,x*37) for x in range(57))
        self.assertEqual(fast.lib.msm5xxx_display_fast_consume(core,data,len(data)),len(data))
        length=fast.lib.msm5xxx_display_fast_result(core,None,0)
        out=ctypes.create_string_buffer(length)
        fast.lib.msm5xxx_display_fast_result(core,out,length)
        fast.lib.msm5xxx_display_fast_free(core)
        payload=out.raw
        before=state(b)
        bad=bytearray(payload);struct.pack_into('<I',bad,96,0)
        with self.assertRaises(ValueError):apply_result(b.decoder,bytes(bad),seed)
        self.assertEqual(state(b),before)
        envelope=struct.pack('<BBHIII',0xE1,1,0,length,17,0)+payload+bytes((-length)%16)
        for byte in envelope:
            pending.append(byte);wire.feed(pending)
        a._replay_records(memoryview(data))
        self.assertEqual(state(a),state(b));self.assertEqual(wire.records,57)
        self.assertFalse(pending)

    def test_wire_raw_fallback_preserves_bounded_replay(self):
        a, b = transport(), transport()
        data = record(0x02800002, 0x7e0) * 1025
        chunks = []
        replay = b._replay_records
        def tracked(records):
            chunks.append(len(records))
            replay(records)
        b._replay_records = tracked
        pending = bytearray(data)
        NativeDisplayWire(b).feed(pending)
        a._replay_batch(bytearray(data), len(data))
        self.assertEqual(chunks, [4096] * 4 + [16])
        self.assertEqual(state(a), state(b))
        self.assertFalse(pending)


if __name__ == '__main__':
    unittest.main()
