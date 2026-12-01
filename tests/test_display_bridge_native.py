"""Exercise the real C handoff bridge with a stub chardev and real GLib."""
import ctypes as C
import os
from pathlib import Path
import random
import shlex
import shutil
import struct
import subprocess
import tempfile
import unittest
import zlib

from msm5xxx_emulator.qemu.display_fast import NativeDisplayWire, seed_for
from test_display_fast_native import record, state, transport

NATIVE = Path(__file__).resolve().parents[1] / 'native/qemu'
FIXTURES = Path(__file__).resolve().parent / 'fixtures'


def glib_flags():
    prefix = os.environ.get('MSM5XXX_GLIB_PREFIX')
    if prefix:
        prefix = Path(prefix)
        lib = prefix / 'usr/lib/x86_64-linux-gnu'
        return [f'-I{prefix}/usr/include/glib-2.0', f'-I{lib}/glib-2.0/include',
                f'-L{lib}', f'-Wl,-rpath,{lib}', '-lglib-2.0']
    try:
        return shlex.split(subprocess.check_output(
            ['pkg-config', '--cflags', '--libs', 'glib-2.0'], text=True,
            stderr=subprocess.PIPE))
    except (OSError, subprocess.CalledProcessError):
        raise unittest.SkipTest('GLib development files are not available')


def gram_transport():
    t = transport(64, 64)
    d = t.decoder
    d._lcd_protocol = 'parallel-2'
    d._lcd_command = 0x22
    d._lcd_gram_addressed = True
    d._lcd_gram_cursor[:] = [0, 0]
    d._lcd_x[:] = [0, 63]
    d._lcd_y[:] = [0, 63]
    d._lcd_fast_write = (0x02800002, 2, d._lcd_fast_parallel_data)
    return t


class Bridge:
    def __init__(self, lib):
        self.lib = lib
        self.pointer = lib.test_bridge_new()
        if not self.pointer:
            raise MemoryError('bridge allocation failed')

    def close(self):
        if self.pointer:
            self.lib.test_bridge_free(self.pointer)
            self.pointer = None

    def checkpoint(self):
        self.lib.test_bridge_checkpoint(self.pointer)

    def output(self):
        count = self.lib.test_bridge_output(self.pointer, None, 0)
        out = C.create_string_buffer(count)
        assert self.lib.test_bridge_output(self.pointer, out, count) == count
        return out.raw

    def sent(self, count=None):
        if count is None:
            count = len(self.output())
        self.lib.test_bridge_sent(self.pointer, count)

    def receive(self, data, chunk=None):
        chunk = chunk or len(data) or 1
        for pos in range(0, len(data), chunk):
            part = data[pos:pos + chunk]
            self.lib.test_bridge_receive(self.pointer, part, len(part))

    def push(self, data):
        assert len(data) == 16
        return bool(self.lib.test_bridge_push(self.pointer, data))

    def reset(self):
        self.lib.test_bridge_reset(self.pointer)


def request(seed, anchor=1):
    return struct.pack('<4sIII', b'M5H1', len(seed), anchor, 0) + seed


def result_envelope(data):
    kind, version, reserved, length, anchor, unused = struct.unpack_from('<BBHIII', data)
    assert kind == 0xe1 and version in (1, 2) and not reserved
    end = 16 + ((length + 15) & ~15)
    assert not any(data[16 + length:end])
    payload = data[16:16 + length]
    if version == 2:
        payload = zlib.decompress(payload)
        assert len(payload) == unused
    else:
        assert not unused
    return struct.unpack_from('<32I', payload), data[end:], anchor


class NativeDisplayBridgeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        compiler = shutil.which(os.environ.get('CC', 'cc'))
        if not compiler:
            raise unittest.SkipTest('C compiler unavailable')
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        cls.common = [compiler, '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror',
                      '-pedantic', '-I', str(FIXTURES / 'display-qemu-stubs'),
                      '-I', str(NATIVE), str(FIXTURES / 'display-bridge-driver.c'),
                      str(NATIVE / 'msm5xxx-display-fast.c')]
        cls.glib = glib_flags() + ['-lz']
        path = Path(cls.temp.name) / 'bridge.so'
        subprocess.run(cls.common + ['-shared', '-fPIC', '-o', str(path)] + cls.glib,
                       check=True, capture_output=True)
        cls.lib = C.CDLL(str(path))
        cls.declarations = {
            'new': ([], C.c_void_p), 'free': ([C.c_void_p], None),
            'push': ([C.c_void_p, C.c_void_p], C.c_int),
            'checkpoint': ([C.c_void_p], None),
            'output': ([C.c_void_p, C.c_void_p, C.c_size_t], C.c_size_t),
            'sent': ([C.c_void_p, C.c_size_t], None),
            'receive': ([C.c_void_p, C.c_void_p, C.c_size_t], None),
            'can_read': ([C.c_void_p], C.c_int), 'reset': ([C.c_void_p], None),
        }
        for name, (args, result) in cls.declarations.items():
            fn = getattr(cls.lib, 'test_bridge_' + name)
            fn.argtypes, fn.restype = args, result

    def bridge(self):
        bridge = Bridge(self.lib)
        self.addCleanup(bridge.close)
        return bridge

    def ready(self):
        bridge = self.bridge()
        bridge.checkpoint()
        checkpoint = bridge.output()
        self.assertEqual(checkpoint, struct.pack('<BBHIII', 0xe0, 1, 0, 1, 1, 0))
        bridge.sent()
        return bridge

    def test_fragmented_seed_buffered_catchup_and_future_writes(self):
        seed = seed_for(gram_transport().decoder)
        for split in (1, 2, 15, 16, 17, 95, 111, 112):
            with self.subTest(split=split):
                bridge = self.ready()
                self.assertFalse(bridge.push(record(0x02800002, 0xf800)))
                self.assertFalse(bridge.push(record(0x02800002, 0x07e0)))
                bridge.receive(request(seed), split)
                self.assertFalse(bridge.output())
                self.assertTrue(bridge.push(record(0x02800002, 0x001f)))
                audio = record(0x3800000, 7, 1, 5)
                self.assertFalse(bridge.push(audio))
                fields, suffix, anchor = result_envelope(bridge.output())
                self.assertEqual((fields[24], anchor), (3, 1))
                self.assertEqual(suffix, audio)

    def test_buffered_unknown_record_preserves_exact_order(self):
        bridge = self.ready()
        first = record(0x02800002, 0xf800)
        foreign = record(0x3800000, 7, 1, 5)
        last = record(0x02800002, 0x001f)
        for rec in (first, foreign, last):
            self.assertFalse(bridge.push(rec))
        bridge.receive(request(seed_for(gram_transport().decoder)))
        fields, suffix, anchor = result_envelope(bridge.output())
        self.assertEqual((fields[24], anchor), (1, 1))
        self.assertEqual(suffix, foreign + last)
        self.assertFalse(bridge.push(last))

    def test_seed_is_rejected_if_post_checkpoint_bytes_have_escaped(self):
        bridge = self.bridge()
        bridge.checkpoint()
        raw = record(0x02800002, 0xf800)
        bridge.push(raw)
        bridge.sent(17)  # Checkpoint and one byte of the next raw record.
        self.assertEqual(bridge.output(), raw[1:])
        bridge.receive(request(seed_for(gram_transport().decoder)), 1)
        self.assertFalse(bridge.push(raw))
        self.assertEqual(bridge.output(), raw[1:] + raw)

    def test_partial_checkpoint_and_wrong_anchor_cannot_take_ownership(self):
        bridge = self.bridge()
        bridge.checkpoint()
        bridge.sent(8)
        payload = request(seed_for(gram_transport().decoder))
        bridge.receive(payload)
        raw = record(0x02800002, 0xf800)
        self.assertFalse(bridge.push(raw))
        bridge.sent(8)
        bridge.receive(request(payload[16:], anchor=99))
        self.assertFalse(bridge.push(raw))
        bridge.receive(payload)
        self.assertFalse(bridge.output())  # Both queued raw records caught up.
        self.assertTrue(bridge.push(raw))

    def test_immediate_publication_leaves_following_record_raw(self):
        t = transport(64, 64)
        d = t.decoder
        d._lcd_protocol = 'parallel-2'
        d._lcd_command = 0x22
        d._lcd_gram_addressed = False
        d._lcd_x[:] = [0, 0]; d._lcd_y[:] = [0, 0]
        d._lcd_direct_cursor = [0, 0]
        d._lcd_direct_window = (1, 1)
        d._lcd_direct_origin = (0, 0)
        d._lcd_expected, d._lcd_streamed = 1, 0
        d._lcd_fast_write = (0x02800002, 2, d._lcd_fast_parallel_data)
        bridge = self.ready()
        first, second = record(0x02800002, 0xf800), record(0x02800002, 0x001f)
        bridge.push(first); bridge.push(second)
        bridge.receive(request(seed_for(d)))
        fields, suffix, _ = result_envelope(bridge.output())
        self.assertEqual((fields[24], fields[26] & 1, fields[18]), (1, 1, 0))
        self.assertEqual(suffix, second)

    def test_reset_cancels_pending_partial_seed_and_active_run(self):
        bridge = self.ready()
        seed = seed_for(gram_transport().decoder)
        bridge.receive(request(seed)[:31])
        bridge.reset()
        # The rest of the old TCP envelope arrives after reset. It must be
        # drained as a stale seed, not reinterpreted as a new message header.
        bridge.receive(request(seed)[31:], 3)
        self.assertGreater(self.lib.test_bridge_can_read(bridge.pointer), 0)
        self.assertFalse(bridge.push(record(0x02800002, 1)))
        bridge.sent()
        bridge.checkpoint()
        anchor = struct.unpack_from('<I', bridge.output(), 4)[0]
        self.assertGreater(anchor, 1)
        bridge.sent()
        bridge.receive(request(seed, anchor))
        self.assertTrue(bridge.push(record(0x02800002, 1)))
        bridge.reset()
        self.assertFalse(bridge.output())
        self.assertFalse(bridge.push(record(0x02800002, 2)))

    def test_reset_retains_only_started_message_tail(self):
        for split in (1, 7, 15, 16, 17, 31, 64, 127, 160):
            with self.subTest(result_split=split):
                bridge = self.ready()
                bridge.receive(request(seed_for(gram_transport().decoder)))
                for value in range(57):
                    self.assertTrue(bridge.push(record(0x02800002, value)))
                self.assertFalse(bridge.push(record(kind=2)))
                output = bridge.output()
                length = struct.unpack_from('<I', output, 4)[0]
                end = 16 + ((length + 15) & ~15)
                split = min(split, end - 1)
                self.assertLess(split, end)
                first = output[:split]
                bridge.sent(split)
                bridge.reset()
                self.assertEqual(bridge.output(), output[split:end])
                bridge.reset()
                self.assertEqual(bridge.output(), output[split:end])
                bridge.push(record(kind=3))
                self.assertEqual(first + bridge.output(), output[:end] + record(kind=3))
                bridge.sent()
                bridge.reset()
                self.assertFalse(bridge.output())
        for split in (1, 7, 15, 16, 17, 31, 32):
            with self.subTest(raw_split=split):
                bridge = self.bridge()
                raw = record(0x02800002, 1) + record(kind=2) + record(kind=3)
                for offset in range(0, len(raw), 16):
                    bridge.push(raw[offset:offset + 16])
                bridge.sent(split)
                bridge.reset()
                end = ((split + 15) // 16) * 16
                self.assertEqual(bridge.output(), raw[split:end])

    def test_compressed_seed_requires_exact_stream_and_decoded_length(self):
        seed = seed_for(gram_transport().decoder)
        encoded = zlib.compress(seed, 1)
        variants = ((encoded + b'garbage', len(seed)),
                    (encoded + encoded, len(seed)),
                    (encoded, len(seed) + 1),
                    (encoded[:-1], len(seed)),
                    (zlib.compress(bytes(4*1024*1024 + 1)), 4*1024*1024))
        for payload, decoded_length in variants:
            with self.subTest(bytes=len(payload), decoded_length=decoded_length):
                bridge = self.ready()
                message = struct.pack('<4sIII', b'M5Z1', len(payload), 1, decoded_length) + payload
                bridge.receive(message, 13)
                self.assertFalse(bridge.push(record(0x02800002, 1)))
                self.assertGreater(self.lib.test_bridge_can_read(bridge.pointer), 0)
                valid = struct.pack('<4sIII', b'M5Z1', len(encoded), 1, len(seed)) + encoded
                bridge.receive(valid, 3)
                self.assertFalse(bridge.output())  # Catch up the queued raw pixel.
                self.assertTrue(bridge.push(record(0x02800002, 2)))

    def test_page_compression_negotiation_and_snapshot_roundtrip(self):
        for bits in (1, 2):
            with self.subTest(bits=bits):
                reference, candidate = transport(), transport()
                for t in (reference, candidate):
                    d = t.decoder
                    d._lcd_page_qualified = True
                    d._lcd_page_column_ready = True
                    d._lcd_page_geometry_rendered = True
                    d._lcd_page_port = 0x02000000
                    d._lcd_page_current = 0
                    d._lcd_page_width, d._lcd_page_height = 128, 64
                    d._lcd_page_column = d._lcd_page_data_count = 1
                    d._lcd_page_bits_per_pixel = bits
                    d._lcd_fast_write = (0x02000004, 1, d._lcd_page_feed_data)
                sent = []
                candidate.lcd_socket = type('Socket', (), {'sendall': lambda _, data: sent.append(data)})()
                wire, bridge, pending = NativeDisplayWire(candidate), self.ready(), bytearray()
                # ready() has sent the checkpoint; deliver its exact bytes to host.
                wire.feed(bytearray(struct.pack('<BBHIII', 0xe0, 1, 0, 1, 1, 0)))
                self.assertEqual(sent[0][:4], b'M5Z1')
                self.assertLess(len(sent[0]), len(seed_for(candidate.decoder)) // 4)
                bridge.receive(sent[0], 7)
                records = [record(0x02000004, (value*37)&255, 1) for value in range(86)]
                for rec in records:
                    self.assertTrue(bridge.push(rec))
                telemetry = record(kind=2)
                self.assertFalse(bridge.push(telemetry))
                output = bridge.output()
                self.assertEqual(output[1], 2)
                encoded, decoded = struct.unpack_from('<I', output, 4)[0], struct.unpack_from('<I', output, 12)[0]
                self.assertLess(encoded + 64, decoded)
                for pos in range(0, len(output), 11):
                    chunk = output[pos:pos + 11]
                    bridge.sent(len(chunk))
                    pending.extend(chunk)
                    wire.feed(pending)
                reference._replay_records(memoryview(b''.join(records) + telemetry))
                self.assertEqual(state(reference), state(candidate))
                self.assertEqual((wire.results, wire.records), (1, len(records)))
                self.assertFalse(pending)

    def test_build_without_zlib_uses_raw_envelopes(self):
        path = Path(self.temp.name) / 'bridge-no-zlib.so'
        subprocess.run(self.common + ['-DMSM5XXX_DISPLAY_NO_ZLIB', '-shared', '-fPIC',
                                      '-o', str(path)] + [arg for arg in self.glib if arg != '-lz'],
                       check=True, capture_output=True)
        lib = C.CDLL(str(path))
        for name, (args, result) in self.declarations.items():
            fn = getattr(lib, 'test_bridge_' + name)
            fn.argtypes, fn.restype = args, result
        bridge = Bridge(lib)
        self.addCleanup(bridge.close)
        bridge.checkpoint()
        self.assertEqual(bridge.output(), struct.pack('<BBHIII', 0xe0, 1, 0, 1, 0, 0))
        bridge.sent()
        bridge.receive(request(seed_for(gram_transport().decoder)))
        for value in range(64):
            self.assertTrue(bridge.push(record(0x02800002, value)))
        bridge.push(record(kind=2))
        self.assertEqual(bridge.output()[1], 1)
        fields, _, _ = result_envelope(bridge.output())
        self.assertEqual(fields[24], 64)

    def test_compressed_result_rejection_keeps_decoder_unchanged(self):
        seed = seed_for(gram_transport().decoder)
        bridge = self.ready()
        bridge.receive(request(seed))
        for value in range(57):
            bridge.push(record(0x02800002, value))
        bridge.push(record(kind=2))
        output = bridge.output()
        self.assertEqual(output[1], 2)
        length, _, decoded = struct.unpack_from('<III', output, 4)
        compressed = output[16:16 + length]
        variants = ((compressed + b'garbage', decoded),
                    (compressed + compressed, decoded),
                    (compressed[:-1], decoded),
                    (compressed, decoded + 1),
                    (zlib.compress(bytes(4*1024*1024 + 1)), 4*1024*1024))
        for encoded, expected in variants:
            with self.subTest(bytes=len(encoded), decoded=expected):
                t = gram_transport()
                wire = NativeDisplayWire(t)
                wire.seeds[1] = seed
                before = state(t)
                envelope = (struct.pack('<BBHIII', 0xe1, 2, 0, len(encoded), 1, expected)
                            + encoded + bytes((-len(encoded)) % 16))
                with self.assertRaises((ValueError, zlib.error)):
                    wire.feed(bytearray(envelope))
                self.assertEqual(state(t), before)

    def test_invalid_seed_falls_back_and_invalid_envelope_disables_input(self):
        seed = seed_for(gram_transport().decoder)
        bridge = self.ready()
        bad = bytearray(seed); struct.pack_into('<I', bad, 20, 0)
        bridge.receive(request(bytes(bad)))
        self.assertFalse(bridge.push(record(0x02800002, 7)))
        bridge.receive(request(seed))
        self.assertTrue(bridge.push(record(0x02800002, 8)))
        for message in (struct.pack('<4sIII', b'BAD!', 96, 1, 0),
                        struct.pack('<4sIII', b'M5H1', 95, 1, 0),
                        struct.pack('<4sIII', b'M5H1', 4*1024*1024+1, 1, 0),
                        struct.pack('<4sIII', b'M5H1', 96, 1, 1)):
            other = self.ready()
            other.receive(message, 1)
            self.assertEqual(self.lib.test_bridge_can_read(other.pointer), 0)
            self.assertFalse(other.push(record(0x02800002, 1)))

    def test_full_c_bridge_python_wire_roundtrip_fragmentation(self):
        reference, candidate = gram_transport(), gram_transport()
        bridge = self.bridge()
        sent = []
        candidate.lcd_socket = type('Socket', (), {'sendall': lambda _, data: sent.append(data)})()
        wire = NativeDisplayWire(candidate)
        pending = bytearray()
        rng = random.Random(113)

        def receive_output():
            while bridge.output():
                data = bridge.output()[:rng.randrange(1, 48)]
                bridge.sent(len(data))
                pending.extend(data)
                wire.feed(pending)

        for turn in range(8):
            bridge.checkpoint()
            receive_output()
            self.assertEqual(len(sent), turn + 1)
            records = [record(0x02800002, rng.randrange(65536)) for _ in range(237)]
            # Guest has already produced data while the seed is in flight.
            for rec in records[:17]:
                self.assertFalse(bridge.push(rec))
            bridge.receive(sent[-1], 3)
            for rec in records[17:]:
                self.assertTrue(bridge.push(rec))
            records += [record(kind=2), record(kind=3)]
            for rec in records[-2:]:
                self.assertFalse(bridge.push(rec))
            receive_output()
            reference._replay_records(memoryview(b''.join(records)))
            self.assertEqual(state(reference), state(candidate), f'turn {turn}')
        self.assertFalse(pending)
        self.assertEqual((wire.results, wire.records), (8, 8*237))

    def test_sanitized_bridge_core_selfcheck(self):
        executable = Path(self.temp.name) / 'bridge-sanitized'
        command = self.common + ['-DDISPLAY_BRIDGE_SELFTEST',
                                 '-fsanitize=address,undefined', '-fno-omit-frame-pointer',
                                 '-o', str(executable)] + self.glib
        subprocess.run(command, check=True, capture_output=True)
        env = dict(os.environ, ASAN_OPTIONS='detect_leaks=0')
        result = subprocess.run([str(executable)], check=True, capture_output=True, env=env)
        self.assertEqual(result.stdout.strip(), b'display bridge C self-check: ok')


if __name__ == '__main__':
    unittest.main()
