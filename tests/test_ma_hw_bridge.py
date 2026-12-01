"""Exercise the production asynchronous C client against a fake child process."""
from __future__ import annotations

import ctypes as C
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import unittest


NATIVE = Path(__file__).resolve().parents[1] / "native" / "qemu"
FAKE = r'''#!/usr/bin/env python3
import struct, sys, time
mode = sys.argv[-1]
rate = origin = frame = level = 0
events = []
def read(n):
    data = bytearray()
    while len(data) < n:
        chunk = sys.stdin.buffer.read(n - len(data))
        if not chunk:
            raise SystemExit
        data.extend(chunk)
    return bytes(data)
while True:
    n, = struct.unpack('<I', read(4))
    message = read(n)
    op, seq = struct.unpack_from('<II', message)
    p = message[8:]
    status = 0
    out = b''
    if mode == 'startup-eof':
        raise SystemExit
    if op == 1:
        rate, generation, origin = struct.unpack('<IIQ', p)
        if generation != 5:
            status = 7
        out = struct.pack('<II', 68, 3) if not status else b''
    elif op == 2:
        count, = struct.unpack_from('<I', p)
        assert len(p) == 4 + count * 20
        for i in range(count):
            ns, port, value, size, rw, reserved = struct.unpack_from('<QIIBBH', p, 4 + i * 20)
            assert ns >= origin and size == 1 and reserved == 0 and port in (0, 128)
            target = (ns - origin) * rate // 1000000000
            assert target >= frame
            events.append((target, port, value, rw))
    elif op == 3:
        if mode == 'timeout':
            time.sleep(20)
        if mode == 'eof':
            raise SystemExit
        if mode == 'fifo':
            status = 5
        count, = struct.unpack('<I', p)
        samples = []
        for _ in range(count):
            while events and events[0][0] <= frame:
                _, port, value, rw = events.pop(0)
                if rw == ord('W') and port:
                    level = value
            samples.extend((level, -level))
            frame += 1
        while events and events[0][0] <= frame:
            _, port, value, rw = events.pop(0)
            if rw == ord('W') and port:
                level = value
        out = struct.pack('<III', count, 3, 0) + struct.pack('<' + 'h' * len(samples), *samples)
    if mode == 'bad-sequence':
        seq += 1
    response = struct.pack('<III', op | 0x80000000, seq, status) + out
    sys.stdout.buffer.write(struct.pack('<I', len(response)) + response)
    sys.stdout.buffer.flush()
'''


@unittest.skipUnless(os.name == "posix" and shutil.which("cc"),
                     "native client subprocess tests require POSIX and cc")
class BridgeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.directory = Path(cls.temp.name)
        cls.helper = cls.directory / "fake helper.py"
        cls.helper.write_text(FAKE)
        cls.helper.chmod(0o700)
        library = cls.directory / "bridge.so"
        subprocess.run([
            "cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-shared",
            "-fPIC", "-pthread", str(NATIVE / "msm5xxx-ma-hw-bridge.c"),
            "-o", str(library),
        ], check=True, capture_output=True)
        cls.lib = C.CDLL(str(library))
        cls.lib.msm5xxx_ma_hw_new.argtypes = [C.c_char_p, C.c_char_p,
            C.c_char_p, C.c_uint, C.c_uint, C.c_uint64]
        cls.lib.msm5xxx_ma_hw_new.restype = C.c_void_p
        for name in ("free", "ready", "available"):
            getattr(cls.lib, "msm5xxx_ma_hw_" + name).argtypes = [C.c_void_p]
        cls.lib.msm5xxx_ma_hw_ready.restype = C.c_bool
        cls.lib.msm5xxx_ma_hw_available.restype = C.c_size_t
        cls.lib.msm5xxx_ma_hw_advance.argtypes = [C.c_void_p, C.c_uint64]
        cls.lib.msm5xxx_ma_hw_bus.argtypes = [C.c_void_p, C.c_uint64,
            C.c_uint, C.c_uint, C.c_uint, C.c_bool]
        cls.lib.msm5xxx_ma_hw_read.argtypes = [C.c_void_p,
            C.POINTER(C.c_int16), C.c_size_t, C.POINTER(C.c_uint64)]
        cls.lib.msm5xxx_ma_hw_read.restype = C.c_size_t
        cls.lib.msm5xxx_ma_hw_error.argtypes = [C.c_void_p, C.c_char_p, C.c_size_t]

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def create(self, mode="ok", generation=5, helper=None):
        b = self.lib.msm5xxx_ma_hw_new(os.fsencode(helper or self.helper),
            mode.encode(), b"", 44100, generation, 10_000_000_000)
        self.assertTrue(b)
        self.addCleanup(self.lib.msm5xxx_ma_hw_free, b)
        return b

    def test_bus_does_not_wait_for_renderer_lock(self):
        code = r'''
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <limits.h>
#include "msm5xxx-ma-hw-bridge.c"
static MSM5xxxMAHwBridge b;
static atomic_bool done;
static void *write_event(void *unused) {
    (void)unused;
    msm5xxx_ma_hw_bus(&b, 100, 0, 1, 5, true);
    atomic_store(&done, true);
    return NULL;
}
static void *write_many(void *unused) {
    (void)unused;
    for (unsigned i = 0; i < 4096; i++) {
        msm5xxx_ma_hw_bus(&b, 1000 + i, 2, 1, i & 255, true);
    }
    atomic_store(&done, true);
    return NULL;
}
int main(void) {
    pthread_t thread;
    struct timespec delay = {0, 1000000};
    uint8_t queued[MHW_MAX_EVENTS][MHW_EVENT_BYTES];
    uint64_t horizon = 0;
    unsigned taken = 0;
    int16_t pcm[2];
    bool completed;
    pthread_mutex_init(&b.lock, NULL);
    assert(notification_init(&b));
    uint8_t fill[4096] = {0};
    while (write(b.notify_write, fill, sizeof(fill)) > 0) {}
    assert(errno == EAGAIN);
    atomic_flag_clear(&b.event_producer);
    lock(&b);
    b.ready = true;
    assert(msm5xxx_ma_hw_ready(&b));
    assert(msm5xxx_ma_hw_read(&b, pcm, 1, NULL) == 0);
    assert(!pthread_create(&thread, NULL, write_event, NULL));
    for (unsigned i = 0; i < 250 && !atomic_load(&done); i++) nanosleep(&delay, NULL);
    completed = atomic_load(&done);
    unlock(&b);
    assert(!pthread_join(thread, NULL));
    assert(completed);
    msm5xxx_ma_hw_bus(&b, 101, 2, 1, 7, true);
    atomic_store(&b.event_version, 5);
    assert(!take_events(&b, queued, &horizon, &taken));
    assert(atomic_load(&b.event_head) == 0);
    atomic_store(&b.event_version, 6);
    assert(take_events(&b, queued, &horizon, &taken) && taken == 2 && horizon == 101);
    assert(mhw_get_u64(queued[0]) == 100 && mhw_get_u32(queued[0] + 12) == 5);
    assert(mhw_get_u64(queued[1]) == 101 && mhw_get_u32(queued[1] + 12) == 7);
    assert(!atomic_flag_test_and_set(&b.event_producer));
    msm5xxx_ma_hw_advance(&b, 102);
    assert(msm5xxx_ma_hw_coalesced(&b) == 1 && b.horizon_ns == 101);
    atomic_flag_clear(&b.event_producer);
    atomic_store(&b.event_head, 0);
    atomic_store(&b.event_tail, MHW_MAX_EVENTS);
    msm5xxx_ma_hw_bus(&b, 102, 0, 1, 1, true);
    assert(atomic_load(&b.input_failed) && msm5xxx_ma_hw_dropped(&b) == 1);
    msm5xxx_ma_hw_bus(&b, 103, 0, 1, 1, true);
    assert(msm5xxx_ma_hw_dropped(&b) == 2);
    atomic_store(&b.input_failed, false);
    atomic_store(&b.input_failure_reason, 0);
    atomic_store(&b.dropped_events, 0);
    atomic_store(&b.event_head, UINT_MAX - 2048u);
    atomic_store(&b.event_tail, UINT_MAX - 2048u);
    atomic_store(&b.horizon_ns, 0);
    atomic_store(&b.event_version, 0);
    atomic_store(&done, false);
    assert(!pthread_create(&thread, NULL, write_many, NULL));
    unsigned received = 0;
    while (!atomic_load(&done) || events_pending(&b)) {
        if (!take_events(&b, queued, &horizon, &taken)) continue;
        for (unsigned i = 0; i < taken; i++, received++) {
            assert(mhw_get_u64(queued[i]) == 1000u + received);
            assert(mhw_get_u32(queued[i] + 12) == (received & 255u));
            assert(mhw_get_u64(queued[i]) <= horizon);
        }
    }
    assert(!pthread_join(thread, NULL));
    assert(received == 4096 && !atomic_load(&b.input_failed));
    notification_close(&b);
    pthread_mutex_destroy(&b.lock);
    return 0;
}
'''
        source = self.directory / 'contended.c'
        binary = self.directory / 'contended'
        source.write_text(code)
        subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror',
                        '-pthread', '-I', str(NATIVE), str(source), '-o', str(binary)],
                       check=True, capture_output=True)
        subprocess.run([str(binary)], check=True, timeout=5)

    def error(self, b):
        buf = C.create_string_buffer(128)
        self.lib.msm5xxx_ma_hw_error(b, buf, len(buf))
        return buf.value.decode()

    def wait_for(self, predicate, timeout=2):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                return
            time.sleep(0.005)
        self.fail("asynchronous client did not reach expected state")

    def test_timed_writes_same_frame_and_stereo_layout(self):
        b = self.create()
        origin = 10_000_000_000
        self.lib.msm5xxx_ma_hw_bus(b, origin, 128, 1, 7, True)
        self.lib.msm5xxx_ma_hw_advance(b, origin + 10_000_000)
        self.wait_for(lambda: self.lib.msm5xxx_ma_hw_available(b) == 441)
        first = C.c_uint64()
        pcm = (C.c_int16 * 882)()
        self.assertEqual(self.lib.msm5xxx_ma_hw_read(b, pcm, 441, C.byref(first)), 441)
        self.assertEqual(first.value, 0)
        self.assertEqual(list(pcm), [7, -7] * 441)
        # A write at the just-generated boundary affects the next sample.
        self.lib.msm5xxx_ma_hw_bus(b, origin + 10_000_000, 128, 1, 11, True)
        self.lib.msm5xxx_ma_hw_bus(b, origin + 10_000_000, 128, 1, 13, True)
        self.lib.msm5xxx_ma_hw_advance(b, origin + 20_000_000)
        self.wait_for(lambda: self.lib.msm5xxx_ma_hw_available(b) == 441)
        self.assertEqual(self.lib.msm5xxx_ma_hw_read(b, pcm, 441, C.byref(first)), 441)
        self.assertEqual(first.value, 441)
        self.assertEqual(list(pcm), [13, -13] * 441)
        self.assertFalse(self.error(b))

    def test_read_mirror_does_not_replace_pcm_or_guest_read(self):
        b = self.create()
        origin = 10_000_000_000
        self.lib.msm5xxx_ma_hw_bus(b, origin, 128, 1, 9, True)
        self.lib.msm5xxx_ma_hw_bus(b, origin, 128, 1, 0, False)
        self.lib.msm5xxx_ma_hw_advance(b, origin + 1_000_000)
        self.wait_for(lambda: self.lib.msm5xxx_ma_hw_available(b) == 44)
        pcm = (C.c_int16 * 88)()
        self.assertEqual(self.lib.msm5xxx_ma_hw_read(b, pcm, 44, None), 44)
        self.assertEqual(list(pcm), [9, -9] * 44)

    def test_board_data_offset_is_normalized(self):
        b = self.create()
        self.lib.msm5xxx_ma_hw_bus(b, 10_000_000_000, 2, 1, 19, True)
        self.lib.msm5xxx_ma_hw_advance(b, 10_001_000_000)
        self.wait_for(lambda: self.lib.msm5xxx_ma_hw_available(b) == 44)
        pcm = (C.c_int16 * 88)()
        self.assertEqual(self.lib.msm5xxx_ma_hw_read(b, pcm, 44, None), 44)
        self.assertEqual(list(pcm), [19, -19] * 44)

    def test_underrun_preserves_fallback_chunk_and_disables_stale_audio(self):
        b = self.create()
        self.lib.msm5xxx_ma_hw_advance(b, 10_010_000_000)
        self.wait_for(lambda: self.lib.msm5xxx_ma_hw_available(b) == 441)
        pcm = (C.c_int16 * 882)()
        self.assertEqual(self.lib.msm5xxx_ma_hw_read(b, pcm, 441, None), 441)
        fallback = (C.c_int16 * 882)(*([123] * 882))
        self.assertEqual(self.lib.msm5xxx_ma_hw_read(b, fallback, 441, None), 0)
        self.assertEqual(list(fallback), [123] * 882)
        self.assertFalse(self.lib.msm5xxx_ma_hw_ready(b))
        self.assertIn("underrun", self.error(b))

    def test_late_event_falls_back(self):
        b = self.create()
        self.lib.msm5xxx_ma_hw_advance(b, 10_010_000_000)
        self.wait_for(lambda: self.lib.msm5xxx_ma_hw_available(b) == 441)
        self.lib.msm5xxx_ma_hw_bus(b, 10_000_000_000, 128, 1, 2, True)
        self.assertFalse(self.lib.msm5xxx_ma_hw_ready(b))
        self.assertIn("late", self.error(b))

    def test_failure_modes_leave_client_in_fallback(self):
        for mode in ("startup-eof", "bad-sequence", "eof", "timeout", "fifo"):
            with self.subTest(mode=mode):
                b = self.create(mode)
                start = time.monotonic()
                self.lib.msm5xxx_ma_hw_advance(b, 10_010_000_000)
                self.assertLess(time.monotonic() - start, 0.05)
                self.wait_for(lambda: bool(self.error(b)))
                self.assertFalse(self.lib.msm5xxx_ma_hw_ready(b))
                self.assertEqual(self.lib.msm5xxx_ma_hw_available(b), 0)

    def test_missing_helper_and_unsupported_generation(self):
        for b in (self.create(helper=self.directory / "missing"),
                  self.create(generation=2), self.create(generation=3)):
            self.wait_for(lambda: bool(self.error(b)))
            self.assertFalse(self.lib.msm5xxx_ma_hw_ready(b))

    def test_far_ahead_guest_keeps_only_newest_frames(self):
        b = self.create()
        start = time.monotonic()
        self.lib.msm5xxx_ma_hw_advance(b, 13_000_000_000)
        self.assertLess(time.monotonic() - start, 0.05)
        self.wait_for(lambda: self.lib.msm5xxx_ma_hw_available(b) == 65536, timeout=10)
        self.assertEqual(self.error(b), "")

    def test_no_wall_time_generation_while_guest_paused(self):
        b = self.create()
        self.wait_for(lambda: self.lib.msm5xxx_ma_hw_ready(b))
        time.sleep(0.05)
        self.assertEqual(self.lib.msm5xxx_ma_hw_available(b), 0)


if __name__ == "__main__":
    unittest.main()
