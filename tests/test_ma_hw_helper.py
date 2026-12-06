"""Executable helper ABI checks with a tiny fake library; no Yamaha DLL required."""
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "native/qemu/msm5xxx-ma-hw-helper.c"
EXPORTS = (
    "Hw_Initialize", "Hw_Terminate", "Hw_Generate", "Hw_GetInfo",
    "Hw_WriteStatusFlagReg", "Hw_ReadStatusFlagReg", "Hw_WriteDataReg",
    "Hw_ReadDataReg", "Hw_WaitValidData", "Hw_WaitDelayedFifoEmpty",
    "Hw_WaitImmediateFifoEmpty",
)
FAKE = r'''
#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
static unsigned selector, level, full_generates;
static void (*callback)(void);
static void maybe_hang(const char *operation) {
    const char *v = getenv("MHW_FAKE_HANG");
    while (v && !strcmp(v, operation)) {
        struct timespec t = {0, 10000000}; nanosleep(&t, 0);
    }
}
int Hw_Initialize(int rate, unsigned char option, void (*cb)(void)) {
    maybe_hang("init");
    if (!rate || option || !cb) return -1;
    callback = cb; selector = level = 0; return 68;
}
void Hw_Terminate(void) { maybe_hang("terminate"); }
int Hw_GetInfo(int index) { return index == 0 ? 68 : 0; }
void Hw_Generate(int16_t *l, int16_t *r, unsigned n) {
    unsigned i; maybe_hang("generate");
    for (i = 0; i < n; i++) { l[i] = level; r[i] = -(int)level; }
    full_generates++;
    callback();
}
void Hw_WriteStatusFlagReg(unsigned char value) { selector = value & 63; }
unsigned char Hw_ReadStatusFlagReg(void) {
    const char *v = getenv("MHW_FAKE_FULL");
    /* "drain:N": full until N generate calls have run. */
    if (v && !strncmp(v, "drain:", 6)) return full_generates < (unsigned)atoi(v + 6) ? 11 : 3;
    return v ? 11 : 3;
}
void Hw_WriteDataReg(unsigned char value) { if (selector == 2) level = value; }
unsigned char Hw_ReadDataReg(void) { return level++; }
int Hw_WaitValidData(int unused) { (void)unused; return 0; }
int Hw_WaitDelayedFifoEmpty(void) { return 0; }
int Hw_WaitImmediateFifoEmpty(void) { return 0; }
'''


def synthetic_pe(names=EXPORTS):
    data = bytearray(0x2200)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 60, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", data, 0x84, 0x14C, 1, 0, 0, 0, 224, 0x2102)
    struct.pack_into("<H", data, 0x98, 0x10B)
    struct.pack_into("<I", data, 0x98 + 92, 16)
    struct.pack_into("<II", data, 0x98 + 96, 0x1100, 0x400)
    section = 0x98 + 224
    data[section:section + 5] = b".text"
    struct.pack_into("<IIII", data, section + 8, 0x2000, 0x1000, 0x2000, 0x200)
    data[0x200] = 0xC3
    struct.pack_into("<IIIIIII", data, 0x300 + 12,
                     0, 1, len(names), len(names), 0x1140, 0x1180, 0x11C0)
    cursor = 0x1400
    for i, name in enumerate(names):
        struct.pack_into("<I", data, 0x340 + 4*i, 0x1000)
        struct.pack_into("<I", data, 0x380 + 4*i, cursor)
        struct.pack_into("<H", data, 0x3C0 + 2*i, i)
        encoded = name.encode() + b"\0"
        offset = cursor - 0x1000 + 0x200
        data[offset:offset + len(encoded)] = encoded
        cursor += len(encoded)
    return data


def wire_event(ns, offset, value, size=1, op=b"W"):
    return struct.pack("<QIIBcH", ns, offset, value, size, op, 0)


class Client:
    def __init__(self, command, env=None):
        self.process = subprocess.Popen(command, stdin=subprocess.PIPE,
                                        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                        env=env)
        self.seq = 0

    def request(self, op, payload=b""):
        self.seq += 1
        body = struct.pack("<II", op, self.seq) + payload
        self.process.stdin.write(struct.pack("<I", len(body)) + body)
        self.process.stdin.flush()
        length = self.process.stdout.read(4)
        if len(length) != 4:
            raise EOFError("helper exited without a response")
        body = self.process.stdout.read(struct.unpack("<I", length)[0])
        returned_op, seq, status = struct.unpack_from("<III", body)
        if returned_op != op | 0x80000000 or seq != self.seq:
            raise AssertionError("wrong reply opcode/sequence")
        return status, body[12:]

    def init(self, rate=44100, generation=5, origin=0):
        return self.request(1, struct.pack("<IIQ", rate, generation, origin))

    def batch(self, entries):
        return self.request(2, struct.pack("<I", len(entries)) + b"".join(entries))

    def pcm(self, count):
        status, payload = self.request(3, struct.pack("<I", count))
        if status:
            return status, (), ()
        frames, flags, callbacks = struct.unpack_from("<III", payload)
        assert frames == count and len(payload) == 12 + count*4
        samples = struct.unpack_from("<" + "hh"*count, payload, 12)
        return status, (frames, flags, callbacks), tuple(zip(samples[::2], samples[1::2]))

    def close(self):
        if self.process.poll() is None:
            self.process.kill()
        self.process.communicate(timeout=5)


@unittest.skipUnless(os.name == "posix" and shutil.which("gcc"), "native fake harness needs GCC/POSIX")
class HelperTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix="ma-hw-helper-")
        cls.directory = Path(cls.temp.name)
        cls.helper = cls.directory / "helper"
        cls.fake = cls.directory / "fake.so"
        (cls.directory / "fake.c").write_text(FAKE)
        subprocess.run(["gcc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2",
                        "-DMSM5XXX_MAHW_TEST_RUNTIME", str(SOURCE), "-ldl", "-pthread",
                        "-o", str(cls.helper)], check=True)
        subprocess.run(["gcc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-shared",
                        "-fPIC", str(cls.directory / "fake.c"), "-o", str(cls.fake)], check=True)

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def client(self, **environment):
        client = Client([str(self.helper), "--dll", str(self.fake)],
                        {**os.environ, **environment})
        self.addCleanup(client.close)
        return client

    def test_exact_event_boundary_and_interleaving(self):
        c = self.client()
        self.assertEqual(c.init(origin=123)[0], 0)
        at = lambda frame: 123 + (frame*1_000_000_000 + 44099)//44100
        events = [wire_event(at(0), 0, 2), wire_event(at(0), 128, 10),
                  wire_event(at(2), 128, 20), wire_event(at(4), 128, 30)]
        self.assertEqual(c.batch(events)[0], 0)
        self.assertEqual(c.pcm(4)[2], ((10, -10), (10, -10), (20, -20), (20, -20)))
        self.assertEqual(c.pcm(1)[2], ((30, -30),))
        self.assertEqual(c.request(5)[0], 0)
        self.assertEqual(c.process.wait(timeout=2), 0)

    def test_fractional_nanoseconds_do_not_accumulate_drift(self):
        for rate in (22050, 32000, 44100, 48000):
            with self.subTest(rate=rate):
                c = self.client()
                origin = 1_000_000_000_000_000_000
                self.assertEqual(c.init(rate=rate, origin=origin)[0], 0)
                entries = [wire_event(origin, 0, 2)]
                expected = []
                for frame in range(200):
                    when = origin + (frame*1_000_000_000 + rate-1)//rate
                    entries.append(wire_event(when, 128, frame))
                    expected.append((frame, -frame))
                self.assertEqual(c.batch(entries)[0], 0)
                actual = []
                for count in (1, 7, 13, 29, 67, 83):
                    actual.extend(c.pcm(count)[2])
                self.assertEqual(actual, expected)

    def test_zero_frames_do_not_pump_dll_and_reads_keep_side_effects(self):
        c = self.client()
        self.assertEqual(c.init()[0], 0)
        self.assertEqual(c.pcm(0)[1], (0, 3, 0))
        self.assertEqual(c.batch([wire_event(0, 128, 0, op=b"R")])[0], 0)
        self.assertEqual(c.pcm(1)[2], ((1, -1),))

    def test_late_events_and_unsupported_generations_fail(self):
        c = self.client()
        self.assertEqual(c.init()[0], 0)
        c.pcm(1)
        self.assertEqual(c.batch([wire_event(0, 0, 2)])[0], 4)
        for generation in (2, 3):
            c = self.client(MHW_FAKE_HANG="init")
            self.assertEqual(c.init(generation=generation)[0], 7)
            self.assertEqual(c.process.wait(timeout=1), 7)

    def test_delayed_fifo_overflow_fails_before_dropping_data(self):
        c = self.client(MHW_FAKE_FULL="1")
        self.assertEqual(c.init()[0], 0)
        self.assertEqual(c.batch([wire_event(0, 0, 1), wire_event(0, 128, 1)])[0], 0)
        self.assertEqual(c.pcm(1)[0], 5)
        self.assertEqual(c.process.wait(timeout=1), 5)

    def test_transient_delayed_fifo_full_drains_chip_time(self):
        c = self.client(MHW_FAKE_FULL="drain:3")
        self.assertEqual(c.init()[0], 0)
        self.assertEqual(c.batch([wire_event(0, 0, 1), wire_event(0, 128, 1)])[0], 0)
        self.assertEqual(c.pcm(1)[0], 0)

    def test_message_sequence_size_frame_count_and_event_width(self):
        c = self.client()
        c.seq = 1
        self.assertEqual(c.init()[0], 1)
        c = self.client()
        c.process.stdin.write(struct.pack("<I", 65537))
        c.process.stdin.flush()
        self.assertEqual(c.process.wait(timeout=1), 2)
        c = self.client()
        c.init()
        self.assertEqual(c.pcm(4097)[0], 2)
        for size in (2, 3, 4):
            c = self.client()
            c.init()
            self.assertEqual(c.batch([wire_event(0, 128, 1, size=size)])[0], 2)

    def test_queue_is_bounded(self):
        c = self.client()
        c.init()
        batch = [wire_event(1_000_000_000, 0, 2)] * 256
        for _ in range(32):
            self.assertEqual(c.batch(batch)[0], 0)
        self.assertEqual(c.batch([wire_event(1_000_000_000, 0, 2)])[0], 6)

    def test_reset_drops_queue_and_rebases_time(self):
        c = self.client()
        c.init()
        c.batch([wire_event(1_000_000_000, 0, 2), wire_event(1_000_000_000, 128, 99)])
        self.assertEqual(c.request(4, struct.pack("<Q", 5_000_000_000))[0], 0)
        self.assertEqual(c.pcm(1)[2], ((0, 0),))

    def test_quit_and_eof_bypass_deadlocking_terminate(self):
        for mode in ("quit", "eof"):
            with self.subTest(mode=mode):
                c = self.client(MHW_FAKE_HANG="terminate")
                c.init()
                if mode == "quit":
                    self.assertEqual(c.request(5)[0], 0)
                else:
                    c.process.stdin.close()
                    c.process.stdin = None
                self.assertEqual(c.process.wait(timeout=1), 0)

    def test_hung_init_and_generate_are_killed_by_watchdog(self):
        for operation in ("init", "generate"):
            with self.subTest(operation=operation):
                c = self.client(MHW_FAKE_HANG=operation)
                if operation == "generate":
                    c.init()
                start = time.monotonic()
                with self.assertRaises(EOFError):
                    c.init() if operation == "init" else c.pcm(1)
                self.assertEqual(c.process.wait(timeout=1), 124)
                self.assertLess(time.monotonic() - start, 3.5)

    @unittest.skipUnless(Path("/proc").is_dir(), "parent-death observation uses Linux /proc")
    def test_actual_parent_death_closes_helper_input(self):
        code = (
            "import subprocess,sys,time; "
            "p=subprocess.Popen(sys.argv[1:],stdin=subprocess.PIPE,stdout=subprocess.PIPE); "
            "print(p.pid,flush=True); time.sleep(30)"
        )
        parent = subprocess.Popen([sys.executable, "-c", code, str(self.helper),
                                   "--dll", str(self.fake)], stdout=subprocess.PIPE)
        pid = int(parent.stdout.readline())
        parent.kill()
        parent.wait(timeout=2)
        parent.stdout.close()
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            try:
                if Path(f"/proc/{pid}/stat").read_text().split()[2] == "Z":
                    return
            except (FileNotFoundError, ProcessLookupError):
                # procfs can report ESRCH if the process exits during read().
                return
            time.sleep(0.02)
        os.kill(pid, 9)
        self.fail("helper survived its parent's death")

    def test_pe_validation_precedes_loading(self):
        path = self.directory / "synthetic.dll"
        for mutation, expected in (("valid", 0), ("missing", 1), ("amd64", 1),
                                   ("pe32plus", 1), ("bad_names", 1)):
            with self.subTest(mutation=mutation):
                data = synthetic_pe(EXPORTS[:-1] if mutation == "missing" else EXPORTS)
                if mutation == "amd64":
                    struct.pack_into("<H", data, 0x84, 0x8664)
                elif mutation == "pe32plus":
                    struct.pack_into("<H", data, 0x98, 0x20B)
                elif mutation == "bad_names":
                    struct.pack_into("<I", data, 0x300 + 32, 0xFFFFFFF0)
                path.write_bytes(data)
                self.assertEqual(subprocess.run([str(self.helper), "--check-pe", str(path)]).returncode,
                                 expected)


class OptionalDLLTest(unittest.TestCase):
    @unittest.skipUnless(os.environ.get("MSM5XXX_MA_HW_DLL"), "set MSM5XXX_MA_HW_DLL for a real DLL test")
    def test_user_dll_init_and_pcm(self):
        helper = os.environ.get("MSM5XXX_MA_HW_HELPER")
        self.assertTrue(helper and Path(helper).is_file(), "set MSM5XXX_MA_HW_HELPER to the PE32 helper executable")
        command = [helper, "--dll", os.environ["MSM5XXX_MA_HW_DLL"]]
        if os.name != "nt":
            wine = os.environ.get("MSM5XXX_MA_HW_WINE", "wine")
            self.assertIsNotNone(shutil.which(wine), "Wine is required to execute a real DLL")
            command.insert(0, wine)
        c = Client(command)
        self.addCleanup(c.close)
        status, payload = c.init()
        self.assertEqual(status, 0)
        self.assertIn(struct.unpack_from("<I", payload)[0], (68, 69))
        self.assertEqual(c.pcm(128)[0], 0)
        self.assertEqual(c.request(5)[0], 0)


if __name__ == "__main__":
    unittest.main()
