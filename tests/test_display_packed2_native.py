"""Synthetic differential checks for C11 Packed2; never uses captured firmware."""
import ctypes
import os
from pathlib import Path
import random
import shutil
import struct
import subprocess
import tempfile
import unittest

from msm5xxx_emulator.devices.display.packed2_panel import Packed2Panel
from msm5xxx_emulator.qemu.native_packed2 import (
    NativePacked2Panel, NativeDisplayMismatch, PORT, RGB_BYTES, STATE_BYTES,
    python_state,
)


def packet(command, word):
    return [(PORT, 1, 0), (PORT, 1, command),
            (PORT + 2, 1, word >> 8), (PORT + 2, 1, word & 255)]


def qualification():
    for command, word in ((3, 0x504), (13, 0x7f00), (14, 0), (5, 20), (16, 0)):
        yield from packet(command, word)
    for page in range(1, 21):
        yield from packet(17, page)
        for x in range(128):
            yield from packet(18, ((page * 487) ^ (x * 1091)) & 0xffff)


class NativePacked2Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        compiler = shutil.which(os.environ.get('CC', 'cc'))
        if not compiler:
            raise unittest.SkipTest('C compiler is not available')
        cls.directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.directory.cleanup)
        repo = Path(__file__).resolve().parents[1]
        native = repo / 'native/qemu'
        cls.library = str(Path(cls.directory.name) / 'packed2.so')
        cls.driver = Path(cls.directory.name) / 'packed2-driver'
        common = [compiler, '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror',
                  '-pedantic', '-I', str(native)]
        source = str(native / 'msm5xxx-display-packed2.c')
        subprocess.run(common + ['-fPIC', '-shared', source, '-o', cls.library],
                       check=True, capture_output=True)
        subprocess.run(common + [str(repo / 'tests/fixtures/display-packed2-driver.c'),
                                  source, '-o', str(cls.driver)],
                       check=True, capture_output=True)
        cls.compiler, cls.common, cls.source, cls.repo = compiler, common, source, repo

    def panel(self, *, verify=True):
        panel = NativePacked2Panel(PORT, self.library, verify=verify)
        self.addCleanup(panel.close)
        return panel

    def check_state(self, native):
        self.assertEqual(native.export_state(), python_state(native._shadow))

    def send(self, panel, events, *, flush_each=False):
        for event in events:
            panel.write(*event)
            if flush_each:
                panel.flush()

    def test_every_byte_flush_and_qualified_masked_updates(self):
        panel = self.panel()
        self.send(panel, qualification(), flush_each=True)
        self.assertTrue(panel.qualified)
        self.assertEqual(panel.sequence, 1)
        self.check_state(panel)
        rng = random.Random(0x5012)
        for iteration in range(80):
            x = rng.randrange(128)
            count = rng.randrange(1, 129 - x)
            self.send(panel, packet(16, rng.randrange(65536)))
            self.send(panel, packet(17, (x << 5) | rng.randrange(1, 21)))
            for _ in range(count):
                self.send(panel, packet(18, rng.randrange(65536)),
                          flush_each=bool(iteration & 1))
            panel.flush()
            self.check_state(panel)
        # Empty telemetry is idempotent; sleep/off affects visible RGB only.
        sequence, frame = panel.sequence, panel.frame
        panel.flush()
        self.assertEqual(panel.sequence, sequence)
        for command, word in ((7, 9), (3, 0x506), (3, 0x504), (7, 0), (7, 9)):
            self.send(panel, packet(command, word), flush_each=True)
            self.assertEqual(panel.frame, frame)
            self.check_state(panel)

    def test_all_commands_boundary_words_and_malformed_transfers(self):
        panel = self.panel()
        # All command dispatch arms, both qualified and unqualified.
        for qualified in (False, True):
            if qualified:
                self.send(panel, qualification())
                panel.flush()
            starting_state = panel.export_state()
            for command in range(256):
                for word in (0, 1, 20, 21, 0x504, 0x506, 0x7f00, 0xffff):
                    # Each command/word starts with the advertised admission;
                    # a prior invalid initialization must not turn later
                    # "qualified" cases into unqualified ones.
                    panel.import_state(starting_state)
                    self.send(panel, packet(command, word))
                    panel.flush()
                self.check_state(panel)
            for size in (-1, 0, 1, 2, 4, 8, 2**32 + 1):
                for value in (-1, 0, 255, 256, 2**32, 2**64 + 1):
                    panel.write(PORT, size, value)
                    panel.write(PORT + 2, size, value)
                    panel.flush()
        before = panel.export_state()
        for address in (-1, 0, PORT + 1, PORT + 4, 0x02800002, 2**32 + PORT):
            panel.write(address, 1, 0)
        self.assertEqual(panel.export_state(), before)
        panel.reset()
        self.check_state(panel)

    def test_seeded_malformed_stream_and_mid_packet_handoffs(self):
        panel = self.panel()
        self.send(panel, qualification())
        panel.flush()
        saved = panel.export_state()
        rng = random.Random(0x2b17)
        for index in range(12000):
            if index % 300 == 0:
                panel.import_state(saved)
            if rng.randrange(7) == 0:
                panel.flush()
            elif rng.randrange(11) == 0:
                panel.reset()
            else:
                panel.write(rng.choice((PORT, PORT + 2, PORT + 4)),
                            rng.choice((1, 1, 1, 2)),
                            rng.choice((0, 0, rng.randrange(257))))
            if index % 31 == 0:
                self.check_state(panel)
                panel.import_state(python_state(panel.to_python()))

    def test_unqualified_short_pages_order_overflow_and_recovery(self):
        panel = self.panel()
        for command, word in ((3, 0x504), (13, 0x7f00), (14, 0), (5, 20),
                              (16, 0), (17, 1), (18, 0), (5, 20)):
            self.send(panel, packet(command, word))
        self.assertEqual(panel.rejection, 'incomplete-full-page')
        self.check_state(panel)
        self.send(panel, qualification())
        panel.flush()
        self.assertTrue(panel.qualified)
        self.send(panel, packet(17, (127 << 5) | 1))
        self.send(panel, packet(18, 0))
        self.send(panel, packet(18, 0))
        self.assertEqual(panel.rejection, 'packed-row-overflow')
        self.check_state(panel)
        # An invalid init resets base but intentionally preserves the old frame.
        frame, sequence = panel.frame, panel.sequence
        self.send(panel, packet(13, 0))
        self.assertEqual(panel.frame, frame)
        self.assertEqual(panel.sequence, sequence)
        self.assertFalse(panel.qualified)
        self.check_state(panel)

    def test_python_native_handoff_retains_every_partial_state(self):
        reference = Packed2Panel(PORT)
        events = list(qualification()) + packet(17, 1) + packet(18, 0x1234)
        native = self.panel()
        rng = random.Random(1981)
        handoffs = set(range(32)) | set(rng.sample(range(len(events)), 90))
        for index, event in enumerate(events):
            reference.write(*event)
            native.write(*event)
            if index in handoffs:
                native.import_state(python_state(reference))
                returned = native.to_python()
                self.assertEqual(python_state(returned), python_state(reference))
                self.assertEqual(native.export_state(), python_state(reference))
            if index % 67 == 0:
                reference.flush()
                native.flush()
        reference.flush()
        native.flush()
        self.assertEqual(native.export_state(), python_state(reference))

    def test_import_rejects_invalid_state_atomically(self):
        panel = self.panel()
        original = panel.export_state()
        changes = {4: 2, 16: 0, 20: 2, 24: 11, 28: 3, 32: 4, 36: 1,
                   40: 2, 44: 2, 48: 65536, 52: 3, 56: 0, 60: 21,
                   64: 128, 68: 129, 72: 1}
        for offset, value in changes.items():
            invalid = bytearray(original)
            struct.pack_into('<I', invalid, offset, value)
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                panel.import_state(invalid)
            self.assertEqual(panel.export_state(), original)
        for data in (b'', original[:-1], original + b'\0', b'FAIL' + original[4:]):
            with self.assertRaises(ValueError):
                panel.import_state(data)
            self.assertEqual(panel.export_state(), original)

    def test_bulk_records_match_per_record_and_foreign_stop(self):
        native, shadow = self.panel(verify=False), self.panel()
        records = bytearray()
        for index, (address, size, value) in enumerate(qualification()):
            records += struct.pack('<BBHIII', 1, size, 0x1234, address, value, index)
            if index % 17 == 0:
                records += struct.pack('<BBHIII', 2, 0, 0, 1, 2, 3)
            if index % 113 == 0:
                records += struct.pack('<BBHIII', 5, 0, 0, PORT, 1, 2)
        records += struct.pack('<BBHIII', 2, 0, 0, 1, 2, 3)
        for offset in range(0, len(records), 113 * 16):
            part = records[offset:offset + 113 * 16]
            native.observe_records(part)
            shadow.observe_records(part)
            self.assertEqual(native.snapshot(), shadow.snapshot())
            self.assertEqual(native.export_state(), shadow.export_state())
        with self.assertRaises(ValueError):
            native.observe_records(b'partial')
        count = native._lib.msm5xxx_packed2_consume(
            native._pointer(), bytes(records), len(records))
        self.assertEqual(count, 1)  # Stops before the first telemetry.

    def test_shadow_reports_first_mismatch(self):
        panel = self.panel()
        panel._shadow.sequence = 123
        with self.assertRaisesRegex(NativeDisplayMismatch, 'operation 1 flush: sequence'):
            panel.flush()

    def test_standalone_driver_frames_match_python_every_batch(self):
        result = subprocess.run([str(self.driver)], capture_output=True, check=True)
        self.assertEqual(result.stdout.strip(), b'packed2 C self-check: ok')
        records = []
        for index, (address, size, value) in enumerate(qualification()):
            records.append(struct.pack('<BB2xIII', 1, size, address, value, 0))
            if index % 37 == 0:
                records.append(struct.pack('<BB2xIII', 2, 0, 0, 0, 0))
        records.append(struct.pack('<BB2xIII', 2, 0, 0, 0, 0))
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            counts = [min(517, len(records) - index)
                      for index in range(0, len(records), 517)]
            (directory / 'trace.bin').write_bytes(b''.join(records))
            (directory / 'batches.u32').write_bytes(struct.pack(f'<{len(counts)}I', *counts))
            result = subprocess.run([str(self.driver), '--replay', str(directory / 'trace.bin'),
                                     str(directory / 'batches.u32')],
                                    check=True, capture_output=True)
        output = result.stdout
        self.assertEqual(len(output), len(counts) * (44 + RGB_BYTES))
        reference, start = Packed2Panel(PORT), 0
        for batch, count in enumerate(counts):
            for record in records[start:start + count]:
                kind, size, address, value, _ = struct.unpack('<BB2xIII', record)
                if kind == 1:
                    reference.write(address, size, value)
                elif kind == 2:
                    reference.flush()
            start += count
            block = output[batch * (44 + RGB_BYTES):(batch + 1) * (44 + RGB_BYTES)]
            self.assertEqual(block[:4], b'P2F1')
            self.assertEqual(struct.unpack_from('<Q', block, 4)[0], batch)
            self.assertEqual(struct.unpack_from('<Q', block, 12)[0], reference.sequence)
            self.assertEqual(block[44:], reference.snapshot()['frame'])


if __name__ == '__main__':
    unittest.main()
