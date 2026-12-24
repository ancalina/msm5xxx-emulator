"""Compare the offline address accelerator against synthetic Python grids."""
import ctypes
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from msm5xxx_emulator.detection.devices.input.key_table_grids import (
    find_consecutive_halfword_grids, find_grids,
)
from msm5xxx_emulator.detection.image_view import ImageView
from tools.key_table_audit import ranges_from_bitmap, scan_data


@unittest.skipUnless(os.name != 'nt' and shutil.which('cc'), 'shared-library compiler unavailable')
class KeyGridScanNativeTests(unittest.TestCase):
    def test_address_ranges_preserve_gaps_and_base(self):
        self.assertEqual(ranges_from_bitmap(bytes((0, 1, 1, 0, 1)), 0x100),
                         [(0x101, 0x102), (0x104, 0x104)])
        self.assertEqual(ranges_from_bitmap(b''), [])

    def test_address_results_match_python(self):
        source = Path(__file__).resolve().parents[1] / 'tools' / 'key_grid_scan.c'
        rng = random.Random(3)
        with tempfile.TemporaryDirectory() as directory:
            library = Path(directory) / 'grid-scan.so'
            subprocess.run(['cc', '-std=c11', '-O2', '-fPIC', '-shared', str(source), '-o', str(library)],
                           check=True, capture_output=True)
            function = ctypes.CDLL(str(library)).key_grid_addresses
            function.argtypes = (ctypes.c_char_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_void_p)
            function.restype = ctypes.c_int
            for case in range(6):
                image = bytearray(rng.randbytes(800 if case == 5 else 400 if case == 4 else 180))
                digits = list(range(0x30, 0x3a)) if case % 2 == 0 and case != 4 else list(range(0x120, 0x12a))
                width = 1 if case == 0 else 2
                for index, code in enumerate(digits):
                    at = (510 if case == 5 else 126 if case == 4 else 24) + (index // 4) * 10 + (index % 4) * width
                    image[at:at + width] = code.to_bytes(width, 'little')
                image = bytes(image)
                for mode in range(3):
                    found = ctypes.create_string_buffer(len(image))
                    self.assertEqual(function(image, len(image), mode, found), 0)
                    actual = {i for i, value in enumerate(found.raw) if value}
                    candidates = (find_grids(image, tuple(range(48, 58)), 1 if mode == 0 else 2,
                                             addresses_only=True) if mode < 2 else
                                  find_consecutive_halfword_grids(image, addresses_only=True))
                    self.assertEqual(actual, {grid.address for grid in candidates})
            large = bytearray(8192)
            for base, width in ((1022, 1), (4094, 2)):
                for index, code in enumerate(range(0x30, 0x3a)):
                    at = base + (index // 4) * 10 + (index % 4) * width
                    large[at:at + width] = code.to_bytes(width, 'little')
            full = scan_data(ImageView.raw(bytes(large)), function)
            chunked = scan_data(ImageView.raw(bytes(large)), function, chunk_size=1024)
            self.assertEqual(chunked, full)
            self.assertGreater(full, 0)
            all_matches = set()
            for mode in range(3):
                bitmap = ctypes.create_string_buffer(len(large))
                self.assertEqual(function(bytes(large), len(large), mode, bitmap), 0)
                all_matches.update(index for index, value in enumerate(bitmap.raw) if value)
            self.assertEqual(full, len(all_matches))
            with self.assertRaises(ValueError):
                scan_data(ImageView.raw(b''), function, chunk_size=129)
            sample = bytes(range(48, 58)) + b'XY'
            self.assertGreater(scan_data(ImageView.raw(sample), function), 0)
            sparse = scan_data(ImageView.sparse(((0, sample[:4]), (5, sample[5:]))), function)
            self.assertEqual(sparse, 0)
            inventory = Path(directory) / 'inventory.json'
            inventory.write_text(json.dumps({'unique': []}))
            output = Path(directory) / 'existing.jsonl'
            output.write_text('preserve')
            audit = source.with_name('key_table_audit.py')
            run = subprocess.run([sys.executable, str(audit), str(inventory), str(library), str(output)],
                                 capture_output=True)
            self.assertNotEqual(run.returncode, 0)
            self.assertEqual(output.read_text(), 'preserve')


if __name__ == '__main__':
    unittest.main()
