"""Resume and sharding helpers use synthetic output and image bytes only."""
import argparse
import ctypes
import json
import struct
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from tools.key_table_audit import (
    completed_entries, completed_hashes, compact_row, detect_for_audit, failed_memory_paths,
    file_sha256, independent_references, owner_note_changed, parse_shard, record_memory_error,
    scan_data, select_input_profiles,
)
from tools.key_table_audit import _cache


class KeyTableAuditTests(unittest.TestCase):
    def test_shard_argument_bounds(self):
        self.assertEqual(parse_shard('2/4'), (2, 4))
        for value in ('4/4', '-1/4', '0/0', 'bad'):
            with self.subTest(value=value), self.assertRaises(argparse.ArgumentTypeError):
                parse_shard(value)

    def test_compact_row_keeps_tiering_and_code_ambiguity_fields(self):
        row = {
            'path': 'synthetic.bin',
            'references': [{'address': 0x100, 'rows': 4, 'columns': 3, 'width': 1,
                            'stride': 4, 'column_major': True, 'geometry_source': 'index',
                            'evidence': ('synthetic',), 'runtime_address': 0x100}],
            'profile': 'synthetic-profile', 'selected_matrix': True, 'proven': False,
            'firmware_mapping': True, 'mapping': {'codes': [1, 2, 3]},
            'detector_fallback': 'ready-poll skipped after detector MemoryError',
            'data_ranges': [(10, 12)], 'data_encodings': {'ignored-large-field': [10, 12]},
        }
        compact = compact_row(row, 7, 'a' * 64)
        self.assertEqual(compact['index'], 7)
        self.assertEqual(compact['sha256'], 'a' * 64)
        self.assertEqual(compact['data_candidates'], 3)
        self.assertTrue(compact['firmware_mapping'])
        self.assertEqual(compact['mapping'], row['mapping'])
        self.assertEqual(compact['detector_fallback'], row['detector_fallback'])
        self.assertEqual(set(compact['references'][0]), {
            'address', 'rows', 'columns', 'width', 'stride', 'column_major', 'geometry_source'})
        self.assertNotIn('data_ranges', compact)
        self.assertNotIn('data_encodings', compact)

    def test_completed_hashes_support_hashed_and_legacy_rows(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            image = root / 'synthetic.bin'
            image.write_bytes(b'synthetic image')
            digest = file_sha256(image)
            output = root / 'results.jsonl'
            output.write_text(json.dumps({'path': str(image)}) + '\n' +
                              json.dumps({'path': 'unused', 'sha256': 'b' * 64}) + '\n' +
                              json.dumps({'path': 'failed', 'sha256': 'c' * 64, 'error': 'retry'}) + '\n' +
                              json.dumps({'path': 'memory', 'sha256': 'd' * 64,
                                          'error': 'MemoryError: limit'}) + '\n')
            self.assertEqual(completed_hashes(output), {digest, 'b' * 64})
            hashes, paths = completed_entries(output, hash_legacy=False)
            self.assertEqual(hashes, {'b' * 64})
            self.assertIn(str(image), paths)
            self.assertNotIn('memory', paths)
            self.assertNotIn('failed', paths)

    def test_memory_error_row_releases_partial_findings(self):
        row = {'references': [{'address': 10}], 'data_candidates': 14}
        record_memory_error(row)
        self.assertEqual(row['references'], [])
        self.assertEqual(row['data_candidates'], 0)
        self.assertFalse(row['firmware_mapping'])
        self.assertTrue(row['error'].startswith('MemoryError:'))

    def test_recorded_memory_error_skips_ready_poll_before_retry(self):
        from msm5xxx_emulator.detection.devices import ready_poll
        original = ready_poll.capture_profile
        _cache[(0, 0, 0)] = None
        attempts = 0

        def detect(_path):
            nonlocal attempts
            attempts += 1
            self.assertEqual(ready_poll.capture_profile(None), (None, []))
            return 'config'

        with patch('tools.key_table_audit.detect', side_effect=detect):
            config, fallback = detect_for_audit('synthetic.bin', retry_memory_error=True)

        self.assertEqual(attempts, 1)
        self.assertEqual(config, 'config')
        self.assertEqual(fallback, 'ready-poll skipped after previous detector MemoryError')
        self.assertIs(ready_poll.capture_profile, original)
        self.assertNotIn((0, 0, 0), _cache)

    def test_profile_audit_calls_existing_input_machine_selector(self):
        config = SimpleNamespace(image_offset=0, flash_size=4, upper_flash_state=None,
                                 ram_base=0, ram_size=8, flash_state='',
                                 secondary_flash_state='')
        decoder_profile = {'grammar': 'direct-synthetic'}
        matrix_profile = {'grammar': 'matrix-synthetic'}
        decoder_images = []
        domains = {
            'input.selection': SimpleNamespace(
                init_input_state=lambda decoder, _config: (
                    setattr(decoder, 'input_profile', decoder_profile),
                    setattr(decoder, 'direct_input_profile', decoder_profile)),
                direct_matrix_positions=lambda _profile: {},
                validated_direct_sideband_producers=lambda _decoder: (),
            ),
            'storage.boot_format_nor': SimpleNamespace(find_boot_format_nor=lambda *_args: None),
            'rex.selection': SimpleNamespace(select_controller=lambda *_args: None),
            'input.legacy_keypad': SimpleNamespace(find_legacy_six_row_keypad=lambda _image: None),
            'input.machine': SimpleNamespace(
                select_inputs=lambda host, *_args: (
                    decoder_images.append(host.decoder.image),
                    setattr(host, 'matrix_input_profile', matrix_profile))),
        }
        loaded = SimpleNamespace(image=b'\xff' * 4, image_view=None)

        with tempfile.TemporaryDirectory() as directory, \
                patch('tools.key_table_audit.device_domain', side_effect=domains.__getitem__), \
                patch('tools.key_table_audit.load_firmware_image', return_value=loaded), \
                patch('tools.key_table_audit.detector_firmware_image', return_value=loaded.image), \
                patch('tools.key_table_audit._source_class_limit', return_value=None):
            selection = select_input_profiles(Path('synthetic.bin'), config, Path(directory))

        self.assertEqual(selection['selected_profile'], matrix_profile)
        self.assertEqual(selection['direct_profile'], decoder_profile)
        self.assertEqual(selection['input_profile'], decoder_profile)
        self.assertIs(decoder_images[0], loaded.image)

    def test_memory_retry_paths_only_include_memory_errors(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'results.jsonl'
            output.write_text('\n'.join((
                json.dumps({'path': 'memory.bin', 'error': 'MemoryError: limit'}),
                json.dumps({'path': 'other.bin', 'error': 'ValueError: invalid'}),
                json.dumps({'path': 'good.bin', 'sha256': 'a' * 64}),
            )) + '\n')
            self.assertEqual(failed_memory_paths([output]), {'memory.bin'})

    def test_scan_data_bounds_windows_and_deduplicates_boundary_matches(self):
        payload = b''.join(struct.pack('<I', index) for index in range(1250))

        class View:
            def __init__(self):
                self.read_sizes = []

            def contiguous_ranges(self, **_kwargs):
                return ((0, len(payload)),)

            def read(self, start, size, **_kwargs):
                self.read_sizes.append(size)
                return payload[start:start + size]

        def native(data, length, _mode, bitmap):
            output = ctypes.cast(bitmap, ctypes.POINTER(ctypes.c_ubyte))
            for offset in range(0, length, 4):
                if struct.unpack_from('<I', data, offset)[0] in (255, 256, 257):
                    output[offset] = 1
            return 0

        view = View()
        self.assertEqual(scan_data(view, native, chunk_size=1024), 3)
        self.assertEqual(max(view.read_sizes), 2048)
        self.assertLess(max(view.read_sizes), len(payload))

    def test_non_executable_image_has_no_independent_code_references(self):
        self.assertEqual(independent_references(b'synthetic image', None), [])

    def test_owner_note_change_stops_at_next_image(self):
        with tempfile.TemporaryDirectory() as directory:
            note = Path(directory) / 'OWNER-NOTE.md'
            self.assertFalse(owner_note_changed(note, None))
            note.write_text('synthetic note')
            self.assertTrue(owner_note_changed(note, None))
            initial = note.stat().st_mtime_ns
            self.assertFalse(owner_note_changed(note, initial))
            note.touch()
            self.assertTrue(owner_note_changed(note, initial))


if __name__ == '__main__':
    unittest.main()
