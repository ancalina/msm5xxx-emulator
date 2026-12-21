"""Resume and sharding helpers use synthetic output and image bytes only."""
import argparse
import json
import tempfile
import unittest
from pathlib import Path

from tools.key_table_audit import (
    completed_entries, completed_hashes, compact_row, file_sha256, owner_note_changed,
    independent_references, parse_shard, record_memory_error,
)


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
            'firmware_mapping': True,
            'data_ranges': [(10, 12)], 'data_encodings': {'ignored-large-field': [10, 12]},
        }
        compact = compact_row(row, 7, 'a' * 64)
        self.assertEqual(compact['index'], 7)
        self.assertEqual(compact['sha256'], 'a' * 64)
        self.assertEqual(compact['data_candidates'], 3)
        self.assertTrue(compact['firmware_mapping'])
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
