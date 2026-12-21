"""Synthetic confidence and ambiguity reporting checks."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tools.key_table_report import data_count, group, main, tier, unique_references


class KeyTableReportTests(unittest.TestCase):
    def test_report_counts_and_preserves_output(self):
        ref = {'address': 0x100, 'rows': 4, 'columns': 3, 'width': 1,
               'stride': 4, 'column_major': True, 'geometry_source': 'index'}
        rows = [
            {'path': 'a', 'selected_matrix': True, 'profile': 'p', 'proven': True,
             'firmware_mapping': True},
            {'path': 'b', 'selected_matrix': False, 'references': [ref, dict(ref, stride=5)],
             'firmware_mapping': True},
            {'path': 'c', 'selection_error': 'vector', 'data_candidates': 3},
            {'path': 'd', 'selected_matrix': False},
        ]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            results, spots, coverage = root / 'results', root / 'spots', root / 'coverage'
            results.write_text(''.join(json.dumps(row) + '\n' for row in rows))
            spots.write_text('[]')
            args = ['key_table_report', str(results), str(spots), str(coverage)]
            with patch('sys.argv', args):
                main()
                with self.assertRaises(FileExistsError):
                    main()
            text = coverage.read_text()
            self.assertIn('Images: 4; errors: 0. proven: 1; code-referenced: 1; data-only: 1; not-found: 1;', text)
            self.assertIn('Selected matrix with code-referenced or proven table: 1/1.', text)
            self.assertIn('No selected matrix with code-referenced or proven table: 1/2.', text)
            self.assertIn('Finder-derived runtime mappings: 0/4 before, 1/4 after; code tiers only.', text)
            self.assertIn('0x100 (4x3', text)
            self.assertEqual(text.count('0x100 ('), 1)
            self.assertIn('Data-only matches are retained as per-image counts', text)

    def test_tier_priority_and_distinct_shapes(self):
        reference = {'address': 0x100, 'rows': 4, 'columns': 3, 'width': 1,
                     'stride': 4, 'column_major': True}
        alternate = dict(reference, stride=5)
        row = {'proven': True, 'references': [reference, reference, alternate],
               'data_candidates': 3, 'selected_matrix': False, 'profile': 'direct'}
        self.assertEqual(tier(row), 'proven')
        self.assertEqual(len(unique_references(row)), 2)
        self.assertEqual(data_count(row), 3)
        self.assertEqual(data_count(row), 3)
        self.assertEqual(group(row), 'no selected matrix / direct')
        row['error'] = 'failure'
        self.assertEqual(tier(row), 'error')


if __name__ == '__main__':
    unittest.main()
