import unittest
from msm5xxx_emulator.gui.matrix_view import cell_text


class MatrixViewTests(unittest.TestCase):
    def test_code_name_and_multiple_binding_sources(self):
        roles = [{'bit': 1, 'accessible_name': 'Up'}, {'bit': 2, 'accessible_name': 'Clear'}]
        bindings = [{'bit': 1, 'row': 0, 'column': 1, 'source': 'detected'},
                    {'bit': 2, 'row': 0, 'column': 1, 'source': 'user'}]
        text, accessible = cell_text(0, bindings, roles, 0, 1)
        self.assertEqual(text, '0x00\n– · Up (detected), Clear (user)')
        self.assertIn('Row 0, column 1', accessible)
        self.assertEqual(cell_text(None, [], roles, 1, 0)[0], '–\n–')
        self.assertEqual(cell_text(0x31, [], roles, 0, 0)[0], '0x31\n1')
