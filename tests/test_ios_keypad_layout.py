"""Synthetic sizing and source contracts; no firmware or iOS runtime needed."""
from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[1] / "ios/app/MSM5xEmu"


class IOSKeypadLayoutTests(unittest.TestCase):
    def test_screen_space_is_spent_before_keys_shrink(self):
        source = (ROOT / "HandsetInputState.swift").read_text()
        expression = re.search(
            r"static func keypadHeight\([^{}]+\{\s*return ([^\n]+)", source
        ).group(1)
        # Evaluate the actual scalar expression, not a duplicate implementation.
        for available, screen, expected in [
            (900, 400, 438.4), (720, 400, 318),
            (708, 400, 306), (600, 400, 306), (350, 200, 306),
        ]:
            height = eval(expression, {"__builtins__": {}, "min": min, "max": max},
                          {"availableHeight": available, "screenHeight": screen})
            self.assertAlmostEqual(height, expected)
            top = max(32, (height - 16) / 8.8 * 0.8)
            self.assertGreaterEqual((height - 16 - top) / 8, 32)

    def test_matrix_rows_fill_keypad_without_shrinking_keys(self):
        source = (ROOT / "ContentView.swift").read_text()
        expression = re.search(r"let cellHeight = ([^\n]+)", source).group(1)
        expression = expression.replace("geometry.size.height", "height").replace("grid.count", "rows").replace("CGFloat", "float")
        for rows in (1, 4, 8, 12):
            cell = eval(expression, {"__builtins__": {}, "max": max, "float": float},
                        {"height": 400, "rowHeight": 44, "rows": rows})
            self.assertGreaterEqual(cell, 44)
            self.assertGreaterEqual(cell * rows + 2 * (rows - 1), 400)

    def test_final_layout_has_each_front_key_once(self):
        source = (ROOT / "ContentView.swift").read_text()
        rows = source.split('private static let keypad:', 1)[1].split('private static let extraKeys', 1)[0]
        navigation = source.split('private var navigationKeys:', 1)[1].split('private var emulatorView:', 1)[0]
        bits = [int(bit) for bit in re.findall(r'\("[^"\n]+", (\d+)\)', rows)]
        bits += [int(bit) for bit in re.findall(
            r'key\((?:text\("[^"\n]+"\)|"[^"\n]+"), (\d+)\)', navigation)]
        self.assertEqual(sorted(bits), [bit for bit in range(28) if bit not in (8, 10)])
        self.assertIn('[("Soft L", 23), ("Soft R", 24)]', rows)
        self.assertIn('[("Call", 3), ("Clear", 2), ("End", 7)]', rows)
        self.assertEqual(re.findall(r'key\(text\("([^"\n]+)"\), (\d+)\)', navigation),
                         [('Menu', '0'), ('Short 1', '25'), ('Short 2', '26'), ('Short 3', '27')])
        self.assertIn('ForEach(28..<29', source)
        self.assertNotIn('ForEach(27..<29', source)
        self.assertIn('case 23...27: return text(Self.extraKeys[bit - 23])', source)
        self.assertIn('.frame(height: rowHeight * 3 + 4)', source)
        for language, labels in [('en', ['Soft L', 'Soft R', 'Short 1', 'Short 2', 'Short 3', 'Clear']),
                                 ('ko', ['기능L', '기능R', '단축1', '단축2', '단축3', '취소'])]:
            strings = (ROOT / f'{language}.lproj/Localizable.strings').read_text()
            for key, label in zip(['Soft L', 'Soft R', 'Short 1', 'Short 2', 'Short 3', 'Clear'], labels):
                self.assertEqual(strings.count(f'"{key}" = "{label}";'), 1)

    def test_navigation_spans_six_equal_columns(self):
        source = (ROOT / "ContentView.swift").read_text()
        navigation = source.split('private var navigationKeys:', 1)[1].split('private var emulatorView:', 1)[0]
        column_expression = re.search(r'let columnWidth = ([^\n]+)', navigation).group(1)
        pad_expression = re.search(r'frame\(width: (columnWidth \* 4[^)]+)\)', navigation).group(1)
        for width in (192, 320, 500):
            column = eval(column_expression.replace('geometry.size.width', 'width'),
                          {"__builtins__": {}}, {"width": width})
            pad = eval(pad_expression, {"__builtins__": {}}, {"columnWidth": column})
            self.assertAlmostEqual(column * 2 + pad + 4, width)
            self.assertAlmostEqual(pad, column * 4 + 6)
