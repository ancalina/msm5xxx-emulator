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
            (900, 400, 357.2), (720, 400, 318),
            (672, 400, 270), (600, 400, 270), (350, 200, 270),
        ]:
            height = eval(expression, {"__builtins__": {}, "min": min, "max": max},
                          {"availableHeight": available, "screenHeight": screen})
            self.assertAlmostEqual(height, expected)
            top = max(32, (height - 14) / 7.8 * 0.8)
            self.assertGreaterEqual((height - 14 - top) / 7, 32)

    def test_top_keys_reuse_controls_and_leave_only_shortcuts_3_4_in_more(self):
        source = (ROOT / "ContentView.swift").read_text()
        self.assertIn('[("Soft L", 23), ("Short 1", 25), ("Short 2", 26), ("Soft R", 24)]', source)
        self.assertIn('ForEach(27..<29', source)
        self.assertNotIn('ForEach(23..<29', source)
        self.assertIn('key(text(label), bit)', source)
        self.assertIn('case 23...26: return text(Self.extraKeys[bit - 23])', source)
        for language, labels in [('en', ['Soft L', 'Short 1', 'Short 2', 'Soft R']),
                                 ('ko', ['기능L', '단축1', '단축2', '기능R'])]:
            strings = (ROOT / f'{language}.lproj/Localizable.strings').read_text()
            for key, label in zip(['Soft L', 'Short 1', 'Short 2', 'Soft R'], labels):
                self.assertEqual(strings.count(f'"{key}" = "{label}";'), 1)
